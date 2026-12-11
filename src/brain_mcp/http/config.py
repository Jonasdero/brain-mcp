"""Configuration of HTTP mode (OAuth AS + gateway).

Two parts, loaded differently:

* ``HttpConfig``: non-secret settings from the environment. Parsed once at
  startup, fails fast.
* ``Secrets``: the OAuth client secret, the admin password hash and the origin
  secret, read from files in the secrets directory (``/secrets``, read-only
  mount, mode 0600, owned by the server user). They are never environment
  variables. ``SecretsSource`` re-reads the directory until all files exist, so
  installing the secrets needs no restart.

Error messages name the variable or file, never its value.
"""

from __future__ import annotations

import hmac
import logging
import os
import re
import stat
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from ..config import DevSwitches, _positive_int
from .crypto import MIN_SCRYPT_N, parse_scrypt_hash

DEFAULT_REDIRECT_URI = "https://claude.ai/api/mcp/auth_callback"
DEFAULT_ALLOWED_ORIGINS = "https://claude.ai"
MIN_SECRET_LENGTH = 32
MAX_SECRET_FILE_BYTES = 4096
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}

#: The one redirect URI of the Hermes client (ADR 0007). It is a constant, valid for that client
#: only; the claude.ai client never accepts it.
HERMES_REDIRECT_URI = "http://localhost:47813/callback"
#: Default redirect URI of the optional public client (Nod, ADR 0009).
DEFAULT_PUBLIC_REDIRECT_URI = "http://localhost:4310/api/apps/callback"
_CLIENT_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
#: A redirect URI host: a plain DNS name or IPv4 address, or a bracketed IPv6 address; optional port.
_NETLOC_RE = re.compile(r"[A-Za-z0-9.-]+(:\d+)?|\[[0-9A-Fa-f:]+\](:\d+)?")

FILE_CLIENT = "oauth_client_secret"
FILE_HASH = "admin_password_hash"
FILE_ORIGIN = "origin_secret"
#: Secret of the optional second client; read only when ``HERMES_OAUTH_CLIENT_ID`` is set.
FILE_HERMES = "hermes_oauth_client_secret"
SECRET_FILES = (FILE_CLIENT, FILE_HASH, FILE_ORIGIN)
OPTIONAL_SECRET_FILES = (FILE_HERMES,)

logger = logging.getLogger("brain_mcp.http")


def _require(env: Mapping[str, str], name: str) -> str:
    value = env.get(name, "")
    if not value:
        raise ValueError(f"Missing required env var: {name}")
    return value


def _csv(value: str) -> tuple[str, ...]:
    return tuple(part.strip() for part in value.split(",") if part.strip())


def _hops(env: Mapping[str, str]) -> int:
    """Number of trusted reverse-proxy hops: TRUST_PROXY_HOPS (0 to 4, default 0)."""
    raw = env.get("TRUST_PROXY_HOPS", "")
    if not raw:
        return 0
    try:
        value = int(raw)
    except ValueError:
        raise ValueError("TRUST_PROXY_HOPS: must be an integer from 0 to 4") from None
    if not 0 <= value <= 4:
        raise ValueError("TRUST_PROXY_HOPS: must be an integer from 0 to 4")
    return value


_HEADER_NAME = re.compile(r"[A-Za-z0-9-]{1,64}")


def _client_ip_header(env: Mapping[str, str]) -> str:
    """CLIENT_IP_HEADER: request header with the real client address, lower-cased ("" = not used)."""
    raw = env.get("CLIENT_IP_HEADER", "")
    if raw and not _HEADER_NAME.fullmatch(raw):
        raise ValueError("CLIENT_IP_HEADER: must be a header name (letters, digits, hyphen)")
    return raw.lower()


@dataclass(frozen=True)
class HttpConfig:
    public_base_url: str
    client_id: str
    allowed_redirect_uris: tuple[str, ...]
    allowed_origins: tuple[str, ...]
    data_dir: str
    trusted_hops: int
    host: str
    port: int
    mcp_rate_limit_per_min: int
    secrets_dir: str
    secret_poll_s: float
    min_scrypt_n: int
    #: ``HERMES_OAUTH_CLIENT_ID``: the second OAuth client (ADR 0007); None = not configured.
    hermes_client_id: str | None = None
    #: ``PUBLIC_OAUTH_CLIENT_ID``: the public client without a secret (ADR 0009); None = off.
    public_client_id: str | None = None
    #: ``PUBLIC_REDIRECT_URIS``: exact redirect URIs of the public client only.
    public_redirect_uris: tuple[str, ...] = ()
    #: ``CLIENT_IP_HEADER``: header that carries the real client address (Cloudflare: Cf-Connecting-Ip).
    #: Read only after the origin-secret check, so only the trusted proxy chain can supply it.
    client_ip_header: str = ""

    @property
    def resource(self) -> str:
        """RFC 8707 resource indicator == the MCP endpoint URL."""
        return f"{self.public_base_url}/mcp"

    @property
    def public_host(self) -> str:
        """Host header value the proxy forwards (used for DNS-rebinding protection)."""
        return urlsplit(self.public_base_url).netloc

    @classmethod
    def from_env(
        cls,
        env: Mapping[str, str] | None = None,
        *,
        min_scrypt_n: int = MIN_SCRYPT_N,
    ) -> HttpConfig:
        env = os.environ if env is None else env

        raw_url = _require(env, "PUBLIC_BASE_URL")
        parts = urlsplit(raw_url)
        if not parts.scheme or not parts.netloc:
            raise ValueError("PUBLIC_BASE_URL: must be an absolute URL")
        if parts.username is not None or parts.password is not None:
            raise ValueError("PUBLIC_BASE_URL: must not contain credentials")
        if parts.scheme != "https" and parts.hostname not in _LOCAL_HOSTS:
            raise ValueError("PUBLIC_BASE_URL: must use https (http only for localhost)")
        public_base_url = f"{parts.scheme}://{parts.netloc}"

        client_id = _require(env, "OAUTH_CLIENT_ID")
        allowed_redirect_uris = _csv(env.get("ALLOWED_REDIRECT_URIS") or DEFAULT_REDIRECT_URI)
        hermes_client_id = _hermes_client_id(env, client_id, allowed_redirect_uris)
        public_client_id, public_redirect_uris = _public_client(
            env, client_id, hermes_client_id, allowed_redirect_uris
        )
        switches = DevSwitches.from_env(env)
        return cls(
            public_base_url=public_base_url,
            client_id=client_id,
            allowed_redirect_uris=allowed_redirect_uris,
            allowed_origins=_csv(env.get("ALLOWED_ORIGINS") or DEFAULT_ALLOWED_ORIGINS),
            data_dir=env.get("DATA_DIR") or "/data",
            trusted_hops=_hops(env),
            client_ip_header=_client_ip_header(env),
            host=env.get("BRAIN_MCP_HOST") or "0.0.0.0",  # noqa: S104
            port=_positive_int(env, "BRAIN_MCP_PORT", 8080),
            mcp_rate_limit_per_min=_positive_int(env, "MCP_RATE_LIMIT_PER_MIN", 60),
            secrets_dir=switches.secrets_dir,
            secret_poll_s=switches.secret_poll_s,
            min_scrypt_n=min_scrypt_n,
            hermes_client_id=hermes_client_id,
            public_client_id=public_client_id,
            public_redirect_uris=public_redirect_uris,
        )


def _hermes_client_id(
    env: Mapping[str, str], client_id: str, allowed_redirect_uris: tuple[str, ...]
) -> str | None:
    """``HERMES_OAUTH_CLIENT_ID``: empty = no second client; otherwise a distinct, plain id."""
    raw = env.get("HERMES_OAUTH_CLIENT_ID", "")
    if not raw:
        return None
    if not _CLIENT_ID_RE.fullmatch(raw):
        raise ValueError("HERMES_OAUTH_CLIENT_ID: must be 1 to 64 characters of A-Z a-z 0-9 . _ -")
    if raw == client_id:
        raise ValueError("HERMES_OAUTH_CLIENT_ID: must differ from OAUTH_CLIENT_ID")
    if HERMES_REDIRECT_URI in allowed_redirect_uris:
        raise ValueError(
            "ALLOWED_REDIRECT_URIS: the Hermes redirect URI belongs to the Hermes client only"
        )
    return raw


def _safe_redirect_uri(uri: str) -> bool:
    """https, or http on a loopback host; a plain host and port (no credentials, wildcards or CSP
    syntax: the origin goes into the login page's form-action), no whitespace, no fragment."""
    if "#" in uri or any(ch.isspace() for ch in uri):
        return False
    try:
        parts = urlsplit(uri)
        port_ok = parts.port is None or parts.port > 0
    except ValueError:
        return False
    if not port_ok or not parts.hostname or not _NETLOC_RE.fullmatch(parts.netloc):
        return False
    return parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in _LOCAL_HOSTS)


def _public_client(
    env: Mapping[str, str],
    client_id: str,
    hermes_client_id: str | None,
    allowed_redirect_uris: tuple[str, ...],
) -> tuple[str | None, tuple[str, ...]]:
    """``PUBLIC_OAUTH_CLIENT_ID`` and ``PUBLIC_REDIRECT_URIS``: empty id = no public client."""
    raw = env.get("PUBLIC_OAUTH_CLIENT_ID", "")
    if not raw:
        return None, ()
    if not _CLIENT_ID_RE.fullmatch(raw):
        raise ValueError("PUBLIC_OAUTH_CLIENT_ID: must be 1 to 64 characters of A-Z a-z 0-9 . _ -")
    if raw == client_id:
        raise ValueError("PUBLIC_OAUTH_CLIENT_ID: must differ from OAUTH_CLIENT_ID")
    if raw == hermes_client_id:
        raise ValueError("PUBLIC_OAUTH_CLIENT_ID: must differ from HERMES_OAUTH_CLIENT_ID")
    uris = _csv(env.get("PUBLIC_REDIRECT_URIS") or DEFAULT_PUBLIC_REDIRECT_URI)
    if not uris:
        raise ValueError("PUBLIC_REDIRECT_URIS: must list at least one redirect URI")
    if not all(_safe_redirect_uri(uri) for uri in uris):
        raise ValueError(
            "PUBLIC_REDIRECT_URIS: each entry must be https, or http on a loopback host"
        )
    if set(uris) & {*allowed_redirect_uris, HERMES_REDIRECT_URI}:
        raise ValueError("PUBLIC_REDIRECT_URIS: must not contain a redirect URI of another client")
    return raw, uris


@dataclass(frozen=True)
class Secrets:
    client_secret: str = field(repr=False)
    admin_password_hash: str = field(repr=False)
    origin_secret: str = field(repr=False)
    #: Secret of the Hermes client; None while it is not configured or its file is missing.
    hermes_client_secret: str | None = field(default=None, repr=False)


class SecretsMissing(Exception):
    """One or more secret files do not exist yet. Carries the file names only."""

    def __init__(self, names: tuple[str, ...]) -> None:
        super().__init__(f"secret files not installed: {', '.join(names)}")
        self.names = names


def _read_secret_file(directory: str, name: str) -> str | None:
    """Content of one secret file; None if it does not exist. ValueError names the file."""
    try:
        fd = os.open(os.path.join(directory, name), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError:
        raise ValueError(f"{name}: cannot open secret file (symlink or unreadable)") from None
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{name}: must be a regular file")
        if st.st_mode & 0o077:
            raise ValueError(f"{name}: file mode must be 0600 (group or other access is set)")
        if st.st_uid != os.getuid():
            raise ValueError(f"{name}: file must be owned by the server user")
        raw = fh.read(MAX_SECRET_FILE_BYTES + 1)
    if len(raw) > MAX_SECRET_FILE_BYTES:
        raise ValueError(f"{name}: file is too large")
    try:
        value = raw.decode("utf-8").rstrip("\r\n")
    except UnicodeDecodeError:
        raise ValueError(f"{name}: file is not UTF-8 text") from None
    if not value:
        raise ValueError(f"{name}: file is empty")
    return value


def load_secrets(
    directory: str, *, min_scrypt_n: int = MIN_SCRYPT_N, want_hermes: bool = False
) -> Secrets:
    """Read and validate all secret files.

    The Hermes secret file is read only with ``want_hermes``; a missing file is not an error then
    (the Hermes client stays off, the claude.ai client is served), a present but invalid one is.

    Raises ``ValueError`` for a present but invalid file (invalid wins over missing, so a bad
    file is never hidden by a missing one) and ``SecretsMissing`` if only files are absent.
    """
    values = {name: _read_secret_file(directory, name) for name in SECRET_FILES}
    missing = tuple(name for name, value in values.items() if value is None)
    client, hashed, origin = (values[name] or "" for name in SECRET_FILES)
    for name, value in ((FILE_CLIENT, client), (FILE_ORIGIN, origin)):
        if value and len(value) < MIN_SECRET_LENGTH:
            raise ValueError(f"{name}: must be at least {MIN_SECRET_LENGTH} characters")
    if hashed:
        try:
            parsed = parse_scrypt_hash(hashed)
        except ValueError as exc:
            raise ValueError(str(exc)) from None
        if parsed.n < min_scrypt_n:
            raise ValueError(f"{FILE_HASH}: scrypt N must be >= {min_scrypt_n}")
    hermes = _read_secret_file(directory, FILE_HERMES) if want_hermes else None
    if hermes is not None:
        if len(hermes) < MIN_SECRET_LENGTH:
            raise ValueError(f"{FILE_HERMES}: must be at least {MIN_SECRET_LENGTH} characters")
        if client and hmac.compare_digest(hermes.encode(), client.encode()):
            raise ValueError(f"{FILE_HERMES}: must differ from {FILE_CLIENT}")
    if missing:
        raise SecretsMissing(missing)
    return Secrets(
        client_secret=client,
        admin_password_hash=hashed,
        origin_secret=origin,
        hermes_client_secret=hermes,
    )


class SecretsSource:
    """The secrets, loaded as soon as all files exist.

    ``get()`` returns ``None`` until then. While files are missing it retries at most once per
    ``poll_s`` seconds (called per request, so no background task and no restart is needed) and
    logs the missing file names. A present but invalid file is logged by name on every retry
    and keeps the service unavailable; startup (``check_startup``) refuses it outright.
    """

    def __init__(
        self, config: HttpConfig, *, monotonic: Callable[[], float] = time.monotonic
    ) -> None:
        self._dir = config.secrets_dir
        self._min_n = config.min_scrypt_n
        self._poll_s = config.secret_poll_s
        self._now = monotonic
        self._want_hermes = config.hermes_client_id is not None
        self._secrets: Secrets | None = None
        self._last_try: float | None = None
        self._hermes_logged = False

    def check_startup(self) -> Secrets | None:
        """Load once at startup: invalid files raise ValueError, missing files give None."""
        try:
            self._secrets = load_secrets(
                self._dir, min_scrypt_n=self._min_n, want_hermes=self._want_hermes
            )
            self._note_hermes()
        except SecretsMissing as exc:
            logger.warning("waiting for secrets: %s", ", ".join(exc.names))
        self._last_try = self._now()
        return self._secrets

    def _note_hermes(self) -> None:
        if self._want_hermes and not self._hermes_logged:
            self._hermes_logged = True
            if self._secrets is not None and self._secrets.hermes_client_secret is None:
                logger.warning("waiting for secret file: %s (Hermes client is off)", FILE_HERMES)

    def _complete(self) -> bool:
        # With a configured Hermes client the directory is polled for good: its file can appear
        # (client on) and disappear (client off, revocation without a restart).
        return self._secrets is not None and not self._want_hermes

    def get(self) -> Secrets | None:
        """The secrets once the required files exist. With a configured Hermes client the
        directory is polled at every interval: the Hermes file appearing switches the client on,
        its disappearing switches it off (tokens answer 401); claude.ai is served all along."""
        if self._complete():
            return self._secrets
        now = self._now()
        if self._last_try is not None and now - self._last_try < self._poll_s:
            return self._secrets
        self._last_try = now
        before = self._secrets
        try:
            loaded = load_secrets(
                self._dir, min_scrypt_n=self._min_n, want_hermes=self._want_hermes
            )
            if before is None or before.hermes_client_secret != loaded.hermes_client_secret:
                logger.info("secrets loaded")
            if before is not None and before == loaded:
                loaded = before  # same object: the gateway keeps its limiters between polls
            self._secrets = loaded
            if loaded.hermes_client_secret is not None:
                self._hermes_logged = False  # log again if the file disappears
            self._note_hermes()
        except SecretsMissing as exc:
            logger.warning("waiting for secrets: %s", ", ".join(exc.names))
        except ValueError as exc:
            logger.error("secret files invalid: %s", exc)
        return self._secrets
