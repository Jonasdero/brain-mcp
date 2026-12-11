"""SQLite state for the OAuth AS: pending /authorize requests, codes, tokens.

Only SHA-256 hashes of codes and tokens are persisted. The one exception is
the refresh-rotation grace window: for 60 s after a refresh token is
redeemed, presenting it again returns the identical successor pair
(concurrent client retries). That plaintext pair lives only in memory; a
restart inside the window turns the retry into reuse, which revokes the
family and forces a fresh login. Acceptable for a single instance.

Ported from an earlier OAuth implementation. Times are seconds.
"""

from __future__ import annotations

import contextlib
import os
import sqlite3
import threading
import time
from dataclasses import dataclass

from .crypto import generate_id, generate_token, sha256_hex
from .rate_limit import Clock

PENDING_TTL_S = 10 * 60
CODE_TTL_S = 60
ACCESS_TOKEN_TTL_S = 3600
REFRESH_TOKEN_TTL_S = 30 * 24 * 3600
REFRESH_GRACE_S = 60
#: Global cap on live pending /authorize rows (many-IP flood guard).
MAX_PENDING_AUTHZ = 2000
#: Per-IP cap; at the cap the caller's OLDEST row is evicted, never rejected,
#: so a flooding IP only crowds out its own requests.
MAX_PENDING_PER_IP = 5
#: DoS guard, not a spec limit.
MAX_STATE_LENGTH = 512

_SCHEMA = """
PRAGMA journal_mode = WAL;
CREATE TABLE IF NOT EXISTS pending_authz (
    id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    resource TEXT NOT NULL,
    state TEXT,
    ip_key TEXT NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pending_authz_ip_key ON pending_authz (ip_key, created_at);
CREATE TABLE IF NOT EXISTS auth_codes (
    hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    resource TEXT NOT NULL,
    expires_at REAL NOT NULL,
    consumed INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS access_tokens (
    hash TEXT PRIMARY KEY,
    family_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    resource TEXT NOT NULL,
    expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS refresh_tokens (
    hash TEXT PRIMARY KEY,
    family_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    resource TEXT NOT NULL,
    expires_at REAL NOT NULL,
    consumed_at REAL,
    revoked INTEGER NOT NULL DEFAULT 0
);
"""


class PendingAuthzCapExceeded(Exception):
    """Too many live /authorize requests pending."""


@dataclass(frozen=True)
class PendingAuthz:
    id: str
    client_id: str
    redirect_uri: str
    code_challenge: str
    resource: str
    state: str | None


@dataclass(frozen=True)
class CodeRecord:
    client_id: str
    redirect_uri: str
    code_challenge: str
    resource: str


@dataclass(frozen=True)
class TokenRecord:
    client_id: str
    resource: str


@dataclass(frozen=True)
class IssuedTokens:
    access_token: str
    refresh_token: str
    expires_in: int


class Store:
    def __init__(
        self,
        db_path: str,
        clock: Clock = time.time,
        *,
        max_pending_authz: int = MAX_PENDING_AUTHZ,
        max_pending_per_ip: int = MAX_PENDING_PER_IP,
    ) -> None:
        self._db_path = db_path
        self._clock = clock
        self._max_pending = max_pending_authz
        self._max_pending_per_ip = max_pending_per_ip
        self._grace: dict[str, tuple[IssuedTokens, float]] = {}
        self._lock = threading.Lock()
        # Create the file 0600 before SQLite opens it, so it is never readable
        # by anyone else, whatever the umask.
        fd = os.open(db_path, os.O_CREAT | os.O_RDWR, 0o600)
        os.close(fd)
        self._db = sqlite3.connect(db_path, isolation_level=None, check_same_thread=False)
        self._db.executescript(_SCHEMA)
        self._restrict_permissions()

    def _restrict_permissions(self) -> None:
        for suffix in ("", "-wal", "-shm"):
            with contextlib.suppress(FileNotFoundError):
                os.chmod(self._db_path + suffix, 0o600)

    def close(self) -> None:
        self._db.close()

    # --- pending /authorize requests ---------------------------------------

    def create_pending_authz(
        self,
        *,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        resource: str,
        state: str | None,
        ip_key: str,
    ) -> str:
        with self._lock:
            now = self._clock()
            self._db.execute("DELETE FROM pending_authz WHERE expires_at <= ?", (now,))
            (per_ip,) = self._db.execute(
                "SELECT COUNT(*) FROM pending_authz WHERE ip_key = ?", (ip_key,)
            ).fetchone()
            if per_ip >= self._max_pending_per_ip:
                self._db.execute(
                    "DELETE FROM pending_authz WHERE id = (SELECT id FROM pending_authz "
                    "WHERE ip_key = ? ORDER BY created_at ASC LIMIT 1)",
                    (ip_key,),
                )
            (total,) = self._db.execute("SELECT COUNT(*) FROM pending_authz").fetchone()
            if total >= self._max_pending:
                raise PendingAuthzCapExceeded()
            request_id = generate_id()
            self._db.execute(
                "INSERT INTO pending_authz (id, client_id, redirect_uri, code_challenge, "
                "resource, state, ip_key, created_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    request_id,
                    client_id,
                    redirect_uri,
                    code_challenge,
                    resource,
                    state,
                    ip_key,
                    now,
                    now + PENDING_TTL_S,
                ),
            )
            self._restrict_permissions()
            return request_id

    def get_pending_authz(self, request_id: str) -> PendingAuthz | None:
        with self._lock:
            row = self._db.execute(
                "SELECT id, client_id, redirect_uri, code_challenge, resource, state, expires_at "
                "FROM pending_authz WHERE id = ?",
                (request_id,),
            ).fetchone()
            if row is None:
                return None
            if row[6] <= self._clock():
                self._db.execute("DELETE FROM pending_authz WHERE id = ?", (request_id,))
                return None
            return PendingAuthz(*row[:6])

    def delete_pending_authz(self, request_id: str) -> None:
        with self._lock:
            self._db.execute("DELETE FROM pending_authz WHERE id = ?", (request_id,))

    # --- authorization codes ------------------------------------------------

    def issue_code(self, record: CodeRecord) -> str:
        code = generate_token()
        with self._lock:
            self._db.execute(
                "INSERT INTO auth_codes (hash, client_id, redirect_uri, code_challenge, "
                "resource, expires_at, consumed) VALUES (?,?,?,?,?,?,0)",
                (
                    sha256_hex(code),
                    record.client_id,
                    record.redirect_uri,
                    record.code_challenge,
                    record.resource,
                    self._clock() + CODE_TTL_S,
                ),
            )
        return code

    def consume_code(self, code: str, client_id: str) -> CodeRecord | None:
        """Single use: returns the record once; None on replay, expiry or unknown.

        The code must belong to ``client_id`` (the authenticated client): another client's code is
        rejected before anything changes, so a caller with only the public client id cannot burn it."""
        digest = sha256_hex(code)
        with self._lock:
            row = self._db.execute(
                "SELECT client_id, redirect_uri, code_challenge, resource, expires_at, consumed "
                "FROM auth_codes WHERE hash = ?",
                (digest,),
            ).fetchone()
            if row is None or row[5] or row[4] <= self._clock() or row[0] != client_id:
                return None
            self._db.execute("UPDATE auth_codes SET consumed = 1 WHERE hash = ?", (digest,))
            return CodeRecord(*row[:4])

    def grant_owner(self, grant_type: str, value: str) -> str | None:
        """Client id of a live code (``authorization_code``) or refresh token (``refresh_token``),
        read without changing it; None if unknown, used up, revoked or expired."""
        sql = {
            "authorization_code": "SELECT client_id, expires_at FROM auth_codes "
            "WHERE hash = ? AND consumed = 0",
            "refresh_token": "SELECT client_id, expires_at FROM refresh_tokens "
            "WHERE hash = ? AND revoked = 0",
        }.get(grant_type)
        if sql is None:
            return None
        with self._lock:
            row = self._db.execute(sql, (sha256_hex(value),)).fetchone()
            return str(row[0]) if row is not None and row[1] > self._clock() else None

    # --- tokens ----------------------------------------------------------------

    def _insert_access(self, family_id: str, record: TokenRecord, now: float) -> str:
        token = generate_token()
        self._db.execute(
            "INSERT INTO access_tokens (hash, family_id, client_id, resource, expires_at) "
            "VALUES (?,?,?,?,?)",
            (
                sha256_hex(token),
                family_id,
                record.client_id,
                record.resource,
                now + ACCESS_TOKEN_TTL_S,
            ),
        )
        return token

    def _insert_refresh(self, family_id: str, record: TokenRecord, now: float) -> str:
        token = generate_token()
        self._db.execute(
            "INSERT INTO refresh_tokens (hash, family_id, client_id, resource, expires_at, "
            "consumed_at, revoked) VALUES (?,?,?,?,?,NULL,0)",
            (
                sha256_hex(token),
                family_id,
                record.client_id,
                record.resource,
                now + REFRESH_TOKEN_TTL_S,
            ),
        )
        return token

    def issue_token_pair(self, record: TokenRecord) -> IssuedTokens:
        """New refresh family plus an access token bound to it."""
        with self._lock:
            now = self._clock()
            family_id = generate_id()
            refresh = self._insert_refresh(family_id, record, now)
            access = self._insert_access(family_id, record, now)
            return IssuedTokens(access, refresh, ACCESS_TOKEN_TTL_S)

    def verify_access_token(self, token: str) -> TokenRecord | None:
        with self._lock:
            row = self._db.execute(
                "SELECT client_id, resource, expires_at FROM access_tokens WHERE hash = ?",
                (sha256_hex(token),),
            ).fetchone()
            if row is None or row[2] <= self._clock():
                return None
            return TokenRecord(row[0], row[1])

    def redeem_refresh_token(self, token: str, client_id: str) -> IssuedTokens | None:
        """Rotate: first use issues a new pair; a retry inside the grace window
        replays it; any later reuse revokes the whole family.

        The token must belong to ``client_id`` (the authenticated client): another client's token
        is rejected before anything changes, so it is neither consumed nor revoked."""
        digest = sha256_hex(token)
        with self._lock:
            now = self._clock()
            row = self._db.execute(
                "SELECT family_id, client_id, resource, expires_at, consumed_at, revoked "
                "FROM refresh_tokens WHERE hash = ?",
                (digest,),
            ).fetchone()
            if row is None or row[5] or row[3] <= now:
                return None
            family_id, owner, resource, _, consumed_at, _ = row
            if owner != client_id:
                return None
            if consumed_at is not None:
                cached = self._grace.get(digest)
                if now - consumed_at <= REFRESH_GRACE_S and cached and cached[1] > now:
                    return cached[0]
                self._revoke_family(family_id)
                return None
            self._db.execute(
                "UPDATE refresh_tokens SET consumed_at = ? WHERE hash = ?", (now, digest)
            )
            record = TokenRecord(owner, resource)
            issued = IssuedTokens(
                self._insert_access(family_id, record, now),
                self._insert_refresh(family_id, record, now),
                ACCESS_TOKEN_TTL_S,
            )
            self._grace[digest] = (issued, now + REFRESH_GRACE_S)
            self._grace = {k: v for k, v in self._grace.items() if v[1] > now}
            return issued

    def _revoke_family(self, family_id: str) -> None:
        self._db.execute("UPDATE refresh_tokens SET revoked = 1 WHERE family_id = ?", (family_id,))
        self._db.execute("DELETE FROM access_tokens WHERE family_id = ?", (family_id,))

    def revoke_family_of(self, token: str) -> int:
        """Revoke only the token family that ``token`` (access or refresh) belongs to.

        Returns the number of rows affected (revoked refresh tokens plus deleted
        access tokens); 0 when the token is unknown. Other families, so the
        owner's claude.ai connector, are untouched.
        """
        digest = sha256_hex(token)
        with self._lock:
            row = (
                self._db.execute(
                    "SELECT family_id FROM access_tokens WHERE hash = ?", (digest,)
                ).fetchone()
                or self._db.execute(
                    "SELECT family_id FROM refresh_tokens WHERE hash = ?", (digest,)
                ).fetchone()
            )
            family_id: str | None = row[0] if row is not None else None
            if family_id is None:
                return 0
            count = self._db.execute(
                "UPDATE refresh_tokens SET revoked = 1 WHERE family_id = ? AND revoked = 0",
                (family_id,),
            ).rowcount
            count += self._db.execute(
                "DELETE FROM access_tokens WHERE family_id = ?", (family_id,)
            ).rowcount
            self._grace.clear()
            return count

    def revoke_client(self, client_id: str) -> int:
        """Delete every pending request, code, access token and refresh token bound to
        ``client_id`` (all families, also the consumed and revoked rows). Other clients are
        untouched. Returns the row count."""
        with self._lock:
            count = 0
            for table in ("pending_authz", "auth_codes", "access_tokens", "refresh_tokens"):
                count += self._db.execute(
                    f"DELETE FROM {table} WHERE client_id = ?", (client_id,)
                ).rowcount
            self._grace.clear()
            return count

    def revoke_all(self) -> int:
        """Delete every pending request, code and token. Returns the row count."""
        with self._lock:
            count = 0
            for table in ("pending_authz", "auth_codes", "access_tokens", "refresh_tokens"):
                count += self._db.execute(f"DELETE FROM {table}").rowcount
            self._grace.clear()
            return count
