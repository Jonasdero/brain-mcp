"""Password hashing (scrypt) and token primitives for the OAuth AS.

Stdlib only. Never logs a value it handles; callers must not either.
Hash format (ported from an earlier OAuth implementation): ``scrypt$N$r$p$saltB64$hashB64``.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass

#: Minimum scrypt cost N enforced at startup (2**15).
MIN_SCRYPT_N = 32768
_KEYLEN = 32

#: RFC 7636 code_verifier format.
CODE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")


@dataclass(frozen=True)
class ScryptHash:
    n: int
    r: int
    p: int
    salt: bytes
    hash: bytes


def _maxmem(n: int, r: int, p: int) -> int:
    return 128 * n * r * p * 2


def parse_scrypt_hash(stored: str) -> ScryptHash:
    """Parse ``scrypt$N$r$p$salt$hash``. Errors never include the input."""
    parts = stored.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        raise ValueError("admin_password_hash: malformed format")
    try:
        n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
    except ValueError:
        raise ValueError("admin_password_hash: malformed numeric parameters") from None
    if n < 2 or n & (n - 1) or r < 1 or p < 1:
        raise ValueError("admin_password_hash: malformed numeric parameters")
    try:
        salt = base64.b64decode(parts[4], validate=True)
        digest = base64.b64decode(parts[5], validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("admin_password_hash: malformed base64") from None
    if not salt or not digest:
        raise ValueError("admin_password_hash: malformed base64")
    return ScryptHash(n, r, p, salt, digest)


def hash_password(password: str, *, n: int = MIN_SCRYPT_N, r: int = 8, p: int = 1) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode(), salt=salt, n=n, r=r, p=p, maxmem=_maxmem(n, r, p), dklen=_KEYLEN
    )
    return (
        f"scrypt${n}${r}${p}${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"
    )


def verify_password(password: str, stored: str | ScryptHash) -> bool:
    parsed = parse_scrypt_hash(stored) if isinstance(stored, str) else stored
    candidate = hashlib.scrypt(
        password.encode(),
        salt=parsed.salt,
        n=parsed.n,
        r=parsed.r,
        p=parsed.p,
        maxmem=_maxmem(parsed.n, parsed.r, parsed.p),
        dklen=len(parsed.hash),
    )
    return hmac.compare_digest(candidate, parsed.hash)


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def sha256_hex(value: str) -> str:
    """The only form in which a token or code is ever persisted."""
    return hashlib.sha256(value.encode()).hexdigest()


def generate_token() -> str:
    return secrets.token_urlsafe(32)


def generate_id() -> str:
    return secrets.token_urlsafe(16)


def verify_pkce_s256(verifier: str, challenge: str) -> bool:
    digest = hashlib.sha256(verifier.encode()).digest()
    computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    return constant_time_equals(computed, challenge)
