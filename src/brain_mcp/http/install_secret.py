"""``brain-mcp-install-secret``: install one secret file into the secrets volume.

Runs as a one-shot container of the production image (docs/SELF_HOSTING.md, step 3), as
the server user, with the volume mounted read-write and no network. The value comes from stdin,
never from an argument or the environment, and is never printed. The file is written to a
temporary name in the same directory with mode 0600, flushed, then renamed over the target, so
the running server (which re-reads the directory until all files exist) never sees a partial
file. Only the secrets of the OAuth gateway can be installed (the three required ones and the
optional ``hermes_oauth_client_secret`` of the second client, ADR 0007); the deploy key is
generated inside the volume by ``ssh-keygen`` (step 4).

``--if-missing``  keep an existing file and do not read stdin (prints ``EXISTS <name>``)
``--list``        print ``<name> present mode=0600`` or ``<name> missing`` for each secret (the optional
                  Hermes secret only when it is present)
``--remove``      delete the optional Hermes secret file (the three required secrets are never removed)
"""

from __future__ import annotations

import argparse
import contextlib
import os
import re
import stat
import sys
import tempfile
from collections.abc import Sequence

from .config import (
    FILE_CLIENT,
    FILE_HASH,
    FILE_HERMES,
    FILE_ORIGIN,
    MIN_SECRET_LENGTH,
    OPTIONAL_SECRET_FILES,
    SECRET_FILES,
)
from .crypto import MIN_SCRYPT_N, parse_scrypt_hash

# Letters, digits and the characters of base64 and hex: safe in a header, in YAML and in a file.
_PLAIN_RE = re.compile(rf"^[A-Za-z0-9+/=_.~-]{{{MIN_SECRET_LENGTH},512}}$")


def _validate(name: str, value: str, min_scrypt_n: int) -> str | None:
    """None if the value is acceptable for the secret, else a message that names no value."""
    if name == FILE_HASH:
        try:
            parsed = parse_scrypt_hash(value)
        except ValueError as exc:
            return str(exc)
        if parsed.n < min_scrypt_n:
            return f"scrypt N must be >= {min_scrypt_n}"
        return None
    if not _PLAIN_RE.match(value):
        return (
            f"must be {MIN_SECRET_LENGTH} to 512 characters of A-Z a-z 0-9 + / = _ . ~ - "
            "(no spaces, no line breaks)"
        )
    return None


def _write_atomic(directory: str, name: str, value: str) -> None:
    # A unique temporary name: a leftover of a killed earlier run never blocks a new install.
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=f".{name}.", suffix=".tmp")
    os.fchmod(fd, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(value + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, os.path.join(directory, name))
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise
    dir_fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _list(directory: str) -> int:
    for name in (*SECRET_FILES, *OPTIONAL_SECRET_FILES):
        try:
            st = os.lstat(os.path.join(directory, name))
        except FileNotFoundError:
            if name in SECRET_FILES:
                print(f"{name} missing")
            continue
        print(f"{name} present mode={stat.S_IMODE(st.st_mode):04o} uid={st.st_uid}")
    return 0


def main(argv: Sequence[str] | None = None, stdin: str | None = None) -> int:
    parser = argparse.ArgumentParser(prog="brain-mcp-install-secret", description=__doc__)
    parser.add_argument(
        "name", nargs="?", help=f"one of: {', '.join((*SECRET_FILES, *OPTIONAL_SECRET_FILES))}"
    )
    parser.add_argument(
        "--dir", default="/secrets", help="the secrets directory (default /secrets)"
    )
    parser.add_argument("--if-missing", action="store_true", help="keep an existing file")
    parser.add_argument("--list", action="store_true", help="show which secrets are installed")
    parser.add_argument(
        "--remove", action="store_true", help=f"delete the optional secret {FILE_HERMES}"
    )
    parser.add_argument("--min-scrypt-n", type=int, default=MIN_SCRYPT_N, help=argparse.SUPPRESS)
    parser.add_argument("--allow-root", action="store_true", help=argparse.SUPPRESS)  # tests only
    args = parser.parse_args(argv)
    if args.list:
        return _list(args.dir)
    if args.name not in (FILE_CLIENT, FILE_HASH, FILE_ORIGIN, FILE_HERMES):
        known = ", ".join((*SECRET_FILES, *OPTIONAL_SECRET_FILES))
        print(f"Unknown secret name; use one of: {known}", file=sys.stderr)
        return 2
    if os.getuid() == 0 and not args.allow_root:
        print("Refusing to run as root: the files must belong to the server user.", file=sys.stderr)
        return 2
    if not os.path.isdir(args.dir):
        print("The secrets directory does not exist.", file=sys.stderr)
        return 2
    if args.remove:
        if args.name not in OPTIONAL_SECRET_FILES:
            print("Only an optional secret can be removed.", file=sys.stderr)
            return 2
        try:
            os.unlink(os.path.join(args.dir, args.name))
        except FileNotFoundError:
            print(f"ABSENT {args.name}")
            return 0
        print(f"REMOVED {args.name}")
        return 0
    if args.if_missing and os.path.lexists(os.path.join(args.dir, args.name)):
        print(f"EXISTS {args.name}")
        return 0
    value = (sys.stdin.read() if stdin is None else stdin).strip("\r\n")
    error = _validate(args.name, value, args.min_scrypt_n)
    if error:
        print(f"{args.name}: {error}", file=sys.stderr)
        return 2
    _write_atomic(args.dir, args.name, value)
    print(f"INSTALLED {args.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
