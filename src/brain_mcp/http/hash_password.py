"""``brain-mcp-hash-password``: print an ADMIN_PASSWORD_HASH, never the password."""

from __future__ import annotations

import getpass
import sys

from .crypto import hash_password


def main() -> None:
    if sys.stdin.isatty():
        password = getpass.getpass("Password: ")
        if getpass.getpass("Repeat: ") != password:
            raise SystemExit("Passwords do not match.")
    else:
        password = sys.stdin.readline().rstrip("\r\n")
    if not password:
        raise SystemExit("Empty password.")
    print(hash_password(password))


if __name__ == "__main__":
    main()
