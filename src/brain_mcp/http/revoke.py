"""``brain-mcp-revoke-tokens``: revoke OAuth tokens. Prints only counts, never a token.

``--token-stdin``  revoke only the family of the token read from stdin (what
                   verify-deploy.sh and call-tool.sh use for their own test tokens)
``--client hermes`` delete every code and token bound to the Hermes client (its id is the
                   env HERMES_OAUTH_CLIENT_ID of the server); claude.ai stays signed in
``--client public`` the same for the public client (env PUBLIC_OAUTH_CLIENT_ID, ADR 0009)
``--all``          delete every code and token, which also logs out the owner's
                   claude.ai connector (incident response only)
Without an option it refuses and does nothing.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence

from .store import Store

#: ``--client`` value -> the server env that holds that client's id.
CLIENT_ENV = {"hermes": "HERMES_OAUTH_CLIENT_ID", "public": "PUBLIC_OAUTH_CLIENT_ID"}


def main(argv: Sequence[str] | None = None, stdin: str | None = None) -> int:
    parser = argparse.ArgumentParser(prog="brain-mcp-revoke-tokens", description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--client",
        choices=tuple(CLIENT_ENV),
        help="revoke every code and token of one client only (claude.ai stays signed in)",
    )
    group.add_argument("--all", action="store_true", help="revoke every token (logs out claude.ai)")
    group.add_argument(
        "--token-stdin",
        action="store_true",
        help="revoke only the family of the access or refresh token read from stdin",
    )
    args = parser.parse_args(argv)
    if not (args.all or args.token_stdin or args.client):
        print(
            "Refusing to revoke without an explicit option.\n"
            "  --token-stdin  revoke only the family of one token (token on stdin)\n"
            "  --client hermes|public  revoke every token of that client only\n"
            "  --all          revoke EVERY token; the claude.ai connector must authorize again",
            file=sys.stderr,
        )
        return 2
    client_id = ""
    if args.client:
        env_name = CLIENT_ENV[args.client]
        client_id = (os.environ.get(env_name) or "").strip()
        if not client_id:
            print(f"{env_name} is not set: no {args.client} client.", file=sys.stderr)
            return 2
    token = ""
    if args.token_stdin:
        token = (sys.stdin.read() if stdin is None else stdin).strip()
        if not token:
            print("No token on stdin.", file=sys.stderr)
            return 2
    store = Store(os.path.join(os.environ.get("DATA_DIR") or "/data", "auth.db"))
    try:
        if args.all:
            print(f"Revoked {store.revoke_all()} row(s).")
        elif args.client:
            print(f"Revoked {store.revoke_client(client_id)} row(s) of the {args.client} client.")
        else:
            print(f"Revoked {store.revoke_family_of(token)} row(s) of one token family.")
    finally:
        store.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
