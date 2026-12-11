# ADR 0002: Secrets are files in a volume; the deploy key never leaves it

Status: accepted

## Context

The design forbids a secret in the environment of a long-running process, in argv, in a log or in a
commit. The server needs four secrets: the OAuth client secret, the admin password hash, the origin secret
and the ssh deploy key for the vault repository. Environment variables are visible through
`docker inspect` and in the database and UI of a hosting platform.

## Decision

1. All four are files in the named volume `brain_secrets`, mounted at `/secrets`:
   `oauth_client_secret`, `admin_password_hash`, `origin_secret`, `deploy_key` (+ `deploy_key.pub`). The
   server mounts the volume **read-only**. Mode 0600, owner uid 10001, directory 0700.
2. **The server refuses to start** when `GIT_SSH_KEY`, `GIT_SSH_COMMAND`, `OAUTH_CLIENT_SECRET`,
   `ADMIN_PASSWORD_HASH`, `BRAIN_MAIN_AUTH` or `X_MAIN_AUTH` is in its environment, or when a secret file is
   too open, owned by someone else, a symlink or malformed. Errors name the variable or file, never a value.
   `scripts/check_compose.py` and `scripts/smoke.sh` check both.
3. **Until all three gateway files exist** the server answers 503 and the healthcheck is red; it polls the
   directory every 10 s and serves the same request with 200 as soon as the files exist, without a restart.
   This lets the first deploy come before the secrets (the volume exists only after the first deploy).
4. **Installation by stdin only.** The operator pipes each value into a one-shot container
   of the production image (`brain-mcp-install-secret <name>`, `--network none`, `--read-only`, `--memory 256m`,
   `--rm`, label `brain-mcp.ops=install`, uid 10001). The tool validates the value, writes a temporary file
   with mode 0600, flushes and renames it over the target, and prints only `INSTALLED <name>`. It refuses to
   run as root, refuses other names (the deploy key is not installable) and never echoes a value. The
   operator keeps the only copy outside the volume in a private credentials store.
5. **The deploy key is generated inside the volume** (a one-shot container of the image, `ssh-keygen -t ed25519 -N ''`, no network). Only the public key and its fingerprint leave the
   volume. The script never replaces an existing key.
6. **One key pair for both releases.** Release 1 registers the public key on the vault repository as a
   read-only deploy key; release 2 deletes that registration and adds the same public key with write access
   (GitHub cannot change `read_only`). No new key material, no private key transfer. Write access comes
   only after a security review of the write tools without open findings.
7. **Host keys of GitHub are pinned** in `docker/github_known_hosts` (ed25519, ecdsa, rsa for `github.com` and
   `[ssh.github.com]:443`), copied read-only into the image; ssh runs with `StrictHostKeyChecking=yes`.
   Before a deploy, the operator compares the keys that the host receives with the pin.
8. The deployment environment holds **only non-secret configuration** (`PUBLIC_BASE_URL`, `OAUTH_CLIENT_ID`, `REPO_URL`,
   `REPO_BRANCH`, `GIT_AUTHOR_NAME`, `GIT_AUTHOR_EMAIL`, `WRITE_TOOLS_ENABLED`, `WRITE_ALLOWED_PREFIXES`,
   `TRUST_PROXY_HOPS`, `TZ`), as literal runtime values, never as build arguments.

## Consequences

- Rotating a secret means installing a new file and redeploying (the server reads the files once per start).
  After a rotation of the client secret, revoke all tokens (`brain-mcp-revoke-tokens --all`).
- A volume loss loses the deploy key (generate and register a new one) and the secrets (install again). The
  repository clone and the index are caches and are rebuilt.
