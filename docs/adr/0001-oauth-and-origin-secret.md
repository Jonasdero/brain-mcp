# ADR 0001: Single-user OAuth 2.1 gateway and the origin secret

Status: accepted

## Context

The server is reached from claude.ai (web and mobile) and Claude Code over the internet and gives access to
one person's private notes. The design requires single-user OAuth 2.1 with a static client, PKCE S256 and
no dynamic client registration. A secret-in-the-URL MVP is not allowed. The server can run on a host
behind two proxies: a front proxy that terminates TLS and a proxy on the host. A direct request to the
host must not reach the OAuth form or `/mcp`.

## Decision

1. **The gateway is ported from an earlier OAuth implementation** (`src/brain_mcp/http/`). Static client (`OAUTH_CLIENT_ID` and a client secret), authorization
   code with PKCE S256 only, redirect URIs exactly `https://claude.ai/api/mcp/auth_callback` and, for Claude Code, one fixed loopback callback
   `http://localhost:33418/callback` (`claude mcp add --callback-port 33418`; no other port or path), origin allowlist
   `https://claude.ai`, access token 1 h, refresh token 30 days with rotation, admin consent by scrypt
   password (N >= 32768), no dynamic client registration, no `/register`.
2. **Exact paths, everything else 404:** `/mcp` (POST; GET and DELETE 405), `/authorize`, `/token`, the
   `/.well-known/oauth-*` documents, `/` and the icons. There is no `/healthz` and no `/sse`.
3. **Stateless Streamable HTTP**, no session idle timeout: a restart or a redeploy never breaks a connected
   client, tools never disappear from a session.
4. **Origin secret.** The front proxy adds the header `X-Main-Auth` (a 64 character random value); the
   server answers 403, before any routing, to every request without exactly that value (constant-time
   compare). The proxy on the host can be reachable on a public address of the host, so without this check a
   direct request would get the OAuth form. It is mandatory: there is no "check off" mode. The container healthcheck sends the
   header read from the secrets volume.
5. **Rate limits** live in two places: per client address in the front proxy (for example `/authorize` and
   `/token` 10 per minute, everything else 120 per minute; when the host proxy replaces `X-Forwarded-For`, only
   the front proxy sees the real client) and per bearer and per client credential inside the server.
   `TRUST_PROXY_HOPS=0`: the configuration never claims hops that do not exist.
6. **Logs** carry kinds, codes and counts only: no request path, query, header, token or body, no access log
   (tests and `scripts/smoke.sh` check this).
7. **Where the secrets live:** files, not environment variables (ADR 0002).

## Consequences

- A connected client survives restarts. Rotating the client secret signs the connector out.
- A request that bypasses the front proxy (direct to the host) gets 403 and nothing else.
- The front proxy is a dependency of every request; its outage is an outage of the connector (accepted).
