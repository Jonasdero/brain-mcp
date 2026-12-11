# ADR 0009: Public OAuth client for Nod

Status: proposed.

## Context

The Nod agent connects to MCP servers as a standard OAuth 2.1 public client. It sends only its
`client_id` (`token_endpoint_auth_method` `none`) and uses PKCE S256. Its redirect URI is
`http://localhost:4310/api/apps/callback`. Nod cannot keep a client secret, so the confidential clients of
ADR 0001 and ADR 0007 do not fit.

## Decision

1. An optional third static client. The env `PUBLIC_OAUTH_CLIENT_ID` switches it on. Empty or unset means
   off: the id is then an unknown client. The id has 1 to 64 characters of `A-Z a-z 0-9 . _ -` and must
   differ from `OAUTH_CLIENT_ID` and `HERMES_OAUTH_CLIENT_ID`. The server refuses to start otherwise.
2. Its redirect URIs come from `PUBLIC_REDIRECT_URIS` (comma list, exact match, default
   `http://localhost:4310/api/apps/callback`). They are valid for the public client only. A URI of the
   claude.ai client (`ALLOWED_REDIRECT_URIS`) or the Hermes client stops the start. When the client is on,
   the list must have at least one entry, and each entry must be `https`, or `http` on `localhost`,
   `127.0.0.1` or `[::1]`. The host part must be a plain host name or IP address with an optional port: no
   credentials, no wildcard, no whitespace and no fragment (also no empty `#`). The origin goes into the
   `form-action` of the login page, so a URI must not be able to add CSP syntax. The server refuses to
   start otherwise.
3. `/token` identifies the public client by the form `client_id` alone. An absent or empty `client_secret`
   is accepted. A non-empty `client_secret` or HTTP Basic authentication with its id gets
   `401 invalid_client`. PKCE S256 stays mandatory, as for every client.
4. Codes and refresh tokens stay bound to the client id that they were issued to. The public client cannot
   redeem a code or a refresh token of another client, and the other clients cannot redeem its codes or
   refresh tokens (`400 invalid_grant`). The server checks the owner before it consumes a code, so a
   request with another client's id does not burn the code. Anyone can send the public id, so this
   matters for every client.
5. The public client id is no credential. A token request with the public id and a live code or refresh
   token of the public client uses the bucket of that client. Without one, the request counts against the
   per-IP bucket of anonymous requests. So an anonymous flood cannot lock the public client out of its own
   grants, and a flood with the public id cannot use up the bucket of any client.
6. The metadata lists `none` in `token_endpoint_auth_methods_supported` only while the public client is on.
7. The policy is `NOD_POLICY`: the rights of `HERMES_POLICY` (ADR 0007), so every enabled tool and the
   configured writable folders, under its own name `nod`. Usage statistics (ADR 0008), the write log and
   the write budget count the public client on its own. The policy comes from the token's client id, as
   for the other clients.
8. No dynamic client registration. The admin password does not change. The consent page now names the
   requesting client id (HTML-escaped) and the origin of the redirect URI, for every client.

## Why this is safe

- Every sign-in needs the admin password on the consent page. A party that knows the client id but not the
  password gets no code.
- PKCE S256 binds the code to the verifier of the party that started the sign-in. An intercepted code is
  useless without the verifier.
- The redirect URIs are fixed loopback URIs that match exactly. The server never sends a code to a host
  that the owner did not configure.
- The login page `form-action` lists only the redirect origins of the client at hand (unchanged).

## Risks

- The admin password becomes the only factor for new tokens with the public id. For the confidential
  clients, a token also needs the client secret. For the public client, a party that knows the password can
  sign in from its own loopback port with its own PKCE pair and get tokens. Keep the password strong and
  rotate it after a suspected leak.
- A refresh token of the public client works without a secret. A party that steals one from the machine of
  Nod can refresh it for up to 30 days, until a reuse detection or a revocation stops the family.
- Refresh rotation has a grace window of 60 s (`REFRESH_GRACE_S`). A retry with the same refresh token
  inside the window returns the same successor pair and does not revoke the family. A party that steals
  a refresh token and presents it inside that window gets the same pair as Nod without a reuse alarm.
- Any local process that listens on port 4310 of the machine that signs in (for example, when Nod does not
  run) can receive the code. It still needs the PKCE verifier to redeem it.

## Revocation

- `brain-mcp-revoke-tokens --client public` deletes every code and token of the public client.
  The claude.ai and Hermes clients stay signed in.
- Unset `PUBLIC_OAUTH_CLIENT_ID` and deploy: the client is off and its tokens answer 401. This only hides
  the tokens. They stay in the database, and when the same id is set again, they work again.
- After a leak, run `brain-mcp-revoke-tokens --client public`, or switch the client on again with a
  new id. Unsetting the env alone is not enough.
- Never reuse a retired client id as `PUBLIC_OAUTH_CLIENT_ID`. The tokens of the old client stay in the
  database and become valid again for the public client. Before you retire an id, revoke its tokens
  (`brain-mcp-revoke-tokens --client hermes|public` while its env is still set, or `brain-mcp-revoke-tokens --all`).
