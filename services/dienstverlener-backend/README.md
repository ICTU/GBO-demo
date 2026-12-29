# dienstverlener-backend

The server-side half of a demo service provider. Compose runs it twice: as
`dienstverlener-backend` for Hypotheek-BV (peer `…0300`, `QUERY_KIND=bd`) and as
`ir-backend` for the Installatie Register (peer `…1000`, `QUERY_KIND=lvg`). With
profile `integrator` it also runs as `integrator-backend`
([`docs/integrator.md`](../../docs/integrator.md)). Its frontend
(`dienstverlener-mock`, `keyper-mock`) reaches it only through the Vite proxy at
`/api`; the backend reaches everything else through its own FSC Outway.

## Endpoints

| Route                        | What it does                                                                                                                     |
| ---------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| `POST /api/consent/start`    | Pushes a consent request to the consent portal and answers with the URL the browser goes to                                      |
| `POST /api/consent/complete` | Takes what the browser brought back from the portal and, for a code, exchanges it for the consent token                          |
| `POST /api/dvtp/query`       | Asks the source under a consent: the token in the body, or else the one in the session, refreshed first when it nears its expiry |
| `GET /health`                | Health check                                                                                                                     |

### Asking for consent

`POST /api/consent/start` with
`{"service": "…", "scopes": ["…"], "valid_until": "…"}` (`valid_until` optional)
pushes a request (RFC 9126) to `POST /par` of the consent portal's FSC service
`consent-authorization`, through the Outway. The request carries
`response_type=code`, `client_id` (`CONSENT_CLIENT_ID`, the provider's own Peer
ID), `service`, `scope`, `redirect_uri` (`CONSENT_REDIRECT_URI`), a random
`state` and an S256 PKCE `code_challenge`. It sends no `client_name` or
`purpose`: the consent screen shows those from the provider's registration. The
answer is
`{"redirect_to": "<portal>/toestemming/start?client_id=…&request_uri=…"}`, and
the response sets the session cookie. A refusal by the portal keeps its OAuth
`error` and `reason`. The backend returns `400` for an unknown data set, a data
set outside the service's registration (`SCOPE_NOT_REGISTERED`), an unregistered
service or a missing field. It returns `500` for a fault in the provider's
registration or configuration (`unauthorized_client`, `invalid_client`,
`RETURN_URL_NOT_REGISTERED`) and `503` for `temporarily_unavailable`. An
unreachable portal or a `server_error` from the portal results in `502`.

`POST /api/consent/complete` with `{"code": "…", "state": "…"}` or
`{"error": "…", "state": "…"}` ends the request pending in the session. The
state must match; otherwise `400 state_mismatch` and the request stays pending.
A code is exchanged at `POST /token` with the PKCE verifier; the consent token
goes into the session, with the refresh token and the moment the consent token
expires (from `expires_in`), when the portal sends them. The answer is
`{"outcome": "granted", "consent_id": "…", "scopes": [...]}`,
`{"outcome": "denied"}` (`access_denied`) or `{"outcome": "failed"}`
(`server_error` or any other error), each with `200`. A failed exchange is
`code_exchange_failed`, with the portal's error as `reason`: refused by the
portal, its status follows the start's rules (`invalid_grant` is `400`,
`server_error` is `502`); an unreachable portal is `502`. No answer carries the
consent token. A granted consent goes into a new session with a new cookie, and
the old session is deleted, so an id known before the grant (a planted cookie,
for example) never gets the token.

The session is an HttpOnly cookie `consent_session_<CONSENT_CLIENT_ID>` with
`SameSite=Lax` and `Path=/api`, `Secure` when `CONSENT_REDIRECT_URI` is https.
The name includes the peer because a browser does not tell cookies of two ports
on one host apart. Calls to the Outway carry the trace context (`traceparent`).

`SameSite=Lax` does not stop pages on other ports of the same host, or on
sibling subdomains: they are the same site, and the browser sends the cookie
along. So start, complete and a query that uses the session's token must have
`Content-Type: application/json` (otherwise `415`), which another origin cannot
send without a CORS preflight that these routes do not pass; and when the
browser sends `Sec-Fetch-Site`, it must be `same-origin` (otherwise `403`). A
query with its own `consent_token` in the body is not affected. Start and
complete bodies are limited to 64 KiB.

### Refreshing the consent token

The consent token (the proof) is short-lived; the consent itself holds much
longer. Before a query uses the session's token, the backend checks when it
expires. Within one minute of that moment (`DefaultRefreshMargin` in
`consentrequest`: well above the 30 seconds of clock skew the source's PDP
allows, so a token on its way is not refused as expired), it first asks the
portal for a new one: `POST /token` with `grant_type=refresh_token`, the
session's `refresh_token` and `client_id`, through the Outway, so the portal
knows the provider by its FSC peer (RFC 6749 §6). The session keeps the new
token and its expiry; the refresh token stays the same, because the portal does
not rotate it. The refresh happens on use, not in the background: a session
nobody asks with costs no refreshes. Two queries at the same time may both
refresh; each gets a valid token and the session keeps the one that holds
longest. The log line `consent token refreshed` names the consent and the new
expiry, never a token.

- **`invalid_grant`**: the consent was revoked or has ended. The consent leaves
  the session, nothing is asked, and the query (and every later one in that
  session) answers `403` with
  `{"allowed": false, "error": "consent_ended", "error_description": "…"}`. The
  frontends then show "De toestemming is beëindigd. Vraag opnieuw toestemming."
  with a button that starts a new consent request.
- **Portal unreachable** (or any other refusal): the current token is used until
  it expires (log line
  `consent token refresh failed; using the current token until it expires`);
  after that the query answers `502` `consent_portal_unavailable`, and the next
  query tries again.

A consent without a refresh token or without `expires_in` (a portal that does
not send them) is used as it is, until the source refuses it.

The consent token goes to the source as `Authorization: Bearer <token>` (NL GOV
OAuth profile §4.2); FSC passes it on unchanged.

Demo shortcuts:

- Sessions, with their consent and refresh tokens, live in memory for 12 hours
  from their creation, so the backend keeps a refresh token no longer than that,
  even when the consent holds for 90 days; a real provider keeps it per consent,
  server-side; a restart drops them and the backend runs as one replica. A start
  does not extend a session, although it sets the cookie for 12 hours again, so
  a request started late in a session's life can find the session gone at its
  return (`no_pending_request`). Anyone can create sessions and nothing caps
  their number; expired ones are swept at most once a minute. A real deployment
  keeps sessions in a shared store, with a limit per client.
- The demo serves every provider's frontend on one host, so the browser sends
  each provider's session cookie to every frontend's `/api` proxy, and a
  co-hosted provider could replay another's cookie against that provider's
  backend. A real deployment gives each provider its own origin.

## Configuration

| Variable                                                     | Default                                 | Meaning                                                                                                       |
| ------------------------------------------------------------ | --------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| `PORT`                                                       | `4006`                                  | Listen port                                                                                                   |
| `QUERY_KIND`                                                 | `bd`                                    | Which question the source gets: `bd` or `lvg`                                                                 |
| `OUTWAY_URL`, `OUTWAY_PATH`                                  | `http://hv-outway:8080`, `/bri/graphql` | The source, through the Outway                                                                                |
| `CONSENT_CLIENT_ID`                                          | unset                                   | The provider's exact Peer ID (20 ASCII letters or digits, case preserved); unset turns the consent routes off |
| `CONSENT_REDIRECT_URI`                                       |                                         | A return location registered for the peer in the onboarding register (exact match)                            |
| `CONSENT_PORTAL_URL`                                         |                                         | Public address of the consent portal                                                                          |
| `CONSENT_AUTHORIZATION_URL`                                  |                                         | `consent-authorization` through the Outway, e.g. `http://hv-outway:8080/consent-authorization`                |
| `LDV_LOGBOOK_URL`, `LDV_WRITE_TOKEN`, `LDV_NEXT_LOGBOOK_IDS` |                                         | The provider's own logbook                                                                                    |
| `DEV_PORTAL_BACKEND_URL`                                     |                                         | Dev-portal timeline (best effort)                                                                             |

With `CONSENT_CLIENT_ID` set, the other three `CONSENT_*` variables must be
absolute URLs or the service does not start.

## Tests

```sh
go vet ./... && go test -race ./...
golangci-lint run --config ../../.golangci.yml ./...
```
