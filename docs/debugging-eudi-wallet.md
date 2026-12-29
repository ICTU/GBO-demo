# Debugging the EUDI wallet flow

A runbook for when scanning a QR does not produce a credential. The failure that
costs the most time is a certificate the wallet does not trust: the wallet
cannot report that one to us at all.

Read the triage first. Almost every wrong turn comes from diagnosing before
establishing how far the wallet got.

## 1. Triage: how far did the wallet get

The credential issuer logs what a wallet sends, and its timeline lists the
sessions:

```bash
docker compose logs --timestamps --no-log-prefix eudi-credential-issuer | tail -40
curl -s http://localhost:9431/demo/events \
  | jq -r '.events[] | [.at,.kind,.provider,.profile,.wallet_provider // "",.error // "",.error_description // ""] | @tsv' | tail -20
```

| what you see                                    | meaning                                                                    | look at                                                                                                                         |
| ----------------------------------------------- | -------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| **nothing**                                     | the wallet never reached us, or it fetched the request and could not go on | reachability (§3), then trust anchors (§4) — this is the silent one                                                             |
| **`disclosure ended by the wallet`**            | the wallet posted an error or a refusal                                    | the `error` in the line; a dismissed screen or no credential (§5)                                                               |
| **`disclosure refused`**                        | the wallet disclosed, and we refused it                                    | `error_description`; `no_data` means the source has no data                                                                     |
| **`session_started`**, no `token_issued`        | the offer was made, the wallet did not redeem it                           | on `eudi`: was "Kaart ophalen" pressed on the page in the browser; then trust anchors for the issuer (§4), public metadata (§2) |
| **`token_refused`** or **`credential_refused`** | the wallet asked, and we refused                                           | `error` and `error_description` of the event                                                                                    |
| **`credential_issued`**, no card                | the wallet refused what it got                                             | trust anchors for the issuer (§4), the app's error screen (§6)                                                                  |

The issuer does not log a fetched request, so the first row covers two cases.
Tell them apart with the access log of the tunnel or proxy: a GET on
`/<provider>/<profile>/vp/<offer>/request` means that the wallet reached us.

## 2. Is the issuer correct? Verify it in one step

Take the link the QR code holds and fetch the signed request the way the wallet
does, over the public URL. No phone needed:

```bash
set -a; . ./.env; set +a
curl -s "${ISSUER_PUBLIC_URL%/}/disclosure-offers" \
  | jq '.[] | {provider, key, profiles: (.profiles | map_values(.request_uri))}'
JWT=$(curl -sS "${ISSUER_PUBLIC_URL%/}/belastingdienst/eudi/vp/inkomensverklaring_2024/request")
python3 - "$JWT" <<'PY'
import base64, hashlib, json, sys
h, p, _ = sys.argv[1].strip().split('.')
d = lambda s: json.loads(base64.urlsafe_b64decode(s + '=' * (-len(s) % 4)))
hdr, pay = d(h), d(p)
leaf = base64.b64decode(hdr['x5c'][0])
print('alg', hdr['alg'], ' x5c certs', len(hdr['x5c']))
for k in ('client_id', 'response_uri', 'response_mode', 'aud'):
    print(f'  {k:<14}', pay.get(k))
print('  leaf hash     ', base64.urlsafe_b64encode(hashlib.sha256(leaf).digest()).rstrip(b'=').decode())
print('  dcql          ', json.dumps(pay.get('dcql_query'))[:200])
PY
```

A `503` with `server_error` instead of a request means that the issuer has no
valid PID trust list: it fetches the list from `EUDI_TRUST_PUBLIC_URL`, over the
public route, and does not log that this failed. Check §3, and that
`make publish-trust-lists` ran in the last 30 days.

What must hold:

- `client_id` is `x509_hash:` plus the leaf hash the script prints;
- the leaf is the source's access certificate (`wrpac-chain.pem` in its secrets
  directory) and chains to a reader root the wallet trusts;
- `response_uri` is on the host of `ISSUER_PUBLIC_URL`;
- `aud` is `https://self-issued.me/v2`.

## 3. Reachability

```bash
curl -sS -o /dev/null -w "%{http_code}\n" "${ISSUER_PUBLIC_URL%/}/healthz"
curl -sS -o /dev/null -w "%{http_code}\n" "${EUDI_TRUST_PUBLIC_URL%/}/healthz"
```

Both must answer `200`. `530` is Cloudflare for "tunnel not connected". The
trust host matters as much as the issuer: the wallet fetches the revocation list
of the access certificate there.

The tunnel is **not** started by `make demo-full`; it lives in a separate
compose file. Use:

```bash
COMPOSE_FILE=docker-compose.yml:docker-compose.cloudflare-tunnel.yml make demo-full
```

## 4. The silent failure: a certificate the wallet does not trust

If nothing is logged, the proxy shows that the wallet fetched the request, and
the app shows a generic error with **no organisation name**, the wallet could
not verify our access certificate.

Why it is silent, from `disclosure_session/client.rs` of NL Wallet v0.7.2:

```rust
let (vp_auth_request, certificate) =
    VpAuthorizationRequest::authenticate_request(&jws, trust_anchors.wrpac, &self.crl_verifier).await?;
let response_uri = vp_auth_request.response_uri.clone();   // ← extracted only AFTER
```

`authenticate_request` verifies the certificate chain against the wallet's trust
anchors and checks the revocation list. The `?` returns at once, and
`response_uri` does not exist yet, so the wallet has nowhere to send an error.

The absence of the organisation name confirms it: the app shows the name only
when the certificate was verified.

### Read the wallet's trust list

It is public. No key needed — the JWT payload is plain base64:

```bash
curl -sS --max-time 15 https://static.preproductie.wallet.edi.bzk.nl/config/v1/0 | python3 -c "
import base64, json, sys
from cryptography import x509
p = sys.stdin.read().strip().split('.')[1]
d = json.loads(base64.urlsafe_b64decode(p + '='*(-len(p)%4)))
print(f\"wallet config v{d['version']} ({d['environment']})\")
for label, anchors in (('READER / RP (may request)', d['wrpac_trust_anchors']),
                       ('ISSUER (may issue)',        d['issuer_trust_anchors'])):
    print(f'\n{label}:')
    for b in anchors:
        c = x509.load_der_x509_certificate(base64.b64decode(b))
        print(f\"  {c.subject.rfc4514_string().split(',')[0]:<52} exp {c.not_valid_after_utc.date()}\")
"
```

URL pattern:
`https://static.<environment>.wallet.edi.bzk.nl/config/v1/<key id>`, where the
key id names the key that signs the configuration.

Our reader CA must appear in **`wrpac_trust_anchors`** and our issuer CA in
**`issuer_trust_anchors`**. If one does not, no local change can fix it: the NL
Wallet team maintains that list. The app polls it, so a published fix reaches
devices without an app release. Run the command again to watch the `version`
change.

The EUDI wallets take their trust from the lists on our own trust host, see
[the trust lists](gbo-trust-lists.md).

## 5. The wallet declined

`disclosure ended by the wallet` has two realistic causes:

- the user dismissed a screen;
- **no matching credential.** The NL Wallet deliberately does not answer when an
  attribute is missing, so that a verifier cannot learn of it. The session waits
  until the user taps away, and only then ends.

A third, easy to miss: **every claim the PID carries in plaintext must be
requested.** The NL Wallet rejects a request that omits a claim that is not
selectively disclosable, and it does so before it looks for missing attributes.

The wallet only selects credentials that contain **all** requested claims, so
requesting more to test something makes a credential stop matching and gives a
_different_ silent failure.

## 6. Tracing an app error to its cause

When the issuer looks correct, follow the error text through the sources of the
NL Wallet ([MinBZK/nl-wallet](https://github.com/MinBZK/nl-wallet), at the tag
of the app's version):

1. Grep the exact Dutch string in `wallet_app/lib/l10n/intl_nl.arb` → gives a
   key such as `issuanceRelyingPartyErrorDescription`
2. Grep that key in `*.dart` → the state class (`IssuanceRelyingPartyError`)
3. Follow to `core_error_mapper.dart` → the `FlutterApiErrorType`
4. Grep that variant in `wallet_core/flutter_api/src/errors.rs` → the Rust error
   variants that map to it
5. Grep those variants in `wallet_core/wallet/src/` → the code that raises them

Also tap **"Bekijk details"** on the error screen. It gives the app version,
build commit and **config version**, which says which trust list the app uses.

What the NL Wallet does not support yet is listed in
[the issuer's README](../services/eudi-credential-issuer/README.md#what-nl-wallet-v072-does-not-support).

## 7. Traps that cost real time

**The issuer reads its configuration only at start.** A new source release,
wallet registration, certificate or wallet provider reaches it with

```bash
make credential-issuer-up
```

`docker compose restart` starts it with the old configuration.

**Frontend variables need `up -d`, not `restart`.** `restart` does not re-read
`.env`.

**Hand-editing `.env`.** Appending leaves the previous assignment above the new
one; last-wins hides it. Use `scripts/update-env.py`, which replaces in place,
removes later duplicates and backs up first.

**Single-file bind mounts break on `git checkout`.** The frontends mount
individual files (`vite.config.ts`, `index.html`, `tsconfig.json`), and a bind
mount of a _file_ binds the inode. `git checkout` unlinks and recreates rather
than editing in place, so after a branch switch the container sees
`No such file or directory` while `docker inspect` still lists the mount. Vite
then restarts without any proxy configuration and every `/api/dev/*` request
falls through to the SPA fallback — the browser reports _"Unexpected token '<',
"<!doctype "... is not valid JSON"_, which reads like a backend failure but is a
stale mount. Confirm and fix:

```bash
docker compose exec -T developer-portal ls -l /app/vite.config.ts   # missing?
docker compose --profile eudi up -d --force-recreate developer-portal
```

Plain `up -d` will not do it: nothing in the service definition changed, so
compose sees no reason to recreate. The same applies to any frontend after a
branch switch.

**`docker compose logs --since` is unreliable here.** Filter on the container
timestamp yourself:

```bash
docker compose logs --timestamps --no-log-prefix <svc> | awk '$1 >= "2026-08-03T09:00:00"'
```

**Services log in different timezones.** Compare on the Docker timestamp, not
the application's own.

## 8. Known-good reference values

|                             |                                                                                            |
| --------------------------- | ------------------------------------------------------------------------------------------ |
| NL Wallet trust list        | `https://static.preproductie.wallet.edi.bzk.nl/config/v1/0`                                |
| NL Wallet link base         | `https://app.preproductie.wallet.edi.bzk.nl/deeplink`                                      |
| PID vct                     | `urn:eudi:pid:nl:1`, format `dc+sd-jwt`                                                    |
| our CAs                     | `ca.gbo-wrpac` (readers), `ca.gbo-eaa` (issuers + status list), `ca.gbo-wrprc` (registrar) |
| issuer certificate EKU      | `1.0.18013.5.1.2`                                                                          |
| status list certificate EKU | `1.3.6.1.5.5.7.3.127`                                                                      |

None of these CAs carries a name-constraints extension, so leaf hostnames are
free — only the CA has to stay fixed, because that is what the wallet trusts.
**Never mint a new CA to solve a hostname problem**: a leaf under an unknown
root is rejected by every wallet and cannot be recovered locally.
