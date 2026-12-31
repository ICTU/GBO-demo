# test-relying-party — test relying party of the developer portal

A demo tool (#737): two fictional relying parties ask a wallet for an
attestation of the credential issuer over OpenID4VP 1.0 (HAIP 1.0), on the
attestation type and claims chosen in the developer portal. For every answer it
records which copy was presented to whom: the fingerprint of the holder key
(`cnf` of an SD-JWT VC, the `deviceKey` of an ISO mdoc), the same fingerprint
the issuer's timeline shows per issued copy. The portal puts a presented copy
next to the issuance it came from.

It is not a relying party of the GBO chain and not part of the issuer.

## What it records

| Event       | When                                                                                     | Holds                                                                                                                                                                                                                  |
| ----------- | ---------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `presented` | the presentation verified                                                                | relying party, attestation type and format, the claim names asked (of an mdoc the element identifiers), key fingerprint, status (`valid`, `revoked`, `expired`, `short_lived`)                                         |
| `declined`  | the wallet answered with an error, for example `access_denied`                           | relying party, attestation type, claim names, the error code (one of OpenID4VP 1.0 section 8.5 or RFC 6749, otherwise `other`) with a description of the service's own; the wallet's free-text description is not kept |
| `rejected`  | the presentation did not verify (signature, key binding, nonce, claims other than asked) | relying party, attestation type, claim names, the reason                                                                                                                                                               |

A revoked or expired copy is recorded as presented, with its status: the point
is to see what a wallet presents. The verifier of `oid4vc-kit` does this with
`ReportStatus`; an unreachable status list is still a rejection. A copy without
a status reference is accepted when it is valid for at most 24 hours (ARF
VCR_01b), as `short_lived`; a longer one is a rejection (`AcceptShortLived`).
The issuer's PID check keeps both off. No event holds an attribute value, a
token, a nonce or a full key: the disclosed values are dropped after
verification. Events are kept in memory for 50 minutes.

An mdoc (OpenID4VP 1.0 appendix B.2) must be signed by its device key over the
session transcript of the request. Its status list
(`Accept: application/statuslist+cwt`) and its identifier list
(`Accept: application/identifierlist+cwt`) are read, each anchored at the
certificate the MSO names for it or else at the CA that issued the Document
Signer certificate. Of a copy with both, the status list is read first. When it
says revoked, the copy is revoked and the identifier list is not read; else the
identifier list decides. A copy is rejected when a list that is needed cannot be
read. No issuer of the demo writes an identifier list. A device MAC is rejected.

## Endpoints

Public port (`RP_LISTEN_ADDR`, default `:8080`), reached by the wallet:

| Endpoint              |                                                                                                                                                                                                                                                                                                                                                                                                             |
| --------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /request/{id}`   | the signed request object (`application/oauth-authz-req+jwt`): `client_id` `x509_hash:` of the relying party's WRPAC, its WRPRC in `verifier_info`, a DCQL query for one credential of the type with the chosen claims (an SD-JWT VC by `vct_values`, an mdoc by `doctype_value` with `[namespace, element]` paths), `direct_post.jwt` with an ephemeral P-256 key. `404` for an unknown or expired request |
| `POST /response/{id}` | the wallet's answer (`response`, or `error`): `200 {}`, or `400 invalid_request` for a rejected presentation or an unknown, answered or expired request                                                                                                                                                                                                                                                     |
| `GET /healthz`        | health                                                                                                                                                                                                                                                                                                                                                                                                      |

Internal port (`RP_INTERNAL_ADDR`, default `:8081`), for the portal backend
only, without authentication:

| Endpoint              |                                                                                                                                                                                                                                                                             |
| --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /catalog`        | the relying parties and the attestation types and claims they are registered for, with the Dutch names of the claims (`claim_names`)                                                                                                                                        |
| `POST /presentations` | `{relying_party, credential, claims: [[path...]]}` → `201 {link, request_uri, session, expires_at}`; the `openid4vp://` link is valid 5 minutes. `404 unknown_relying_party`, `404 unknown_credential`, `400 invalid_claims` (claims not registered for the type, or twice) |
| `GET /events`         | `{events: [...]}`, the last 50 minutes, oldest first                                                                                                                                                                                                                        |

## Configuration

`RP_CONFIG_FILE` names the configuration that
`aspire/scripts/provision.sh test-relying-parties` writes. That command
registers the two parties (WRPAC under the development reader CA, WRPRC with
entitlement Service_Provider) for every attestation type of the issuer's `eudi`
profile with all its claims and their Dutch names, read from the running
issuer's metadata: an SD-JWT VC by its `vct`, an mdoc by its `doctype`, and
copies the issuer CAs the service trusts. The wallet trusts the parties through
the CA anchors on the WRPAC and WRPRC trust lists; no wallet build is needed.
Run it again after a new attestation type. Without `--providers` it skips a
provider the issuer does not have, such as the test PID when it is not
provisioned; a list given with `--providers` must be complete.

| Variable                             |                                                                                                                        |
| ------------------------------------ | ---------------------------------------------------------------------------------------------------------------------- |
| `RP_CONFIG_FILE`                     | the configuration                                                                                                      |
| `RP_LISTEN_ADDR`, `RP_INTERNAL_ADDR` | ports                                                                                                                  |
| `RP_STATUS_URL_MAP`                  | `public=internal` pairs: status lists under the issuer's public URL are read from the issuer itself, as JWT and as CWT |

## Run

```bash
cd aspire && Gbo__Profiles=eudi aspire run
# TEST_RP_PUBLIC_URL: the public https URL the wallet reaches
aspire/scripts/provision.sh test-relying-parties EUDI_TRUST_PUBLIC_URL=... TEST_RP_PUBLIC_URL=...
```

Then start the AppHost again: `test-relying-party` starts once its configuration
exists. Set `Gbo:TestRpInternalUrl` to
`http://test-relying-party.eudi-internal:8081` for the portal's form, and route
the `TEST_RP_PUBLIC_URL` host to `test-relying-party:8080` in the tunnel.
`go test ./...` runs the cases of #737 with a test wallet.
