# eudi-credential-issuer — credential issuer for EUDI wallets (OpenID4VCI 1.0, HAIP 1.0)

The credential issuer of the demo, for the NL Wallet and the EUDI wallets
(#614). It replaced nl-wallet's `issuance_server` (#576).

It hosts several **providers**: each source (bronhouder) is its own Attestation
Provider, with its own access certificate (WRPAC), registration certificate
(WRPRC), signing and status keys, credential configurations and status lists. A
wallet sees the provider, not the issuer service.

Each provider is published under two wallet **profiles**, each its credential
issuer identifier `<public URL>/<provider>/<profile>`, so that the metadata of
each is consistent on its own:

| Profile | Identifier (provider `belastingdienst`) | For                                                                                                                                                                                                    | Rules                                                                                                                                                                                                                                                                                                                                                                 |
| ------- | --------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `nl`    | `<public URL>/belastingdienst/nl`       | NL Wallet (contract of nl-wallet v0.7.2)                                                                                                                                                               | the rules of `eudi`, key attestation and encryption included, plus what the NL Wallet needs: the credential preview endpoint, its universal link and `no_issuable_attestations` when the source has no data. Left out, because the NL Wallet refuses or does not use them: `tx_code`, refresh tokens, notifications, the authorization code flow and the reuse policy |
| `eudi`  | `<public URL>/belastingdienst/eudi`     | wallets that follow HAIP and the ARF, such as the EUDI reference wallet, and the NL Wallet (v0.7.2) for pre-authorized offers, so one offer (one QR code, `openid-credential-offer://`) reaches either | key attestation required (`jwt` proof with `key_attestation`, or the `attestation` proof type) at the configured key storage and user authentication levels (demo: `iso_18045_high`); one credential per attested key; encrypted credential requests and responses supported, not required                                                                            |

A Wallet Instance Attestation is accepted only from the wallet providers
configured for the profile it is presented to, and a key attestation only from
the wallet provider that attested the wallet: on `eudi`, which trusts several, a
wallet cannot use the key attestation of another one. Providers are told apart
per roots file; two providers in one file count as one. An authorization code or
refresh token works only for a wallet of the provider it was given to. The
status list of a wallet or its key storage may be signed by any provider the
profile trusts. The NL Wallet uses `nl` for disclosure-based issuance, where it
needs the preview and its own link, and `eudi` for an offer both wallets can
take (the QTSP route); a transaction code, which `eudi` can ask for, it refuses.
A pre-authorized code or access token works only at the provider and profile of
its offer, and a `c_nonce` or attestation challenge only at the provider and
profile that handed it out.

## What is real and what is not

| Part                                                                                                                                                                                                                   | Status                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Pre-Authorized Code Flow, issuer-initiated, with a Credential Offer by value (OpenID4VCI 1.0 sections 3.5, 4.1)                                                                                                        | implemented                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| Credential Issuer Metadata, signed with the access certificate in `x5c` (section 12.2.3; ARF ISSU_32) when `application/jwt` is asked for, unsigned JSON otherwise (section 12.2.2)                                    | implemented; `scope` for every configuration (HAIP section 4.1); `display` names the issuer by the organization name (O) of the access certificate, without a locale, as wallets show it (section 12.2.4); an access certificate without one is refused at start                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| OAuth 2.0 Authorization Server Metadata (RFC 8414), path-inserted well-known URLs                                                                                                                                      | implemented                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| Client authentication with a Wallet Instance Attestation and PoP over a server challenge (draft-ietf-oauth-attestation-based-client-auth -07, as OpenID4VCI 1.0 references it; HAIP section 4.4)                       | implemented; the challenge is required, and a missing or unknown one is answered with `use_attestation_challenge` (400) and a fresh challenge in `OAuth-Client-Attestation-Challenge`. `iss` and `iat` are not required in the attestation, so attestations made after -07 and after -12 are both accepted                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| DPoP-bound access tokens (RFC 9449)                                                                                                                                                                                    | implemented; server DPoP nonces are not used                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| Nonce endpoint, single-use `c_nonce` (section 7)                                                                                                                                                                       | implemented                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| Credential endpoint with `credential_identifier`, batch issuance (section 8)                                                                                                                                           | implemented; one request per credential identifier. `batch_credential_issuance` is per provider (its issuer identifiers), so all its configurations share one batch size; a configuration gets its own through a reuse policy                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| Encrypted credential requests and responses (sections 8.2 and 10)                                                                                                                                                      | implemented, not required: ECDH-ES on P-256 with A128GCM or A256GCM, no compression. A wallet that asks for an encrypted response must encrypt its request (section 8.2), otherwise `invalid_encryption_parameters`. Each provider has its own request key; its `kid` is the JWK thumbprint, so a wallet holding metadata from before a new key gets `invalid_credential_request` until it fetches the metadata again. Errors are not encrypted                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| Key attestation in JWT format (Appendix D.1), `attestation` proof type (Appendix F.3), required levels in `key_attestations_required` (ARF ISSU_27d)                                                                   | implemented; from the wallet's own provider only                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| SD-JWT VC, `dc+sd-jwt` (HAIP section 6.1)                                                                                                                                                                              | implemented; every attribute selectively disclosable. `iss` is the credential issuer identifier only when the issuer certificate names it as a SAN URI (the test PID) and the profile is not `nl`; otherwise it is omitted                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| Token Status List, JWT and CWT (draft-ietf-oauth-status-list)                                                                                                                                                          | implemented; random indices (ARF VCR_17); revocation through the internal API, per entry or per offer reference. A credential without a reference has an entry too, but nobody can find it, so it is valid for 24 hours only (ARF VCR_01b). One URI serves a list in both formats, by the `Accept` header                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| NL credential preview endpoint                                                                                                                                                                                         | implemented for `nl`; not part of OpenID4VCI; once per access token                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| Authorization Code Flow with required PAR (OpenID4VCI 1.0 section 5, RFC 9126; HAIP section 4 via FAPI 2.0), PKCE S256, `iss` in the authorization response (RFC 9207), DPoP binding of the code (RFC 9449 section 10) | implemented on the `eudi` profile when `ISSUER_LOGIN_SERVER` is set: issuer-initiated with `issuer_state`, and wallet-initiated with `scope` or `authorization_details` for a configuration with one source offer. The citizen logs in at GBO's authorization server; see [Authorization code flow](#authorization-code-flow). Without it `response_types_supported` is empty                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| Notification endpoint (section 11)                                                                                                                                                                                     | implemented on `eudi`: every credential response carries a `notification_id`, good for one notification; the issuer logs the event and acts on none. The demo timeline shows it                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| Transaction code (`tx_code`, section 4.1.1)                                                                                                                                                                            | implemented on `eudi`: `POST /offers` with `tx_code: true` gives an offer that asks for six digits, and returns the code apart (`tx_code_value`) for the caller to deliver through another channel. Only a hash bound to the offer is kept; a missing code is `invalid_request` (section 6.3) and no failed attempt, a wrong code is `invalid_grant`, and the third wrong code uses the offer up. A `tx_code` with another grant is `invalid_request`. On `nl` `tx_code_unsupported`: the NL Wallet refuses a whole offer with a `tx_code`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| Re-issuance with refresh tokens (RFC 6749 section 6; HAIP section 4.4)                                                                                                                                                 | implemented on `eudi`: the token response to a code carries a `refresh_token`, valid 30 days unless set shorter, for a source that can be asked again. It is not rotated (FAPI 2.0 section 5.3.2.1: a refresh returns the same one), bound to the wallet (`client_id` of its attestation) and its DPoP key. The credential request after a refresh asks the source again and revokes the copies the new ones replace; until the refresh token expires the issuer keeps the sealed source request, not the claims. A revoked offer reference stops it (`invalid_grant`). See [Re-issuance](#re-issuance)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| Deferred issuance (section 9)                                                                                                                                                                                          | implemented on `eudi`, after a login and at a re-issuance: when the source is unavailable, the credential request answers `202` with a `transaction_id` and `interval` 5, and each deferred credential request asks the source again. See [Deferred issuance](#deferred-issuance)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| ISO mdoc, `mso_mdoc` (Appendix A.2; ISO/IEC 18013-5), the PID per the annex of CIR 2024/2977 as amended                                                                                                                | implemented; the PID on `eudi` only, as the NL Wallet has a PID of its own. On `nl` the preview of an mdoc holds the same data elements, per namespace. A configuration with `"format": "mso_mdoc"` and a `doctype`, signed by the provider's Document Signer (`document_signer`) with `x5chain`, and `x5t` and `x5u` in the protected header (the annex asks for both). Each copy has its own `deviceKey` (a P-256 holder key; another key is `invalid_proof`; the issuer refuses a key twice within one request, but not across the requests for the SD-JWT VC and the mdoc: a wallet that offers one key for both makes them linkable) and its own entry in the configuration's status list, which it refers to in CWT form. `signed` is the start of the UTC day, not before the Document Signer certificate starts, and the copy is valid from no earlier; it ends no later than a certificate of its chain (`expires_capped_by` `document_signer`), and is refused before the chain is valid or when it leaves no validity. A disclosure offer with the PID as an mdoc has only its `eudi` link. A source document whose `issuing_country` or `issuing_jurisdiction` is not the Document Signer's is refused with `bad_source_data`. The PID's wallet status checks apply as to the SD-JWT VC.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `credential_reuse_policy` (ETSI TS 119 472-3 clause 4.2.4; ARF ISSU_39)                                                                                                                                                | implemented (`arf_annex_ii`), per credential configuration: one base method, `once_only` or `limited_time`, last in `details`, with `rotating-batch` and/or `per-relying-party` before it in order of preference (clauses 4.2.4.2-03, -04 and -06; the strings as those clauses spell them). The option carries the fields its methods need and no other: `batch_size` (`once_only`, `rotating-batch`, `per-relying-party`), `reissue_trigger_unused` (`once_only`, `per-relying-party`, clause 4.2.4.2-09 as amended by Regulation (EU) 2026/1731) and `reissue_trigger_lifetime_left` in seconds (`limited_time`, `rotating-batch`, `per-relying-party`), which must be shorter than the shortest validity a credential of the configuration can get: in days that is 24 hours, the validity of an offer without a revocation reference. Published on `eudi`. A configuration with a policy holds a wallet on `eudi` to its `batch_size` (clause 4.2.4.2-14), or to one credential per request for `limited_time` alone (ARF ISSU_48); that includes the NL Wallet there, which does not read the policy, so a request with more keys than the policy allows is refused. A policy's batch size may not exceed its provider's, and `batch_credential_issuance` is never smaller than a policy published on the profile, so the metadata does not say "no batch" while a policy asks for one. Without a policy the number of presentations is not limited (clause 4.2.4.1-02). The configuration file sets no policy: the developer portal sets them through the demo settings API. How a wallet presents is beyond the issuer: it only publishes the policy. Tested per method combination with the OID4VCgo wallet (`interop/reusepolicy_test.go`): the signed metadata carries the whole policy, a wallet asking for what it allows gets as many copies, and one asking for more is refused                                                                                                                                   |
| Wallet provider status of the Wallet Instance and the key storage (`client_status` in the WIA, `key_storage_status` in the key attestation; EUDI TS3 sections 2.3.2 and 2.4.1)                                         | implemented. Every credential request with a key attestation that has `key_storage_status` reads that entry: revoked is `invalid_proof` (TS3 section 2.4.3). A provider that issues a PID (a configuration with `pid_metadata`) also reads the WIA's `client_status` at the token endpoint, also on a refresh: revoked is `401 invalid_client_attestation`. A list must be signed under the roots of the attestation's own providers or under the profile's `wallet_status_roots_file` (the EU reference wallet provider signs its lists under another CA than its attestations); the signing certificate need not carry the status list EKU, because that provider's does not. A list that cannot be read, does not verify against those roots, or has expired is `503 temporarily_unavailable`, before the code or the nonce is used, so the wallet can try again. An attestation without the claim is accepted, and the timeline says so; one with a malformed claim is refused, and so is a key that two key attestations of one request give a different `key_storage_status`. A PID ends a second before the first of the two `exp` sub-fields, after which the wallet provider no longer keeps the entry (Regulation (EU) 2026/1731, LC_GEN-3), and is refused when that leaves no validity; the same holds for a deferred PID, whose statuses are read again before it is issued: revoked while it waited is `credential_request_denied`, a list that cannot be read one more `202`; and for the NL Wallet's preview. A PID valid longer than 24 hours is checked again every `ISSUER_WALLET_STATUS_INTERVAL` (default 24 hours): a copy whose Wallet Instance or key storage has been revoked since is revoked (LC_GEN-4), and with it every other copy issued with that entry, checked in that round or not; a list that cannot be read revokes nothing and is read again the next minute. Lists are cached for their `ttl`, at most five minutes and never past their `exp`. Other types are checked at issuance only |
| Disclosure-based issuance (presentation before the offer)                                                                                                                                                              | implemented on `eudi` and `nl`; see [Disclosure-based issuance](#disclosure-based-issuance). Tested with NL Wallet v0.7.2 (pre-production app, 22 December 2026). The landing page and the developer portal show these links once `ISSUER_PUBLIC_URL` is set                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |

**Deviations and accepted risks**

- **The NL preview takes the DPoP-bound token as a bearer token.** RFC 9449
  section 7.2 forbids this; the NL Wallet calls the preview without DPoP. The
  preview answers once per token, so a leaked token discloses the data at most
  once, and only within the token lifetime.
- **A leaked offer can be redeemed by anyone with a trusted wallet.** The
  pre-authorized code is the only secret (OpenID4VCI section 13.6.1). A
  transaction code helps when it reaches the citizen through another channel: on
  `eudi` an offer can ask for one (`tx_code: true`). The NL Wallet refuses
  offers with one, so `nl` has none, and an offer on `eudi` that the NL Wallet
  must read asks for none. Offers live 5 minutes. For `nl`, prefer the universal
  link on the same device to a QR code.
- **The status list is signed with a separate status certificate, and
  credentials carry no `iss` unless the issuer certificate names the
  identifier.** The `nl` profile gives no `iss`: v0.6.0 read `iss` as an
  attribute, which its preview and the claim metadata do not have. Only the test
  PID certificate names its identifiers now. This follows the NL Wallet and
  Token Status List section 11.3 (a Status Issuer certificate from the same CA).
  The NL Wallet also wants that certificate to have the issuer's subject and EKU
  `1.3.6.1.5.5.7.3.127`, its placeholder for `id-kp-oauthStatusSigning`. IANA
  registered `1.3.6.1.5.5.7.3.45` for it; the issuer keeps the placeholder as
  long as the NL Wallet asks for it. Wallets that find the status signer through
  `iss`, such as OID4VCgo, cannot check these status lists. The spec leaves key
  resolution to the ecosystem.
- **A wallet that does not read `credential_reuse_policy` gets nothing when it
  asks for more copies than the policy allows.** The NL Wallet does not read it
  either, but the issuer knows it by its wallet provider
  (`nl_wallet_provider_roots_files`) and gives it the `batch_size` of the
  metadata: with `limited_time` it holds several copies where an EUDI wallet
  holds one. Another such wallet, for example OID4VCgo (v0.56.0 and v0.98.0),
  asks for as many copies as it wants up to the `batch_size` of
  `batch_credential_issuance`, which is the provider's. Up to the policy's batch
  size (one for `limited_time` alone) it gets them; above it the issuer refuses
  the request with `invalid_proof` "at most N keys per request" (see below:
  refusing or capping is an open question in the technical design). A wallet
  that follows ETSI TS 119 472-3 ignores `batch_credential_issuance` once a
  policy is published (clause 4.2.4.2-14).
- **`/challenge` and `/nonce` take unauthenticated requests and store a row
  each.** Rate limiting belongs at the ingress.
- **Each provider has its own status lists.** A list holds only the credentials
  of one provider and configuration, so with few credentials the crowd that
  hides a lookup (Token Status List section 12) is small. The issuer pads
  nothing; a list is as large as configured.

**Demo shortcuts**

- The internal API (offers, revocations) has no authentication. It must only be
  reachable from the internal network. A real deployment authenticates every
  caller.
- The bronpoort trusts the subject the offer caller names; the internal API does
  not authenticate that caller. A real deployment authenticates it, so the
  backend knows who vouches for the subject.
- Revocation by reference spans providers: a reference is the caller's, not a
  provider's, so `{reference}` revokes what every provider issued for it. A real
  deployment lets each provider revoke only its own credentials.
- `ISSUER_STORE=memory` keeps all state in memory, for a local run only.
- The batch, validity and refresh settings can be changed at runtime through
  `/demo/settings` on the internal port (`internal/democontrol`), so the
  developer portal can show what a wallet does with them. The changes live in
  memory; a restart brings back the configured settings. The core only knows the
  `issuance.Settings` port; a real deployment uses the configured settings and
  leaves `democontrol` out.
- A validity in minutes is a demo setting for scenario runs: its start is
  rounded to the minute, so the copies of a batch are set apart from those
  issued in other minutes. A real deployment keeps to days or 24 hours.
- A test clock (`/demo/clock`) moves the issuer's own timers ahead: the expiry
  of sessions, access tokens and refresh tokens. The wallet's proofs and
  attestations, the challenges and nonces and the validity of credentials keep
  the real time, as wallets and verifiers do. It only moves ahead; a reset
  brings it back to the real time. Each of those records also keeps its expiry
  in real time, and has expired once either has passed: a reset, an issuance
  that saves under the old offset, or a restart that loses the clock cannot make
  it live longer than it was issued for. After a reset a record the clock had
  expired early lives again until its real expiry; the purge goes by the real
  time only, so that holds whenever it ran. In PostgreSQL `expires_at` keeps the
  real expiry, which an issuer from before the test clock reads and writes, and
  `clock_expires_at` the clock's (empty: `expires_at`), so a rollback needs no
  database change. It holds for every wallet on the issuer, and lives in memory
  per replica. A real deployment has none (`issuance.TimerClock`).
- The issuer cannot revoke a Wallet Instance or a key storage at a wallet
  provider it does not run, so `/demo/wallet-status` marks the entries of a
  wallet session as revoked: the check at issuance and the round treat a marked
  entry as revoked and read every other entry from its list. Lifting a mark does
  not bring back a revoked PID. The marks live in memory, per replica; a restart
  drops them. A real deployment reads the lists only.
- A timeline of the wallet sessions, for the developer portal: the core hands
  events to its `issuance.Events` port (session started, token issued, a refused
  refresh token, credential issued, deferred or refused, notification), and
  `democontrol` keeps those of the last 50 minutes in a schema of its own
  (`ISSUER_DEMO_DATABASE_SCHEMA`, default `eudi_credential_issuer_demo`), in
  memory with `ISSUER_STORE=memory`. An event holds no attribute values, codes,
  tokens or holder keys: a session is named by a label derived from its id, a
  holder key by the first 16 characters of its JWK thumbprint. A refresh starts
  a session of its own and names the one it continues. A credential request with
  an access token that has expired, by the test clock or in real time, is
  refused in the token's session (`invalid_token`); a token the issuer does not
  know, or of another profile, is in no session and stays out. The writes have a
  deadline of their own (500 ms), so a slow store does not hold up an issuance;
  a missed event is logged. Without the port the core records nothing.

## What NL Wallet v0.7.2 does not support

The `nl` profile exists because of these differences; when none is left, the NL
Wallet can use `eudi`. Read from the nl-wallet source at tag v0.7.2, so check
the list again with every release. Outside sharing first, that version already
takes a credential from `eudi`: tested on 22 December 2026 with the
pre-production app and a pre-authorized offer. Sharing first, with a fixed
fictitious source, was tested on `nl` the same day.

| Subject                                        | NL Wallet v0.7.2                                                                                             | Here, on `nl`                                    |
| ---------------------------------------------- | ------------------------------------------------------------------------------------------------------------ | ------------------------------------------------ |
| Issuance after sharing data, without a preview | the app reports it as not supported yet; nl-wallet's `main` has since removed previews, not yet in a release | the credential preview endpoint                  |
| Start of issuance after sharing data           | only through its own universal link; `openid4vp://` is for sharing alone                                     | that link                                        |
| Source without data after sharing              | shows "nothing to add" for `no_issuable_attestations`                                                        | that error instead of the page in the browser    |
| Transaction code (`tx_code`)                   | refuses the whole offer                                                                                      | refused when the offer is made                   |
| Refresh tokens                                 | reads the field, does not use it                                                                             | not issued                                       |
| Notifications                                  | reads the field, sends none                                                                                  | no `notification_id`                             |
| Deferred issuance                              | reads the answer, does not ask again                                                                         | not offered                                      |
| Reuse policy (`credential_reuse_policy`)       | does not read it                                                                                             | not published; the provider's batch size applies |
| Numbers with decimals                          | whole numbers only                                                                                           | source data with decimals is refused             |
| Credential without a status entry              | refused                                                                                                      | every credential has one, also a short-lived one |
| Renewed credential without a preview           | added as a new card                                                                                          | does not occur: `nl` has the preview             |
| Authorization code flow                        | supported, used for its PID; not tested with another issuer                                                  | not offered                                      |

On `eudi` the issuer knows the NL Wallet by its wallet provider, and there too
gives it the provider's batch size and a status entry in every credential. The
rest of `eudi` is the same for every wallet.

## Endpoints

Public port (`ISSUER_LISTEN_ADDR`, default `:8080`), per provider `v` and
profile `p`:

| Endpoint                                              |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| ----------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /.well-known/openid-credential-issuer/{v}/{p}`   | issuer metadata with the provider's own configurations: signed with its access certificate (`application/jwt`) when asked for, unsigned JSON otherwise (`Vary: Accept`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `GET /.well-known/oauth-authorization-server/{v}/{p}` | authorization server metadata                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `POST /{v}/{p}/challenge`                             | `{"attestation_challenge"}` for the attestation PoP                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `POST /{v}/{p}/token`                                 | pre-authorized code grant (with `tx_code` when the offer asks for one), authorization code grant on `eudi` with the login, refresh token grant on `eudi`; `authorization_details` of type `openid_credential` limits the token for a code, and its refreshes, to the credential configurations named (OpenID4VCI 1.0 section 6.1.1), one the offer does not name is `invalid_authorization_details`; headers `OAuth-Client-Attestation`, `OAuth-Client-Attestation-PoP`, `DPoP`                                                                                                                                                                                                                               |
| `POST /{v}/{p}/nonce`                                 | `{"c_nonce"}`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `POST /{v}/{p}/credential`                            | `Authorization: DPoP <token>`, `DPoP`; body with `credential_identifier` and `proofs`, as JSON or, on `eudi`, as a JWE (`application/jwt`); the response is a JWE when the request carries `credential_response_encryption`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `POST /{v}/eudi/notification`                         | `Authorization: DPoP <token>`, `DPoP`; body `{notification_id, event, event_description?}` → 204; `invalid_notification_id` for an unknown, used or other session's id, `invalid_notification_request` for a missing id or unknown event                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `POST /{v}/eudi/deferred_credential`                  | `Authorization: DPoP <token>`, `DPoP`; body `{transaction_id, credential_response_encryption?}` as JSON or as a JWE → `200` with the credential, `202 {transaction_id, interval}` while the source is unavailable, `credential_request_denied` when the source has no data or refuses, `invalid_transaction_id` for an unknown, finished or expired id, or one of another issuance                                                                                                                                                                                                                                                                                                                            |
| `POST /{v}/nl/credential_preview`                     | `Authorization: Bearer <token>`, no DPoP (as the NL Wallet calls it)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `GET /status/{v}/{list}`                              | the provider's Status List Token, signed with its status certificate: `application/statuslist+jwt`, or `application/statuslist+cwt` when the `Accept` header asks for it (the mdocs' format)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `GET /x5u/{v}/{configuration}`                        | the Document Signer certificate of an mdoc configuration (`application/pkix-cert`): the `x5u` of its mdocs (RFC 9360 section 2)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `GET /{v}/{p}/vp/{offer}/request`                     | disclosure-based issuance: the `request_uri` of a disclosure offer. Each fetch starts a disclosure session (`disclosure_ttl`, default 5 minutes) and returns its OpenID4VP request object (`application/oauth-authz-req+jwt`), signed with the provider's access certificate, asking for the `bsn` of the PID                                                                                                                                                                                                                                                                                                                                                                                                 |
| `GET /disclosure-offers`                              | the fixed links of every disclosure offer: per profile `client_id`, `request_uri` and the link (`openid4vp://` on `eudi`, the NL Wallet's universal link on `nl`). Public and readable from any origin; the developer portal shows them as QR codes                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `POST /{v}/{p}/vp/response/{session}`                 | the `response_uri` (`direct_post.jwt`, form field `response`, or `error` when the wallet declines). See [Disclosure-based issuance](#disclosure-based-issuance)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `GET /{v}/eudi/vp/{offer}/card/{code}`                | the page an EUDI wallet opens after a disclosure, with the button that opens the offer; `410` once the offer has expired or was used, or when the code belongs to another offer                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `POST /{v}/eudi/par`                                  | pushed authorization request: `response_type=code`, `client_id`, `redirect_uri` (a wallet redirect URI from `ISSUER_WALLET_REDIRECT_URIS`), `code_challenge` (S256), `state`, and `issuer_state` (the key of a source offer) or, when the wallet starts at the issuer itself (wallet-initiated), the credential type in `scope` or `authorization_details`: it must name one configuration of this provider with exactly one source offer, otherwise `invalid_scope` (`invalid_authorization_details` when that parameter itself is invalid); headers `OAuth-Client-Attestation`, `OAuth-Client-Attestation-PoP` and optionally `DPoP`, which binds the code to its key → `201 {request_uri, expires_in: 60}` |
| `GET /{v}/eudi/authorize`                             | `client_id` and `request_uri` only: the request must be pushed. Sends the browser to GBO's authorization server, or shows "Bron niet beschikbaar" with a button back to the wallet. An unknown, used or expired `request_uri`, or another client's, gets an error page (400), never a redirect                                                                                                                                                                                                                                                                                                                                                                                                                |
| `GET /{v}/eudi/callback`                              | the browser's return from the login (`code` and `state`, or `error`): redirects to the wallet with `code`, its `state` and `iss`, or shows a page with a button back to the wallet ("Geen gegevens gevonden" → `access_denied`; "Bron niet beschikbaar" when the login is unavailable → `temporarily_unavailable`). When the source is unavailable the wallet gets its code and the issuance is deferred. A denied login goes back with `access_denied` at once                                                                                                                                                                                                                                               |
| `GET /healthz`                                        | health                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |

Internal port (`ISSUER_INTERNAL_ADDR`, default `:8081`):

| Endpoint                                                                           |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| ---------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `POST /offers`                                                                     | `{profile, credential_configuration_ids, subject, parameters, reference?}` → `201 {credential_offer, links}`. The issuer fetches the data from the bronpoort now; `404 no_data`, `503 source_unavailable` or `502 bad_source_data` when that fails, and nothing is stored. `reference` is the caller's own reference for revocation; without one the credentials are valid for 24 hours. The provider follows from the configurations: an offer with configurations of two providers is a `400 mixed_providers`                                                                                                                                                                                                                                                                                                                                |
| `POST /revocations`                                                                | `{reference}` revokes every credential issued for offers with that reference → `200 {revoked}`, and from then on nothing more is issued for it: an offer not yet redeemed gets `invalid_grant`, a token not yet used and a deferred transaction still waiting for the source get `credential_request_denied`. `{provider, list, index}` revokes one entry → 204. Anything else is a 400: a revocation cannot be undone, so nothing is guessed                                                                                                                                                                                                                                                                                                                                                                                                  |
| `GET /demo/settings`                                                               | demo: the settings in force, `{providers: [{name, batch_size, overridden}], configurations: [{id, provider, name, reuse_policy, batch_size, overridden, validity: {kind, days?, minutes?}, validity_overridden, refresh: {enabled, lifetime_seconds?}, refresh_overridden}], clock: {offset_seconds}}`; `batch_size` of a configuration is the most credentials per request an EUDI wallet gets                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `PUT /demo/settings/providers/{v}`                                                 | demo: `{batch_size}` (1 or more, and not below a reuse policy of its configurations; 1 publishes no `batch_credential_issuance`) → `200` with the settings in force; `400 invalid_setting` with the reason, `404 unknown_provider`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `PUT /demo/settings/configurations/{id}`                                           | demo: `{reuse_policy: {methods, batch_size?, reissue_trigger_unused?, reissue_trigger_lifetime_left?}}`, the last in seconds; the issuer checks it (one base method, last; a field the methods do not take is refused, also when it is 0; batch size 2 or more and not above the provider's; trigger on unused 1 or more and below the batch size, since ETSI sets no lower bound but wallets built on the EUDI reference library for iOS ignore the whole policy at 0; trigger on lifetime left shorter than the shortest validity) → `200`, `400 invalid_setting`, `404 unknown_configuration`                                                                                                                                                                                                                                               |
| `DELETE /demo/settings/providers/{v}`, `DELETE /demo/settings/configurations/{id}` | demo: back to the configured setting → `200`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `PUT /demo/settings/configurations/{id}/validity`                                  | demo: `{kind: "days", days}` (1 to 3650, with a status reference), `{kind: "short"}` (24 hours, without) or `{kind: "minutes", minutes}` (1 to 1439, without), longer than a reuse policy's trigger on lifetime left → `200`, `400 invalid_setting`, `404 unknown_configuration`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `PUT /demo/settings/configurations/{id}/refresh`                                   | demo: `{enabled: true, lifetime_seconds}` (whole seconds, a minute to 30 days) or `{enabled: false}`; `enabled` is required → `200`, `400 invalid_setting`, `404 unknown_configuration`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `DELETE /demo/settings/configurations/{id}/validity`, `.../refresh`                | demo: back to the configured `valid_days` or refresh → `200`; `400 invalid_setting` when a reuse policy's trigger on lifetime left does not fit the configured validity                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `PUT /demo/clock`, `DELETE /demo/clock`                                            | demo: `{offset_seconds}` moves the test clock ahead (0 to 10 years, not below the current offset; `400 invalid_setting` otherwise); `DELETE` resets it to the real time → `200` with the settings in force                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `GET /demo/events`                                                                 | demo: the timeline, `{events: [...]}`, the events of the last 50 minutes, oldest first, at most 1000; `credential_issued` names the copies' `not_before` and `expires_at`, `token_issued` its access token's `token_expires_at` by the test clock and the WIA's `wia_status` (`valid` or `missing`) and `wia_status_ref`, `credential_issued` the key attestations' `ka_status` and `ka_status_refs` and, when a PID was shortened, `expires_capped_by` (`wia`, `ka` or `document_signer`); an event with a `configuration` names its `format` (`dc+sd-jwt` or `mso_mdoc`); `credential_revoked` names the `reason` (`wallet_instance_revoked`, `key_storage_revoked`, `reissued` or `no_data`) and the number of `credentials`, `wallet_status_unavailable` a round that could not read a list; `503 events_unavailable` when its store fails |
| `GET /demo/wallet-status`                                                          | demo: the wallet provider status entries marked as revoked, `{overrides: [{uri, idx, attestation, sessions}]}`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `PUT /demo/wallet-status/overrides`                                                | demo: `{session, attestation: "wia" \| "ka", revoked}` marks the status entries that the timeline shows for that session (the WIA of its tokens, or the key attestations of its credential requests) as revoked, or lifts the marks on those entries, whichever attestation marked them, and those made through that session, also once it has left the timeline → `200` with the marks; `400 no_status_reference` when there is nothing to mark (lifting is idempotent); `{uri, idx, revoked: false}` lifts the mark on that one entry; `400 invalid_setting` otherwise                                                                                                                                                                                                                                                                       |
| `POST /demo/wallet-status/check`                                                   | demo: checks every PID copy now, whenever it was last checked → `200 {checked, revoked, failed}`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `GET /healthz`                                                                     | health                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |

## Disclosure-based issuance

The wallet discloses the BSN from its PID, and gets a Credential Offer for it in
return, which it redeems with the pre-authorized code as above. Each disclosure
offer (`disclosure_offers` in the configuration: a key, a provider, its
credential configurations and the parameters) has a fixed link per wallet, which
points at `request_uri` with the provider's `client_id` (`x509_hash:` of its
access certificate):

- NL Wallet:
  `<universal link base>/disclosure_based_issuance?client_id=…&request_uri=…`;
- EUDI wallets: `openid4vp://?client_id=…&request_uri=…`.

The request carries the provider's registration certificate for the verifier
role (`verifier_registration_certificate_file`, entitlement Service_Provider,
authorizing the `bsn` of `urn:eudi:pid:nl:1`) in `verifier_info`:
base64url-encoded on `nl`, the JWT itself on `eudi`, as each wallet reads it.
The wallet fetches it with GET; `request_uri_method=post` is not offered.

The response is checked with `oid4vc-kit/oid4vp`: the PID must chain to the
current PID roots from `pid_trust_list` (or explicitly configured legacy
`pid_trust_anchors`) with the mDL signer EKU and an `exp`, be bound to the
session by its key binding, disclose the `bsn` and nothing else, and be valid on
its status list (signed under the PID signer's name; fetched over https without
redirects). A session answers one response. The wallet gets:

| Outcome                                                                               | Response                                                                                                                                                                                                                                                                                                                                                                                                                            |
| ------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| offer made, on `nl`                                                                   | `200 {"redirect_uri": "openid-credential-offer://?credential_offer=…"}`: one use, the disclosure lifetime, no `tx_code`                                                                                                                                                                                                                                                                                                             |
| offer made, on `eudi`                                                                 | `200 {"redirect_uri": "<issuer>/vp/<offer>/card/<code>"}`: the EUDI wallets open a `redirect_uri` only as an https link in the browser and drop any other without a message, so the wallet opens a page whose button carries the same offer link. The address holds the pre-authorized code: treat it as the offer itself, also in access logs. Once the offer has expired or was used, the page answers 410 and says to scan again |
| the wallet declined (`error`)                                                         | `200 {}`; the session has ended and the source is not called                                                                                                                                                                                                                                                                                                                                                                        |
| unknown, expired or used session; a response the verifier refuses                     | `400 invalid_request`                                                                                                                                                                                                                                                                                                                                                                                                               |
| the source has no data, on `nl`                                                       | `404 no_issuable_attestations`, which the NL Wallet shows as "nothing to add"                                                                                                                                                                                                                                                                                                                                                       |
| the source has no data, on `eudi`                                                     | `200 {"redirect_uri": "<issuer>/vp/<offer>/no-data"}`: the EUDI wallets show any refusal as a generic error, so the wallet opens a page in the browser that names the organization (O of the access certificate) and the attestation, and says nothing was added. The page shows no personal data                                                                                                                                   |
| no valid verified PID trust list is available                                         | `503 server_error`; the response stays available for retry                                                                                                                                                                                                                                                                                                                                                                          |
| the source or the PID status list is unreachable, or the source data cannot be issued | `500 server_error`; scanning again may work                                                                                                                                                                                                                                                                                                                                                                                         |

## Authorization code flow

On the `eudi` profile the citizen can identify by logging in instead of
disclosing the PID (#614, phase 3). The issuer is the wallet's authorization
server, and itself a client of GBO's authorization server
([`asi-authorization-server`](../asi-authorization-server)), the same service
where a citizen consents to a QTSP's verification:

1. The wallet scans the login link of a source offer (`login_link` in
   `GET /disclosure-offers`): a Credential Offer with
   `grants.authorization_code.issuer_state` = the offer's key.
2. It pushes its authorization request (PAR) and opens `/authorize` in the
   browser.
3. The issuer sends the browser to GBO's authorization server, as the source's
   client, naming the offer's credential configurations in
   `authorization_details`: the citizen sees "Toestemming voor <source>" with
   the credential and its claims (read from this issuer's metadata), logs in (a
   wallet or the DigiD mock) and comes back to `/callback`.
4. The issuer redeems the code there (`private_key_jwt` with the source's access
   certificate, DPoP, PKCE), checks the token as its resource server (issuer,
   its own identifier as audience, expiry, client, scope `issuance`, DPoP
   binding) and takes the BSN.
5. It asks the bronpoort with `{"subject": {"bsn": ...}, "origin": "login"}`,
   which `eudi-adapter` logs as the Dataverwerking `gbo-bsn-uit-inloggen`, and
   sends the browser back to the wallet with a code (60 seconds, once). The
   token request with that code then works as with a pre-authorized code.

Each provider registers itself with GBO's authorization server on its first
login, with a software statement signed with its access certificate and its
entry `ISSUER_LOGIN_REGISTER_BASE/<provider>` in the register (entitlement
`PUB_EAA_Provider`). That server keeps clients in memory and makes a new signing
key when it starts: when its keys changed, or a token request gets
`invalid_client`, the provider registers again. The issuer logs neither the BSN
nor the token.

In the demo (`aspire/apphost.go`) the flow is on: `ISSUER_LOGIN_SERVER` is the
authorization server's public address (`Gbo:AsiAuthorizationServerPublicUrl`,
default `http://localhost:9425`; set `Gbo:IssuerLoginServer` to an empty value
to turn it off), and the authorization server lists the issuance resources of
the demo sources (`Gbo:AsiIssuanceResources`), whose register entries are in its
`testdata/register.json`. Start it with `Gbo__Profiles=full,asi aspire run`. The
wallet's browser must reach that address: on the iOS simulator `localhost`
works, on the Android emulator `adb reverse tcp:9425 tcp:9425`; a phone needs a
public address for the authorization server, like the issuer's tunnel hostname.
The issuer logs how each login returned (`login returned`: the error, if any,
and whether the wallet got a code), never the code or the BSN.

## Re-issuance

A wallet with a refresh token gets new copies without the citizen. The issuer
asks the source again, with exactly the request of the first issuance: the same
subject and parameters, and after a disclosure the same PID data. The wallet is
not asked for a new disclosure.

1. When a wallet gets its first token, the issuer keeps the source request of
   each credential for as long as the refresh token lives, sealed: AES-256-GCM,
   with a key derived with HKDF from the provider's request encryption key, and
   bound to the provider, the issuance and the credential configuration with its
   format and type. The claims are not kept: they go when the copies have been
   issued. After a change of the provider's request encryption key the kept
   requests cannot be opened, so a re-issuance is refused and the earlier copies
   stay valid.
2. A refresh gives an access token with new credential identifiers. It asks no
   source and revokes nothing: a wallet may only need the token. Once the
   refresh token has expired, that access token gives no credential either.
3. The credential request asks the source, as `{"reissue": <request>}`:

| The source                                           | The wallet gets                               | The earlier copies |
| ---------------------------------------------------- | --------------------------------------------- | ------------------ |
| has data                                             | new copies with these values                  | revoked            |
| has no data any more                                 | `credential_request_denied`, now and later on | revoked            |
| refuses (its policy)                                 | `credential_request_denied`; it can try again | stay valid         |
| gives no usable answer, also when its PDP gives none | a [deferred issuance](#deferred-issuance)     | stay valid         |

Data that cannot be issued, for example without a mandatory claim, is a refusal
as well. A credential of the first issuance that the wallet had not fetched
before the re-issuance is a re-issuance too: the data of the offer is then out
of date.

The issuer does not compare old and new values, so it revokes at every
re-issuance. That is a deviation from OpenID4VCI 1.0 section 14.3: "The
Credential Issuer SHOULD NOT revoke previously issued, valid Credentials solely
as a result of a subsequent successful Credential Request." The copies are
revoked per credential configuration of one issuance: the other types of the
offer, and what another offer gave, stay valid. Revoking and recording the new
copies is one database transaction. A wallet that loses the response refreshes
again, and gets valid copies. Copies without a status reference (valid for 24
hours or less) cannot be revoked and expire.

There is no refresh token when the source cannot be asked again: with
`source_answers_once` in the credential configuration (the reference QTSP gives
its answer once), or when it answered with more than one document for a
configuration.

## Deferred issuance

When the source is unavailable just after the citizen logged in, or at a
re-issuance, the issuer defers the issuance (OpenID4VCI 1.0 section 9):

1. After a login the wallet gets its code as usual, for a session without
   claims. The source request, with the BSN from the login, is sealed as for a
   re-issuance.
2. The credential request asks the source. Still unavailable:
   `202 {"transaction_id", "interval": 5}`, once per credential. The transaction
   lasts 24 hours and holds the keys from the proofs, and the sealed request if
   there is no refresh token that keeps it.
3. Each deferred credential request asks the source again, with the same
   request, so `eudi-adapter` logs every attempt. Still unavailable: `202` with
   the same `transaction_id`. No data or a refusal: `credential_request_denied`,
   and the transaction ends. More than one document for the configuration:
   `credential_request_denied` as well, because a deferred credential is one
   document. Data: the credential, bound to the keys of step 2. For the earlier
   copies of a re-issuance the table above holds.

Other requests of the wallet may go on meanwhile. The deferral ends with
`credential_request_denied`, and asks no source, once its refresh token has
expired or the source has told that it has no data. When the wallet has got
copies meanwhile, with a status or without, it goes on as a re-issuance.

The access token expires before the deferral does: a refresh gives a new one,
which works for the open transactions of the same issuance. After 24 hours the
transaction is gone, with the sealed request if it held one, and the id is
`invalid_transaction_id`; as long as the refresh token lives, the wallet can
then ask for the credential again. A first issuance from a pre-authorized or
disclosure-based offer is never deferred: the data is fetched when the offer is
made.

## Bronpoort

For each credential configuration the issuer posts to its `source_url`, with the
offer parameters in the query. Which URL serves which configuration is
configuration of the source adapter; the core only names the configuration. The
body is the subject the offer caller named:

```json
{"subject": {"bsn": "999990019"}}
```

It is an object on purpose: a disclosure is sent as an array, so a backend can
tell that no wallet presented a PID here. `eudi-adapter` accepts both and logs
the matching Dataverwerking (`gbo-bsn-ontvangst-aanvrager` for this request,
`gbo-pid-bsn-extractie` for a disclosure). With `"origin": "login"` the BSN
comes from the citizen's login at GBO's authorization server, logged as
`gbo-bsn-uit-inloggen`.

`eudi-adapter` also takes `{"reissue": <request>}`, with a request in any of
these shapes: the same question again because a wallet renews its attestation,
logged as `gbo-bsn-bij-heruitgifte`. See [Re-issuance](#re-issuance).

When the source was asked and there is no attestation, `eudi-adapter` answers
with a JSON body whose `error` says why:

| Status | `error`              | Meaning                                                                                  |
| ------ | -------------------- | ---------------------------------------------------------------------------------------- |
| `404`  | `no_data`            | the source answered that it has nothing for this subject and these parameters            |
| `403`  | `refused`            | the source's PDP refused the request                                                     |
| `502`  | `source_unavailable` | no usable answer: source or PDP out of reach, an error, or an answer that cannot be read |

Any other answer says nothing about the subject, such as a `500` when the
request could not be logged. For a first issuance the issuer reads only the
status: `404` is no data, any other error is an unavailable source. For a
re-issuance the status and the `error` must both say so, because no data revokes
copies: a `404` from a proxy is an unavailable source. A `200` with an empty
list is no data in both.

After a disclosure the issuer sends that array itself, in the form of
nl-wallet's `issuance_server` v0.5.0 (plain attribute values; v0.6.0 tags each
value as `{"type", "value"}`, which the backends do not read yet), with only the
verified `bsn`:

```json
[{"id": "pid", "attestations": [{"attestation_type": "urn:eudi:pid:nl:1", "format": "dc+sd-jwt",
  "attributes": {"bsn": "999991772"}, "ca": "<CA of the PID signer>",
  "issuance_validity": {"signed": "…", "validFrom": "…", "validUntil": "…"}, "revocation_status": "Valid"}]}]
```

The response is the IssuableDocument list:
`[{"id", "format": "dc+sd-jwt", "attestation_type": "<vct>", "attributes": {...}}]`.
An mdoc configuration takes the document with `"format": "mso_mdoc"` and its
doctype as `attestation_type`, with the attributes per namespace:
`{"<namespace>": {"<data element>": <value>}}`. A source may answer with the
same data in both formats; each configuration takes the document of its own
format and type, and is refused when there is none. Values are text, booleans,
whole numbers, arrays and objects; a PID's `birth_date` and `issuance_date`
(`YYYY-MM-DD`) become a full-date (tag 1004). The offer is refused with
`bad_source_data` when what the source returns cannot be issued:

- an attribute is not described by a claim of the credential configuration, or a
  mandatory claim is missing (the NL Wallet refuses undescribed attributes);
- a top-level attribute uses a name SD-JWT VC reserves (`iss`, `vct`, `exp`,
  `status`, ...), or PID metadata the issuer sets (`pid_metadata`);
- for `nl`: a number is not a whole number (the NL Wallet knows no others);
- for an mdoc: a namespace is not an object, a data element has no claim
  (`[namespace, element]`), a value has no mdoc encoding, or a PID data element
  does not have its encoding of Table 6 of the PID annex: text of at most 150
  characters, `sex` a code of Table 2 (0 to 6, 9), dates `YYYY-MM-DD`,
  `nationality` a non-empty array of alpha-2 country codes, `place_of_birth`
  only `country` (alpha-2), `region` and `locality`, at least one,
  `issuing_jurisdiction` an ISO 3166-2 code of the issuing country; a `portrait`
  (binary) cannot come from the source, so a PID configuration has no claim for
  it.

**The QTSP route uses a pre-authorized offer without a BSN.** With
`QTSP_ISSUER_OFFERS_URL` set, `qtsp-reference` asks for an offer under profile
`eudi` after an accepted result and shows one QR code, for the NL Wallet and the
EUDI wallets. The subject is an unguessable reference to the pending result, not
a BSN; the issuer fetches the statement from the QTSP callback by that
reference, which uses the result. The offer has no transaction code, because the
NL Wallet refuses one. Without `QTSP_ISSUER_OFFERS_URL` the QTSP shows no wallet
action.

## Run

```bash
cd services/eudi-credential-issuer
go test ./...
# PostgreSQL store tests:
ISSUER_TEST_DATABASE_URL=postgres://... go test ./internal/postgres/
```

| Environment                                     |                                                                                                                                                                                                                      |
| ----------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ISSUER_PUBLIC_URL`                             | external base URL, without trailing slash; issuer identifiers are `<public URL>/<provider>/<profile>`                                                                                                                |
| `ISSUER_CONFIG_FILE`                            | JSON configuration (below)                                                                                                                                                                                           |
| `ISSUER_DATABASE_URL`, `ISSUER_DATABASE_SCHEMA` | PostgreSQL; schema default `eudi_credential_issuer`                                                                                                                                                                  |
| `ISSUER_DEMO_DATABASE_SCHEMA`                   | schema of the demo timeline, default `eudi_credential_issuer_demo`; created at start                                                                                                                                 |
| `ISSUER_STORE=memory`                           | demo shortcut: in-memory state                                                                                                                                                                                       |
| `ISSUER_WALLET_STATUS_INTERVAL`                 | how often a PID copy is checked again against the wallet provider status lists, as a Go duration; default `24h`                                                                                                      |
| `ISSUER_LISTEN_ADDR`, `ISSUER_INTERNAL_ADDR`    | ports                                                                                                                                                                                                                |
| `ISSUER_LOGIN_SERVER`                           | issuer identifier of GBO's authorization server; set, the `eudi` profiles offer the authorization code flow. Without an `eudi` profile the login stays off (a warning in the log) and the other profiles still issue |
| `ISSUER_LOGIN_URL_MAP`                          | `public=internal` pairs: where this container reaches that server, for example `http://localhost:9425=http://asi-authorization-server:4021`                                                                          |
| `ISSUER_LOGIN_REGISTER_BASE`                    | base of the providers' entries in the register, default `https://register.gbo.example/wrp`                                                                                                                           |
| `ISSUER_WALLET_REDIRECT_URIS`                   | the wallet redirect URIs accepted at PAR, comma-separated, default `eu.europa.ec.euidi://authorization` (the EUDI reference wallet)                                                                                  |

Interoperability with an independent wallet: `interop/` is a separate module
that drives the issuer with OID4VCgo (OpenID Certified wallet). It needs Go
1.26.10 (`GOTOOLCHAIN=auto` fetches it) and runs in CI as a job of its own. Per
reuse policy (`reusepolicy_test.go`) the wallet asks for what a wallet that
follows the policy would, since OID4VCgo does not read it; two cases leave it
asking for the provider's batch size and expect the refusal above.

```bash
cd services/eudi-credential-issuer/interop && go test ./...
```

`eudi-credential-issuer migrate` applies the migrations; `serve` (the default)
does not. Expired state is purged every minute; sessions, which hold the fetched
attributes until the credential is issued, are deleted once no access token can
use them, and the sealed source requests when their refresh token expires: with
a refresh token no session holds one. Each fetched document keeps the format and
type it was checked against; a credential whose configuration has another one
after a restart, or is no longer offered on its profile, is refused
(`unknown_credential_identifier`; `credential_request_denied` for a deferred
one, and for a re-issuance, before the source is asked). Claims are not checked
again against a changed claim set.

A status list entry records which copies were issued together, to replace them
by later ones. The purge removes that once the copy is revoked, or once no
session is left and any refresh token expired two days ago, so that the
credential cannot be issued again (ARF ISSU_35b: discard unique values "as soon
as they are no longer needed"). The revocation reference stays until the copy is
revoked. A revoked copy also loses the check of its wallet. The index and its
status always stay.

Configuration file (paths relative to the file):

```json
{
  "batch_size": 4, "offer_ttl": "5m", "token_ttl": "10m", "nonce_ttl": "5m", "status_list_size": 65536,
  "providers": [
    {"name": "belastingdienst",
     "access": {"key_file": "belastingdienst/access-key.pem", "chain_file": "belastingdienst/access-chain.pem"},
     "issuer": {"key_file": "belastingdienst/issuer-key.pem", "chain_file": "belastingdienst/issuer-chain.pem"},
     "status": {"key_file": "belastingdienst/status-key.pem", "chain_file": "belastingdienst/status-chain.pem"},
     "registration_certificate_file": "belastingdienst/wrprc.jwt",
     "request_encryption_key_file": "belastingdienst/request-encryption-key.pem",
     "credential_configurations": [
       {"id": "inkomensverklaring", "scope": "inkomensverklaring", "vct": "https://.../types/belastingdienst/inkomensverklaring/v2.4",
        "valid_days": 365, "source_url": "https://eudi-adapter/attestations/belastingdienst/inkomensverklaring",
        "status_list": "inkomensverklaring",
        "display": [{"name": "Inkomensverklaring", "locale": "nl"}],
        "claims": [{"path": ["belastingjaar"], "mandatory": true}]}
     ]}
  ],
  "profiles": [
    {"name": "nl", "kind": "nl", "wallet_provider_roots_file": "nl-wallet-providers.pem",
     "key_attestation_roots_file": "nl-wallet-providers.pem",
     "key_storage": ["iso_18045_high"], "user_authentication": ["iso_18045_high"],
     "universal_link_base": "https://app.preproductie.wallet.edi.bzk.nl/deeplink"},
    {"name": "eudi", "kind": "eudi", "wallet_provider_roots_file": "eudi-wallet-providers.pem",
     "key_attestation_roots_file": "eudi-wallet-providers.pem",
     "other_wallet_provider_roots_files": ["nl-wallet-providers.pem"],
     "nl_wallet_provider_roots_files": ["nl-wallet-providers.pem"],
     "key_storage": ["iso_18045_high"], "user_authentication": ["iso_18045_high"]}
  ]
}
```

An mdoc configuration has `"format": "mso_mdoc"` and `"doctype"` instead of
`vct`, and claims whose path is a namespace and a data element; with
`pid_metadata` the issuer adds `issuing_authority`, `issuing_country` and
`expiry_date` (full-date) in the doctype's namespace. `full_dates` names the
data elements in that namespace that the source gives as `YYYY-MM-DD` and the
mdoc holds as a full-date; those of the PID are built in. Its provider needs
`"document_signer": {"key_file", "chain_file"}`: a P-256 key and an end-entity
certificate with `digitalSignature` and the Document Signer extended key usage
(1.0.18013.5.1.2) that names a countryName, the PID's `issuing_country` when it
is a PID, without its root. As an mdoc names no trust anchor for its status
list, relying parties check the list against the Document Signer's issuer: the
provider's status certificate chain (an end entity with `digitalSignature` and
the status list signer extended key usage) must hold a certificate issued by the
CA that issued the Document Signer certificate (same name and authority key
identifier), and that CA must allow status list signing. The CWT carries the
chain up to that certificate, so that the CA is its anchor (EAA-6.2.10.1-06.2 of
ETSI TS 119 472-1, as CIR 2026/1731 applies it); the JWT carries the whole
chain. A configuration has `pid_metadata` exactly when its doctype is the PID's,
`eu.europa.ec.eudi.pid.1`; it needs mandatory claims for the data of Table 1 of
the PID annex (`family_name`, `given_name`, `birth_date`, `place_of_birth`,
`nationality`), only the annex's data identifiers in the PID namespace, and
other data in a domestic PID namespace such as `eu.europa.ec.eudi.pid.NL.1`. An
mdoc configuration needs an https public URL, for the status list URI and `x5u`.
`x5u` is no provider name. `GET /x5u/{v}/{configuration}` serves the current
Document Signer certificate: after a key rollover the `x5u` of mdocs signed
before it names a certificate that no longer matches their `x5t` (a demo
shortcut; their `x5chain` still holds the right one).

In the demo stack this file is not written by hand:
`eudi-adapter materialize-credential-issuer` derives it from the active Source
Release. Each source becomes a provider with its provisioned issuer and status
certificates, its access certificate, its registration certificate and its
request encryption key (`aspire/scripts/provision.sh wallet-registration`); each
offer of an activated type becomes a credential configuration `<source>-<offer>`
(also its scope), named by the offer's label in Dutch, with the type's vct and
claims (a claim is mandatory unless the source marks it optional), the type's
status list, 365 days of validity and the adapter's
`/attestations/<source>/<type>` as bronpoort. One configuration per offer lets a
wallet that starts at the issuer name the offer by scope alone, and shows the
offer, for example "Inkomensverklaring 2025", in the wallet. When
`aspire/scripts/provision.sh test-pid` has run, a test PID provider `test-pid`
follows, with one configuration `test-pid-pid` (`urn:eudi:pid:nl:1`) fed by
`test-pid-source` (`TEST_PID_SOURCE_URL`). With the Document Signer certificate
of `aspire/scripts/provision.sh test-pid`, the `eudi` profile and an https
`ISSUER_PUBLIC_URL` (the materializer reads it too) a second configuration
follows, `test-pid-pid-mdoc`: the PID as an mdoc, with its own status list
`pid-mdoc`, from the same source. Its configuration has `pid_metadata`: the
issuer adds `issuing_authority` (`GBO Demo`), `issuing_country` (`NL`), both
mandatory PID metadata in CIR 2024/2977 as amended, and the optional
`date_of_expiry` (the date of `exp`), each selectively disclosable. The NL
Wallet's preview carries them too. A source that returns one of them is refused.
The wallet providers come from `nl-wallet-providers.pem` and
`eudi-wallet-providers.pem`: `nl` is configured when the first is mounted,
`eudi` for whichever of the two is there, and the key attestation levels must be
set. The NL Wallet's key attestations come from the same roots as its wallet
attestations; those of the EUDI wallets too, unless
`eudi-key-attestation-roots.pem` is mounted. A root in both files is refused. An
optional `eudi-wallet-status-roots.pem` becomes `wallet_status_roots_file` on
`eudi`: extra roots for the status lists of the WIA and the key attestations.
Type Metadata (`type_metadata_uri`, `vct#integrity`) is not served yet: wallets
take the display from `credential_metadata`, which carries the card name and
claim labels but not the card description, logo or colours the Type Metadata
has. The command refuses a wallet registration that has expired or no longer
names every activated type, and replaces its output directory (default
`/runtime-issuer`) only when the new configuration is complete.

On the AppHost the issuer runs with the profiles `eudi` and `full`: a bootstrap
job creates its database in `postgres-eudi`, `credential-issuer-migrations` its
tables, `credential-issuer-materialize` its configuration (handed to the
issuer's user 1000), and `trust-host` serves the reader-root CRL, the WRPRC
status list and the pages a registration certificate names. The public port is
9429; the internal API has no authentication. It is published on
`127.0.0.1:9431` only, and answers only on the Docker network `eudi-internal`
([docs/fsc-service-isolation.md](../../docs/fsc-service-isolation.md#apis-without-a-login)).
`dev-portal-backend` uses it to make test PID offers for the developer portal
(`TEST_PID_OFFERS_URL`; an empty `Gbo:TestPidOffersUrl` turns it off), and to
revoke the credentials of the portal's offers and to change the batch settings
and show the timeline (`CREDENTIAL_ISSUER_INTERNAL_URL`, empty to turn it off).
The tunnel routes are those of the `eudi-tunnel` resource in
`aspire/apphost.go`. Start it with `Gbo__Profiles=eudi aspire run`: the AppHost
asks for `issuer-public-url` and `eudi-trust-public-url`, generates the database
password, and materializes the configuration before the issuer starts, which
reads it only at start. After a change of the active release, a registration or
a setting, restart `credential-issuer-materialize` and then
`eudi-credential-issuer` in the dashboard. Run
`aspire/scripts/provision.sh demo-wallet-registrations` first: it registers the
three demo sources and creates `.local/public-trust` as your user, where Docker
would otherwise create it as root.

The offer parameters (`POST /offers`, `parameters`) are passed to the bronpoort
as they are; the adapter accepts only the parameter sets of the offers the
source publishes (see the adapter's `/eudi-offers.json`), and a refusal there
reaches the offer caller as `503 source_unavailable`.

The issuer refuses to start with a configuration a wallet would refuse: no
`scope`, `display` or claims, a scope used twice (HAIP section 4.3), an empty
claim path, a mandatory claim that is an object (wallets check mandatory claims
on leaves), a provider without its own access, issuer and status keys, a
provider without credential configurations, a configuration of an unknown
provider, a provider without registration certificate when an `nl` profile
exists, a provider without a P-256 request encryption key, a registration
certificate that is not a JWT, whose `sub` is not the `organizationIdentifier`
(2.5.4.97) of the provider's access certificate or that does not list each of
the provider's `vct`s, and as `mso_mdoc` each of its doctypes, in
`provides_attestations` (the NL Wallet v0.7.2 refuses an issuer that does not
list its `vct`; the issuer does not verify the signature), a profile without key
levels or key attestation roots, provider, profile or status list names that are
not unique lower-case letters, digits and hyphens, or the reserved name
`status`, a public URL with a path or without https (http only for localhost,
for development; TLS itself ends at the proxy in front), a display or claim
display without a name or with two objects for one locale, a claim described
twice, negative sizes or durations, a signing key that is not P-256, or a chain
file with a self-signed certificate (HAIP: no trust anchor in `x5c`). Whitespace
around the registration certificate in its file is trimmed. The status
certificate must have the subject of the issuer certificate. The NL Wallet also
expects the issuer certificate to carry EKU `1.0.18013.5.1.2` and the status
certificate EKU `1.3.6.1.5.5.7.3.127`; the issuer does not check its own
certificates.

## Layout

| Package                                  |                                                                                                                            |
| ---------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| `main.go`                                | composition root: environment, store, servers, purge                                                                       |
| `internal/issuance`                      | core: offers, metadata, token, nonce, credential, preview, status lists, configuration checks; ports for source and stores |
| `internal/httpapi`                       | HTTP adapter, public and internal; the end-to-end tests of all cases                                                       |
| `internal/source`                        | bronpoort client                                                                                                           |
| `internal/login`                         | client of GBO's authorization server: registration, authorization request, code exchange, token checks                     |
| `internal/postgres`, `internal/memstore` | stores; `internal/storetest` is the contract both pass                                                                     |
| `internal/config`                        | configuration file                                                                                                         |
| `internal/democontrol`                   | demo only: batch settings changed at runtime, the timeline of the wallet sessions, and their API on the internal port      |
| `interop/`                               | separate module: the issuer driven by the OID4VCgo wallet                                                                  |
| `../oid4vc-kit`                          | protocol building blocks shared with future services                                                                       |

## Interpretations and choices

- Deferral: OpenID4VCI 1.0 section 9 answers a deferred request that is still
  pending with `202` and the same `transaction_id`, not with an error, and has
  no error for an expired transaction: an expired one is
  `invalid_transaction_id`, like an unknown one. A refresh during a deferred
  issuance gives a new access token that works for the transaction.

- A credential configuration's validity is `valid_days`, unless the demo sets
  another per type (`/demo/settings/configurations/{id}/validity`): days, 24
  hours or minutes. One valid for 24 hours or minutes carries no status
  reference: nobody needs to revoke it (ARF VCR_01b). The NL Wallet gets one all
  the same, also on `eudi`, because it refuses a credential without. A session
  keeps the validity in force when it was made; a re-issuance with a refresh
  token gets the validity in force when the source answers, counted from then,
  not that of the first issuance.
- Refresh is on for every credential configuration with the configured lifetime,
  unless the demo sets another per type. A session holds one refresh token for
  all its configurations, so the strictest holds: a refresh token only when each
  has refresh on, with the shortest lifetime. A refresh token keeps the lifetime
  it was issued with; it is not rotated. After it expired the issuer keeps it a
  day, without the sealed request, so a wallet that still uses it is refused in
  the timeline of its session.
- A credential with a revocation reference and a validity in days has `nbf` at
  the start of the day (UTC) the offer was made and `exp` at `nbf` plus the
  days. One without a reference cannot be revoked by anyone, so it is
  short-lived (ARF VCR_01b): `nbf` is the start of the hour (UTC) and `exp` is
  `nbf` plus 24 hours. That holds for login, disclosure-based issuance and
  offers without `reference`; a deferred credential counts from when it is
  issued. This is a deliberate trade-off: the copies of a batch share an `nbf`
  and `exp` on the hour, so a Verifier shown two copies can link them within the
  set of credentials issued that hour, where a day-rounded credential hides
  among a whole day (RFC 9901 section 10.1). The interop tests check batch
  unlinkability on offers with a reference. Both are fixed when the offer is
  made, so the NL preview equals the issued credential. A short one can pass
  before the wallet gets the credential: an offer whose credentials have all
  expired is refused at the token endpoint (`invalid_grant`), and a credential
  past its `exp` at the credential endpoint (`credential_request_denied`). `iat`
  is the start of the day of issuance, so the copies of a batch cannot be linked
  by it (RFC 9901 section 10.1).
- All proofs of one request must carry the same `c_nonce`, which is used up by
  the request. A proof without `c_nonce` is `invalid_proof`; an unknown or used
  one is `invalid_nonce`.
- A credential is marked as issued only after it is signed, so a failed request
  leaves it issuable. A request for a credential that has been issued is refused
  before anything else happens, so it uses up no status list entries.
- A `client_id` in the token request must equal the `sub` of the Wallet Instance
  Attestation.
- The signing certificate of an incoming Wallet Instance Attestation or key
  attestation must not be self-signed (HAIP).
- Every key in a key attestation gets a credential (Appendix F.1: "SHOULD issue
  a Credential for each cryptographic public key specified in the
  attested_keys"); the number of keys is bounded by the batch size in force:
  that of the configuration's reuse policy for an EUDI wallet (one for
  `limited_time` alone), the provider's for the NL Wallet and without a policy.
  The setting in force at the credential request counts, also for a re-issuance
  with a refresh token; credentials already issued are not affected.
- More keys than the batch size are refused with `invalid_proof`. OpenID4VCI 1.0
  defines `batch_size` as the maximum size of the `proofs` array (section
  12.2.4) and lets the issuer issue fewer credentials than keys (sections 8.3
  and 14.6), so capping at the batch size would conform too. Which of the two is
  an open question in the technical design. Fewer keys than the batch size give
  as many credentials as keys.
- Client authentication and DPoP are checked before the pre-authorized code is
  used, and a code is only redeemed on the profile of its offer, so a refused
  request does not burn the code. The attestation challenge is used up either
  way.
- DPoP `htu` is compared with the public URL, not the request URL, because the
  issuer runs behind a proxy.
- Server-provided DPoP nonces are not used: the NL Wallet does not retry on
  `use_dpop_nonce`. Replay of a DPoP proof is blocked by its `jti` within the
  60-second `iat` window.
- The `iss` claim of a key proof is not checked against the client.

The
[central PID trust runbook](../../docs/gbo-trust-lists.md#internal-pid-consumers)
describes the shared list URL, independently provisioned public signer pin,
hourly in-use refresh and cache expiry. Current roots apply to ongoing PID
sessions. A configured LoTE source never falls back to static roots; other
issuance flows stay available during a PID trust outage.

## Demo test-person login for the test PID

The generated `test-pid` provider has `test_persons_file` set to the same BRP
mock-person file used by the developer portal and `test-pid-source`. Its
`login_offers` entry (`test-pid`, configuration `test-pid-pid`) enables
wallet-initiated authorization without making the PID provider a verifier. PAR
and `/test-pid/eudi/authorize` lead to the issuer's own person picker, then the
usual callback, token and credential endpoints. A provider-specific Login port
overrides the authorization-server login for this provider only. Source
providers keep their existing login.

Each issuance through this login gets its own random revocation reference
(`testperson-…`), which the issuer logs
(`revocation reference for a test-person login`), so the test PID keeps its
`valid_days` and can be revoked with `POST /revocations {reference}`. A fixed
reference per test person would not do: a revoked reference stays revoked for
good.

This is a **demo shortcut, not identity verification**: anyone who reaches the
authorized test-person page can choose a fixture. The page clearly labels its
people as fictitious. A real PID provider must authenticate the citizen through
its approved identification process instead.

Compose mounts `services/brp-graphql-server/mockdata` read-only at
`/test-pid-persons`. Host materialization may override its runtime path with
`--test-pid-persons-file` / `TEST_PID_PERSONS_FILE`. The reader accepts BRP mock
fields or `{bsn, name}` entries, and refuses invalid or duplicate BSNs. A
missing, empty or malformed file makes this login temporarily unavailable; it
does not stop pre-authorized offers through the portal. No automatic fallback
changes the chosen identity.

Selections expire after the existing ten-minute login limit. The local login
code and the wallet authorization code each last at most 60 seconds and are
single-use. The login code is bound to the issuer resource and S256 PKCE; the
normal issuer state, wallet authentication, DPoP and PKCE checks remain. Only a
BSN in the shared persons file can be selected. No chosen BSN or code is written
to application logs. Temporary selection/code state uses the existing pending
store; no new runtime database or browser storage is added.

The tests cover the picker, both selected fixture identities through credential
issuance, invalid choices, expired/replayed codes, state and PKCE refusals,
normal source login, and unavailable-file/pre-authorized-offer behavior.
