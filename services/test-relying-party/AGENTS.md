# test-relying-party

## Purpose

Demo tool of the developer portal: two fictional relying parties ask a wallet
for an attestation of `eudi-credential-issuer` over OpenID4VP and record which
issued copy was presented to whom. Not a relying party of the GBO chain, not
part of the issuer, and not a verifier to copy: it accepts revoked and expired
copies on purpose. Detail per endpoint and event in [README.md](README.md).

## Contracts

- The key fingerprint (`holderFingerprint` in `internal/rp/service.go`) must
  stay equal to the issuer's `issuance.KeyFingerprint`: the first 16 characters
  of the base64url RFC 7638 thumbprint of `cnf.jwk`, or of an mdoc's
  `deviceKey`. The portal links a presentation to its issuance by that string,
  the attestation type (the `vct`, or the `doctype` of an mdoc) and the time.
- No event holds an attribute value, token, nonce, full key or the wallet's
  free-text error description; error codes outside OpenID4VP 1.0 section 8.5 and
  RFC 6749 become `other`.
- The internal port has no authentication; only `dev-portal-backend` may reach
  it. The public port serves only `/request/{id}`, `/response/{id}` and
  `/healthz`.
- A revoked or expired copy is a `presented` event with its status, through
  `oid4vp.Verifier.ReportStatus` of `oid4vc-kit`; an unreachable status list is
  a rejection. Other users of that verifier do not set `ReportStatus`.

## Dependencies

- `aspire/scripts/provision.sh test-relying-parties`
  (`provision-test-relying-parties` in `services/eudi-adapter`) writes
  `RP_CONFIG_FILE` from the running issuer's metadata; a new attestation type or
  claim needs it run again.
- `dev-portal-backend` passes `/test-rp/*` on to the internal port
  (`TEST_RP_INTERNAL_URL`); the portal's credential lifecycle block shows the
  form and the events.

## Verify

- `go test ./...` here runs the cases of
  [#737](https://github.com/ICTU/GBO-demo/issues/737) against a test wallet.
- With a wallet: the AppHost with `Gbo__Profiles=eudi,credential-issuer`,
  `aspire/scripts/provision.sh test-relying-parties`, the AppHost again with
  `Gbo:TestRpInternalUrl` set, then the form in the developer portal.

## Decisions

- Own service, two relying parties, attestation type and claims chosen in a
  form, revoked and expired copies recorded instead of refused:
  [#750](https://github.com/ICTU/GBO-demo/pull/750).
