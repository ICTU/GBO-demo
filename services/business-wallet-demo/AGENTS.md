# business-wallet-demo

## Purpose

Demo tool: shows a company that gets an attestation of `eudi-credential-issuer`
in a business wallet with its EBWOID. It holds the page, a test register that
signs EBWOIDs, and the client of walt.id's wallet. Not part of the GBO chain:
the issuer treats it like any wallet and any EBWOID provider. How to run it:
[README.md](README.md).

## Contracts

- `internal/demo` is the walk through the demo and knows the wallet, the
  register and GBO only as interfaces; `waltid`, `kvk` and `gbo` implement them.
- The test register has its own root. It never uses a certificate of the
  credential issuer, and the issuer trusts it only through `ebwoid-issuers.pem`,
  never as a PID issuer.
- `demo.Companies` equals `services/graphql-server/mockdata/companies.json`,
  plus one company of another register.
- The wallet API has no login: it runs in this container and listens on the
  loopback interface only.
- `demo.ErrRefused` is an `invalid_request` or `access_denied` of the issuer. An
  unreachable source or wallet is another error, because the page says something
  else.

## Dependencies

- `internal/mailbox` reads `services/qerds-demo`, which is not part of the
  wallet; without `EBW_MAILBOX_URL` the page has no mailbox.
- `ISSUER_STATUS_URL_MAP` of `eudi-credential-issuer` maps the register's
  `https://kvk.test` to this service.
- `gbo.CardOffer` reads the button of the issuer's card page
  (`internal/httpapi/card.html` there) and its `/no-data` address.
- `internal/waltid` follows the image pinned in the `Dockerfile`; check it
  against the API when you change that version.

## Verify

- `go test ./...` here. With the stack running, walk through the table in the
  README; the logs of `bron-sidecar` and the PDP show whether the source was
  asked.
