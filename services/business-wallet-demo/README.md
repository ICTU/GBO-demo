# business-wallet-demo

A page where a made-up company gets its VAT number as an attestation in a
business wallet. The company opens a wallet that holds its EBWOID (the owner
identification data of a European Business Wallet), chooses to share it with
GBO, and gets the attestation from the mock Belastingdienst.

| Part            | What it is here                                                                                                                                              |
| --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Business wallet | walt.id's [Wallet API 2](https://github.com/walt-id/waltid-identity) (Apache-2.0), one wallet per company, in memory                                         |
| EBWOID provider | a test register in this service, with a certificate chain of its own. It is not the KVK                                                                      |
| Issuer          | `eudi-credential-issuer`, over OpenID4VP and OpenID4VCI: [For a company, with the EBWOID](../eudi-credential-issuer/README.md#for-a-company-with-the-ebwoid) |
| Source          | the mock Belastingdienst, over FSC and with the decision of the PDP, like every other attestation                                                            |

## Run

With the EUDI part of the demo set up and running
(["The complete demo, with EUDI"](../../README.md)), once:

```bash
aspire/scripts/provision.sh business-wallet
```

It renews the source's registration (which now names the EBWOID), makes the test
register and puts its root among the EBWOID issuers of the credential issuer.
Stop the AppHost and start it with the business wallet, in `aspire/`:

```bash
Gbo__Profiles=business-wallet aspire run
```

The profile includes `eudi`; combine it with others as
`Gbo__Profiles=full,business-wallet`. The page is on port 9434. The wallet gets
its Wallet Instance Attestation from the EU test service
`wallet-provider.eudiw.dev`, so:

- the container needs the internet, and sends that service a public key of the
  wallet;
- `eudi-wallet-providers.pem` in `Gbo:WalletRootsDir` holds that provider's CA
  ([where to get it](../../docs/build-gbo-wallet.md#2-set-up-the-demo-and-publish-the-lists));
- the login of the credential issuer stays on (`Gbo:IssuerLoginServer`, the
  default): the wallet refuses issuer metadata without an authorization code
  flow, though it does not use one here.

The wallet needs a few seconds after the start. The wallets and the revocations
are gone after a restart. The credential issuer keeps trusting the test
register, as it does the test PID: to end that, take the register's root out of
`ebwoid-issuers.pem` in `Gbo:WalletRootsDir`, or delete the file when it holds
no other root (the issuer does not start with an empty one), and restart
`credential-issuer-materialize` and then `eudi-credential-issuer` in the
dashboard. Without any EBWOID issuer the credential issuer also stops serving
the status list of the VAT attestations, so those it issued can no longer be
checked.

## What to show

| Company                                  | What happens                                                      |
| ---------------------------------------- | ----------------------------------------------------------------- |
| Voorbeeld Installatietechniek B.V.       | the VAT number comes into the wallet                              |
| Voorbeeld Handelshuis B.V.               | its VAT registration has ended: the source has no data            |
| Voorbeeld Beheer B.V.                    | it never had a VAT number: the source has no data                 |
| Beispiel Handel GmbH                     | registered in another country: refused, the source is not asked   |
| any company, after **Weigeren**          | nothing is shared and the source is not asked                     |
| any company, after **Trek de EBWOID in** | the register revoked the EBWOID: refused, the source is not asked |

## Not like a real business wallet

- The page acts for the company at once. Who may act for a company, and with
  which mandate, is not part of this demo.
- A person would open the issuer's page after sharing and press its button; the
  service follows that page itself.
- The attestation comes straight over OpenID4VCI, not over a qualified
  electronic registered delivery service. [qerds-demo](../qerds-demo/README.md)
  tries such a service apart from GBO, with a mailbox on this page.
- A local issuer (`localhost` or a loopback address) is reached over http, not
  https: this service passes its connections on and has no certificate.
- A local issuer cannot be on port 8080 or 7006: the page and the wallet use
  those in their container.
- There is no login on the page: whoever reaches port 9434 acts for the made-up
  companies.

## Configuration

| Variable            | Default                 |                                                                                                        |
| ------------------- | ----------------------- | ------------------------------------------------------------------------------------------------------ |
| `ISSUER_PUBLIC_URL` |                         | the credential issuer, as the wallet reaches it                                                        |
| `EBW_ISSUER_ADDR`   |                         | `host:port` to pass connections on to when `ISSUER_PUBLIC_URL` is on `localhost` or a loopback address |
| `EBW_ADAPTER_URL`   |                         | the eudi-adapter, for `/eudi-offers.json`                                                              |
| `EBW_WALLET_URL`    | `http://localhost:7006` | the Wallet API; it has no login, so only this service may reach it                                     |
| `EBW_STATUS_URL`    | `https://kvk.test`      | base URL of the register's status list in an EBWOID; the issuer maps it with `ISSUER_STATUS_URL_MAP`   |
| `EBW_REGISTER_DIR`  | `/register`             | what `provision` wrote                                                                                 |
| `EBW_MAILBOX_URL`   |                         | the mailbox of [qerds-demo](../qerds-demo/README.md); empty leaves it off the page                     |
| `EBW_READER_ROOTS`  |                         | PEM file with the roots of the access certificates the wallet accepts; read by `start.sh`              |
| `EBW_LISTEN_ADDR`   | `:8080`                 |                                                                                                        |

The image holds the page and walt.id's wallet; `start.sh` starts both. Two more
commands prepare a run: `provision` makes the register's certificates and adds
its root to `ebwoid-issuers.pem`, and `wallet-config` writes the wallet's
configuration (`EBW_ATTESTER_URL` names another attestation service).
