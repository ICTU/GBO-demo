# qerds-demo

Tries registered delivery to a business, apart from GBO: a made-up authority
sends a decision (a PDF) to the mailbox of a made-up company, and gets a signed
receipt. The EU business wallet is to receive such messages over a qualified
electronic registered delivery service (QERDS). Nothing in the GBO chain uses
this service; attestations go to the wallet over OpenID4VCI.

```mermaid
flowchart LR
    page[Test authority<br>port 9435] --> a[Access point<br>of the authority]
    a == "AS4: signed, encrypted" ==> b[Access point<br>of the company side]
    b -. "signed receipt" .-> a
    b --> mailbox[Mailbox]
    mailbox --> demo[Page of the<br>business wallet demo]
```

The access points are [Domibus](https://code.europa.eu/edelivery/domibus) 5.2.2,
the European Commission's open source software for eDelivery (EUPL 1.2). The
mailbox is a part of its own next to the wallet: walt.id's wallet cannot receive
such messages.

## Run

With the [business wallet demo](../business-wallet-demo/README.md) provisioned,
in `aspire/`:

```bash
Gbo__Profiles=qerds aspire run
```

The profile includes `business-wallet` and `eudi`. It starts two Domibus
servers, the page of the test authority on port 9435 and the mailbox, and shows
that mailbox on the page of the business wallet. The first run downloads an
image of about 900 MB; the servers take a few minutes to start and about 3 GB of
memory. The messages stay in a volume when the AppHost stops.

The unknown sender is a third Domibus and starts apart: start
`qerds-impostor-access-point` in the dashboard, or in `aspire/`:

```bash
aspire resource qerds-impostor-access-point start
```

## What to show

| Case                                                        | What happens                                                                       |
| ----------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| The authority sends a decision                              | it is in the mailbox, the sender sees "Ontvangen"                                  |
| An unknown sender uses the authority's name                 | the company side refuses it: nothing in the mailbox, for the sender "Niet bezorgd" |
| The company side is down for a while                        | "Wordt opnieuw geprobeerd", then delivered                                         |
| The company side stays down                                 | "Niet bezorgd" after about five minutes, no receipt                                |
| A company nobody knows                                      | "Niet bezorgd: onbekend bedrijf", nothing is sent                                  |
| A message is opened, then the company side is started again | the message is still in the mailbox                                                |
| The same message comes in twice                             | it is in the mailbox once                                                          |

Take the company side down and up again with Stop and Start of
`qerds-company-access-point` in the dashboard. `e2e/cases.sh` plays all cases on
the running servers, in ten to twenty minutes.

## What a receipt says

- The access point of the company side signs it. It does not say that anyone
  read the message.
- That access point also signs one for a company it does not know. So the sender
  looks the company up before it sends.
- "Niet bezorgd" says that no receipt came. When only the receipts got lost, the
  message can be in the mailbox after all.
- A sender cannot tell a refusal from an outage: Domibus reports the same error
  and tries both again.

## Not like a real service

- Not qualified: the certificates are made by `access-point/keys.sh`, and there
  is no trust service provider and no qualified timestamp.
- The two access points know each other from a fixed agreement
  (`internal/domibus/pmode.xml`) and the sender has a fixed list of companies.
  Real ones use a directory and dynamic discovery.
- The access points talk over plain HTTP inside one Docker network. The messages
  themselves are signed and encrypted; a real service also uses TLS.
- The access points keep their messages only as long as their containers. After
  a stop of the AppHost a message is lost that was under way, or that the
  mailbox had not collected yet (it does so every few seconds). A message that
  nobody collects is deleted after ten days.
- The administration of Domibus keeps its default password and its database is
  the built-in H2. The access points publish no port and listen on the Docker
  network of this test only (`QERDS_LISTEN_HOST`).
- All keys are in one volume, which each access point mounts.
- There is no login: whoever reaches port 9435 sends as the authority, and
  whoever reaches port 9434 reads the mailboxes.

## Configuration

| Variable              | Default |                                                               |
| --------------------- | ------- | ------------------------------------------------------------- |
| `QERDS_AUTHORITY_URL` |         | `sender`: the access point of the authority                   |
| `QERDS_IMPOSTOR_URL`  |         | `sender`: the access point of the unknown sender, may be down |
| `QERDS_COMPANY_URL`   |         | `mailbox`: the access point of the company side               |
| `QERDS_DATA_DIR`      | `/data` | the sent messages of `sender`, or the mailboxes of `mailbox`  |
| `QERDS_LISTEN_ADDR`   | `:8080` |                                                               |
