# qerds-demo

## Purpose

Demo tool, made to be thrown away: tries registered delivery (AS4) from a test
authority to the mailbox of a company. Not part of the GBO chain, and no GBO
service may call it. How to run it: [README.md](README.md).

## Contracts

- One program, two commands: `sender` (`internal/sender`) and `mailbox`
  (`internal/mailbox`). They share only `internal/delivery` and never talk to
  each other but through the access points. `internal/domibus` implements the
  access point of both.
- `business-wallet-demo` reads the mailbox (`internal/mailbox` there) when
  `EBW_MAILBOX_URL` is set, which the profile `qerds` does. The mailbox and the
  access points have no login or a default one: they publish no port and listen
  on the network `qerds` of the AppHost only.
- `delivery.Companies` equals `demo.Companies` of `business-wallet-demo`.
- A message leaves the access point only after it is on disk in the mailbox:
  Domibus deletes what it handed out (`retention_downloaded="0"`).
- The sender keeps a message, with an id of its own, before it hands it over: an
  access point that took it without answering is asked about it later.
- "Received" is a signed receipt of the company's access point. The page never
  says that a message was read, or that a sender was refused: the sending side
  cannot know either.

## Pitfalls

- The Domibus image puts its REST plugin first in the message filters, without
  the tables that plugin needs, so messages get stuck. `Setup` puts the web
  service plugin first, before it loads the agreement.
- Domibus refuses an agreement (PMode) that is not uploaded as `text/xml`.

## Dependencies

- `internal/domibus` follows the Domibus version pinned in `aspire/apphost.go`:
  its administration has no published interface, so run `e2e/cases.sh` when you
  change that version.

## Verify

- `go test ./...` here, and `e2e/cases.sh` with the servers running.
