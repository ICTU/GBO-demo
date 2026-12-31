# Credential lifecycle in the demo

How to try the lifecycle of an attestation of the credential issuer with a
wallet: set how the issuer issues a type, run a test card or test by hand, and
read what happened. Written so that someone who did not build it can run the
scenarios and check the result.

The block is a demo tool. It changes the issuer's settings at runtime, for every
wallet on that issuer; a real deployment uses the configured settings only. The
portal's interface is in Dutch: the labels below are quoted as they appear, with
what they mean.

## 1. What you need

- **The credential issuer and the test relying party**, running and reachable
  for the wallet over public https URLs:

  ```bash
  cd aspire && Gbo__Profiles=eudi aspire run
  # TEST_RP_PUBLIC_URL: the public https URL the wallet reaches
  aspire/scripts/provision.sh test-relying-parties EUDI_TRUST_PUBLIC_URL=... TEST_RP_PUBLIC_URL=...
  ```

  Then start the AppHost again: `test-relying-party` starts once its
  configuration exists. See
  [the issuer's Run section](../services/eudi-credential-issuer/README.md#run)
  and [the test relying party](../services/test-relying-party/README.md#run) for
  the public URLs and the tunnel routes. Run
  `aspire/scripts/provision.sh test-relying-parties` again after adding an
  attestation type: the two relying parties are registered for the types the
  issuer has at that moment.

- **The block turned on** with two AppHost settings (see
  [the AppHost settings](../aspire/README.md#settings)), here as environment
  variables when the AppHost starts again:

  ```bash
  cd aspire && Gbo__Profiles=eudi \
    Gbo__CredentialIssuerInternalUrl=http://eudi-credential-issuer.eudi-internal:8081 \
    Gbo__TestRpInternalUrl=http://test-relying-party.eudi-internal:8081 \
    aspire run
  ```

  Only on your own machine, and not on a network others share: anyone who
  reaches the portal backend can then change the issuer's settings and revoke
  any of its credentials. With only `Gbo:TestRpInternalUrl` the block shows the
  presentation form and its list, without settings, timeline or test cards.

- **A wallet** that trusts the issuer and the relying parties (see
  [GBO trust lists](gbo-trust-lists.md)), and supports batch issuance and
  refresh tokens. The cards were last run with the GBO wallet for iOS. When a QR
  code does nothing, see
  [Debugging the EUDI wallet flow](debugging-eudi-wallet.md).

Open the [developer portal](http://localhost:9003), tab **EUDI**. The block is
**Credential lifecycle**, below the test PID and revocation blocks. In its
header, **voor** chooses the attestation type, **Testklok** shows and opens the
test clock (section 3), **live** polls every 3 seconds, and **vernieuwen** reads
the settings and the timeline again.

## 2. Setting how the issuer issues a type

Part **1 · Zo geeft de issuer dit type uit** ("how the issuer issues this type")
shows four tiles. Each says whether its value comes from the configuration
(**configuratie**) or was set here (**ingesteld**, or the card that set it).

| Tile                       | What it sets                                                                                                                                                                                                                                                                                                                                                   |
| -------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Exemplaren per verzoek** | copies per credential request: the batch size of the source, for every type of that source, unless the reuse policy sets a lower one for this type                                                                                                                                                                                                             |
| **Hergebruik**             | the reuse policy (ETSI TS 119 472-3): a base method every wallet knows (`once_only` or `limited_time`), optionally a preferred method before it (`rotating-batch`, `per-relying-party`), the batch size, and when the wallet should fetch new copies: at a number of unused copies left, or at a lifetime left. A wallet follows the first method it knows     |
| **Geldigheid**             | validity of a copy: days, 24 hours or minutes. Only days get a status list entry (ARF VCR_01b); minutes are there to see copies expire. Revoking an offer does not reach a copy without an entry: in a test PID offer with both formats, a format set to 24 hours or minutes stays valid until it expires, although the revocation block lists its status list |
| **Refresh**                | whether the token response carries a refresh token, and how long it lives                                                                                                                                                                                                                                                                                      |

**Wijzig** turns the tiles into one form; **Opslaan** sends only what changed,
one setting at a time, and says what was saved if the issuer refuses one.
**Terug naar configuratie** resets the type; the source's batch size has its own
reset button in the form. A change holds from the next issuance or refresh:
copies a wallet already has keep their validity, and an issued refresh token
keeps its lifetime. The issuer keeps the changes in memory: a restart brings
back the configuration.

While a test card runs on the type, the tiles are locked: the card set them, and
**Herstel** puts them back.

## 3. The test clock

**Testklok** in the header shows how far the issuer's test clock is ahead
(**echte tijd**: not at all). It opens a bar to move it ahead (**Vooruit**) or
back to the real time (**Echte tijd**).

The test clock moves only the issuer's own timers: the expiry of sessions,
access tokens and refresh tokens, for every wallet on the issuer. The validity
of copies, the wallet's proofs and the nonces keep the real time, as wallets and
verifiers do. So the clock lets you see what a wallet does with an expired
access token (card R), but not with an expired copy: for that, use a validity in
minutes and wait (card B). Put the clock back when you are done; **Herstel** of
a card that moved it does so itself.

## 4. Running a test card

Part **2 · Testen**, **Testkaart**. A card sets the type, lists the steps to
take with the wallet, and checks the timeline against what it expects. Run one
card at a time, on a type of the test PID or of another source with batch size 3
or more.

1. Choose the type in the header and the card in the list. The line below the
   list says what the card sets. A card that cannot run says why: a source batch
   size below 3, or fewer than two test relying parties registered for the type.
2. **Start** shows what the card changes, for all wallets on the issuer;
   **Bevestig en start** sets it. Only events after the start count.
3. Take the steps in order. Each step has its button: **Aanbod-QR** for the
   credential offer, **QR voor A** or **QR voor B** for a presentation request
   of test relying party A or B, **Klok 11 minuten vooruit** for card R. A QR
   block has a same-device link, and the `xcrun simctl openurl booted …` command
   that opens it in an iOS simulator. A card's **Aanbod-QR** of the test PID
   offers only the card's type, the SD-JWT VC or the mdoc, so the other format's
   settings do not change what the card checks. A step gets a tick, with its
   time, once the timeline shows it; a step counts only after the steps before
   it.
4. **Uitkomst** ("outcome") lists the card's checks: open (·), passed (✓) or
   failed (✗), with a note. A verdict, once given, stays.
5. **Herstel** ("restore") puts the type's settings back to the configuration,
   and the test clock back to the real time for a card that moved it. Use it
   before the next card.

The card follows the wallet of the first issuance after the start: its
refreshes, and the copies it showed. The line under the outcome names that
issuance. If it is another wallet's, **Andere wallet volgen** follows the next
wallet that gets the type. A run survives a reload and is shown in other tabs;
when the first issuance has left the timeline (50 minutes), the card keeps its
last result.

### The cards

The wallet decides when it fetches new copies; the issuer only offers the
policy. What the cards expect, and what the GBO wallet for iOS did on the last
run:

| Card | Sets                                                                     | Steps                                       | Checks                                                                                                          | Last run                                                                                                               |
| ---- | ------------------------------------------------------------------------ | ------------------------------------------- | --------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| A    | `once_only`, batch 3, new copies at 1 unused                             | fetch; show to A, B, A                      | 3 copies; each presentation shows another copy; after the 2nd presentation a new batch of 3                     | passed; the new batch came on the wallet's next background round                                                       |
| B    | `limited_time`, valid 30 minutes, new copy at 25 minutes left            | fetch; wait about 5 minutes (real time)     | 1 copy; a new copy of 1 before it expires                                                                       | passed; the wallet then fetched a new copy every 5 minutes, as each new copy is again valid 30 minutes                 |
| C    | `rotating-batch`, then `once_only`; batch 3                              | fetch; show to A, B, A, B                   | 3 copies; the wallet reuses copies (`rotating-batch`) or fetches a new batch (`once_only`)                      | passed with `rotating-batch`                                                                                           |
| D    | `per-relying-party`, then `limited_time`; batch 3                        | fetch; show to A, A again, B                | one issuance; the wallet keeps one copy per party (`per-relying-party`) or uses one copy (`limited_time`)       | passed with the fallback on `limited_time`: the wallet asked for 1 copy                                                |
| R    | `once_only`, batch 3, new copies at 1 unused; moves the clock 11 minutes | fetch; show to A; move the clock; show to B | 3 copies; after the 2nd presentation a token by refresh token that continues the session; then a new batch of 3 | passed; the issuer refused the wallet's expired access token (`invalid_token`), and a refresh followed 5 minutes later |

Every card turns refresh on, with a refresh token of 24 hours. New copies
replace the ones the wallet had: the issuer asks the source again and revokes
the earlier copies, which the timeline shows as **ingetrokken** with "vervangen
door een nieuwe uitgifte". The last runs in the table are from before that. **De
wallet koos …** under the outcome names the method the wallet followed, for C
and D.

### What the notes mean

- **credential geweigerd** or **token geweigerd** ("refused"), with the error:
  the issuer refused the followed wallet a request. A wallet that gets past it
  (a new nonce, a refresh, a later issuance) passes; one that does not fails the
  first open check after about 15 seconds.
- **… ; wacht op een refresh** ("waiting for a refresh"): the issuer refused an
  access token that has expired (`invalid_token`). Not an error: the wallet
  renews the token with its refresh token, on its own schedule. The note goes
  once the wallet refreshed. Another refusal the wallet does not get past still
  fails the card.
- **een wallet kreeg …** ("a wallet got …"): a refusal before the followed
  wallet's first issuance, possibly another wallet's: noted only.
- **een presentatie van dit type werd afgewezen** ("a presentation of this type
  was rejected"): the test relying party could not verify a presentation. It
  cannot say whose copy it was: noted only.

## 5. Testing by hand

Part **2 · Testen**, **Zelf testen** ("test yourself"), with the settings of
part 1 as they are. **Ophalen** has the offer QR of the type. **Tonen aan een
testpartij** ("show to a test relying party") asks a wallet for the type on
behalf of test relying party A or B, for the claims you choose; the request is
valid for 5 minutes. For the mdoc of the test PID the claims are its data
elements, such as `family_name`. The form shows the Dutch name that the issuer
publishes for a claim, with its technical name next to it. The test relying
party keeps no claim values: it records which copy was presented, to whom, and
with which status (`valid`, `revoked`, `expired`, `short_lived`).

## 6. Reading the timeline

Part **3 · Wat er gebeurde** ("what happened") shows the issuer's events and the
presentations of the last 50 minutes, per wallet session: **dit type** ("this
type") or **alle types**. A refresh starts a session of its own and names the
one it continues, so a wallet's sessions form one chain
(`sessie 1a2b3c4d → 5e6f7a8b`). The latest chain is open; the one a test card
follows is tagged **testkaart**.

| Event                         | Means                                                                                                                                                                                                                                                                                                                                 |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **sessie gestart**            | an offer (**Aanbod**) or a login (**Login**) for the types it names                                                                                                                                                                                                                                                                   |
| **token**                     | an access token, by pre-authorized code, authorization code or refresh token; for the test PID also the WIA status                                                                                                                                                                                                                    |
| **token geweigerd**           | a token request refused, for example a refresh token that has expired or a Wallet Instance the wallet provider revoked                                                                                                                                                                                                                |
| **uitgegeven**                | copies issued: how many of which type and format (**SD-JWT VC** or **mdoc**), how many keys the wallet offered, the batch size and where it came from, the proof type, the KA status, and for a PID whether its validity was shortened to the wallet provider's status or, for an mdoc, to the end of the Document Signer certificate |
| **ingetrokken**               | copies of the test PID revoked because the wallet provider revoked the Wallet Instance or the key storage                                                                                                                                                                                                                             |
| **status onbekend**           | a round could not read a wallet provider's status list; nothing was revoked, the next round tries again                                                                                                                                                                                                                               |
| **uitgesteld**                | deferred: the source had not answered yet                                                                                                                                                                                                                                                                                             |
| **geweigerd**                 | a credential request refused, with the error: also an access token that has expired, by the test clock or in real time                                                                                                                                                                                                                |
| **notificatie**               | the wallet's notification about the copies of one credential response: their type and format (**SD-JWT VC** or **mdoc**) and, for example, `credential_accepted`                                                                                                                                                                      |
| **getoond**                   | a presentation to a test relying party: the type and format (**SD-JWT VC** or **mdoc**) with the claims asked, which copy (by colour and key fingerprint) and its status                                                                                                                                                              |
| **geweigerd** / **afgewezen** | the wallet declined a presentation request, or the test relying party could not verify the answer                                                                                                                                                                                                                                     |

**WIA-status niet te controleren** or **KA-status niet te controleren** in
orange means the attestation carried no status entry: the issuer issued anyway.

### The wallet provider's status

The issuer checks the wallet provider's status of the Wallet Instance (WIA) and
of the key storage (key attestation): at issuance, and for the test PID every 24
hours after it. The GBO wallet's WIA and key attestations come from a wallet
provider the demo does not run, so the issuer cannot revoke them there. Instead:

- An open session shows **WIA intrekken** and **KA intrekken** when the timeline
  holds a status entry of that attestation. Each marks the entries of every
  session in the chain as revoked, in the issuer only: from then on a token
  request or credential request with them is refused, and the round revokes the
  test PID copies issued with them. The session gets the tag **WIA ingetrokken
  (demo)** or **KA ingetrokken (demo)**; **… herstellen** lifts the mark. When
  only some sessions took the mark, the tag says **deels ingetrokken (demo)**
  and both buttons stay: **… intrekken** marks the rest. A mark is on the entry:
  an entry the WIA and a key attestation share counts for both. A revoked copy
  stays revoked, and a restart of the issuer drops the marks.
- **Nu controleren** in the header of part 3 has the issuer check every test PID
  copy at once instead of after 24 hours, and says how many it checked, revoked
  and could not read. A copy valid 24 hours or less is not checked again. While
  a round or a change of a mark runs, the buttons of both wait for it.
- A session whose copies the daily check revoked, or could not check, after
  their issuance left the timeline says **uitgifte niet meer in de tijdlijn**
  instead of a number of copies; its **… herstellen** still lifts the marks made
  through it, also of an older key attestation that only the mark still names.
  Marks of sessions that have left the timeline altogether get a line of their
  own at the top, with **herstellen**, once the timeline could be read; it lifts
  those marks only, each by its entry. A refusal for a revoked WIA or key
  storage says **WIA-status ingetrokken** or **KA-status ingetrokken**.

A colour per key fingerprint makes a copy recognisable: the same colour on two
presentations is the same copy shown twice. Presentations of a copy whose
issuance is not in the timeline are grouped under **Presentaties zonder uitgifte
in de tijdlijn**.

The timeline holds no attribute values, codes, tokens or holder keys: a session
is named by a label, a copy by the first 16 characters of its key fingerprint.
The issuer keeps the events of the last 50 minutes, at most 1000; the test
relying party keeps its own for 50 minutes in memory.

## 7. When it does not do what you expect

- **No step gets a tick after the offer.** The wallet did not finish the
  issuance: look for **geweigerd** in the timeline, then see
  [Debugging the EUDI wallet flow](debugging-eudi-wallet.md).
- **A presentation does not count.** It must be of the card's type (an SD-JWT VC
  by its vct, an mdoc by its doctype), by the followed wallet, after the step
  before it. For card R, step 4 counts only a presentation after the card moved
  the clock; with the clock moved by the clock bar, the presentation after the
  previous step counts.
- **No new batch.** The wallet fetches new copies on its own schedule; in the
  last run the GBO wallet did so on a background round about every 5 minutes.
  Wait a round before you call it failed.
- **The settings are locked.** A card runs on the type, possibly from another
  tab: **Herstel** ends it.
- **The settings are back as configured.** The issuer restarted.
- **The test PID is refused with `temporarily_unavailable`.** The issuer could
  not read the wallet provider's status list; try again later.

## Traceability

The block belongs to the credential lifecycle epic,
[#745](https://github.com/ICTU/GBO-demo/issues/745). The cards were run with a
wallet in [#742](https://github.com/ICTU/GBO-demo/issues/742). The wallet
provider's status came with [#740](https://github.com/ICTU/GBO-demo/issues/740).
