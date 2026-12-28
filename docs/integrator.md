# Integrator namens een dienstverlener

Dit document beschrijft hoe de demo een integrator laat bevragen namens een
dienstverlener. Het is de bestaande [DvTP-toestemmingsflow](consent-flow.md),
met één verschil: niet de peer van de dienstverlener verbindt met de bron, maar
die van een softwarepartij die in opdracht van de dienstverlener werkt.

De functionele eisen voor DvTP behandelen zo'n integrator als verwerker van de
dienstverlener: hij mag de gegevens inzien en omzetten voor zover de opdracht
vraagt, zonder ze te bewaren, en hij wordt als eigen deelnemer toegelaten, per
dienstverlener en use case. De burger hoeft de integrator niet te zien; het
toestemmingsportaal toont hem daarom niet meer.

## Componenten

| Component                       | Rol                                                                                                 |
| ------------------------------- | --------------------------------------------------------------------------------------------------- |
| integrator-peer `…1100`         | eigen FSC-deelnemer (`int-*` in `fsc-infra`), met alleen een Outway                                 |
| `integrator-backend` (9423)     | `dienstverlener-backend` via `int-outway`: dezelfde inkomensvraag, met het consent van Hypotheek-BV |
| DelegatedServiceConnectionGrant | contract tussen integrator (delegatee), Hypotheek-BV (delegator) en BD (bron)                       |
| DvTP-toelatingsregister         | `integrations`: integrator `…1100` handelt voor `…0300`                                             |
| policy                          | consent aan de vertegenwoordigde partij, mandaat voor de handelende partij                          |

## Flow

```mermaid
sequenceDiagram
    autonumber
    participant I as integrator-backend
    participant O as int-outway (…1100)
    participant M as bd-manager
    participant N as bd-inway
    participant P as OpenFTV PDP
    participant R as toelatingsregister
    I->>O: GraphQL + consent-token van Hypotheek-BV
    O->>M: access token voor de gedelegeerde grant
    M-->>O: sub=…1100, act.sub=…0300
    O->>N: request + token
    N->>P: AuthZEN: subject.id=…1100, outway_delegator_peer_id=…0300
    R-->>P: acts_for van …1100 (live gelezen, per beslissing)
    P->>P: consent.dienstverlener_oin == …0300?<br/>…1100 actief en gemandateerd voor …0300?
    P-->>N: ALLOW / DENY
```

## Consequenties

### 1. Consentbinding

`dienstverlener_oin` wordt vergeleken met de **vertegenwoordigde** partij: de
delegator uit de gedelegeerde verbinding, en bij een directe aanroep
`subject.id` zoals voorheen. De integrator komt aan zijn bevoegdheid via een
eigen mandaat, niet via het consent: de engine (`INTEGRATOR_NOT_REGISTERED`)
eist dat de verbindende peer in het toelatingsregister actief is en voor die
dienstverlener mag handelen. De engine controleert het mandaat bij elke
gedelegeerde aanroep, ook bij regels zonder consent. Een integrator kan geen
consent gebruiken dat aan een andere dienstverlener of aan hemzelf is gegeven
(`CONSENT_ACTOR_MISMATCH`).

Het mandaat geldt in de demo voorlopig voor alle diensten van die
dienstverlener. Een integrator die voor één dienst werkt, kan daardoor ook een
consent voor een andere dienst van dezelfde dienstverlener gebruiken als de bron
de aanvraag toestaat.

OpenFSC vult de claims anders dan de FSC-spec doet vermoeden. De Manager van de
bron (v2.4.0, `get_token_info.sql`) zet de **delegator** in `act.sub` en de
verbindende peer in `sub`. Dat is het omgekeerde van RFC 8693, waar `act` de
handelende partij noemt. De policy leest de claim niet zelf maar het
AuthZEN-veld dat de Inway ervan maakt,
`subject.attributes.outway_delegator_peer_id`. Die naam zegt wat het is, en
blijft kloppen als OpenFSC de claim later rechttrekt.

Het token is ondertekend door de Manager van de bron zelf, op basis van een
contract dat alle drie de partijen tekenden. De delegator is daarmee net zo
betrouwbaar als `subject.id`.

### 2. Autorisatie-input

Ja. De Inway geeft de hele tokeninhoud door als `subject.properties`, en OpenFTV
zet die in OPA-input onder `input.subject.attributes`: de delegator, maar ook
`service_name`, `grant_hash` en `service_peer_id`. De policy leest de twee
rollen apart:

- `lib.acting_party`: `subject.id`, de peer die verbindt;
- `lib.represented_party`: de delegator, of `subject.id` bij een directe
  aanroep.

Een delegator die gelijk is aan de verbindende peer telt als directe aanroep. De
EUDI-regels blijven de verbindende peer controleren tegen de aangewezen
uitgevers (`designated_issuers` in `rules/eudi/eudi_helper.rego`). Weglaten van
het consent-token helpt een integrator dus niet: dan valt hij onder het
PID-regime en daar staat hij niet tussen de aangewezen uitgevers.

### 3. Toelating

Deels, en wel voldoende. Een gedelegeerd contract komt bij de autosign van de
bron binnen met drie peer-ID's en `grant_types: [3]`, zonder grantdata.
`policies/fsc/autosign.rego` laat `delegatedServiceConnection` nu toe als:

- beide tegenpartijen elk zelf toegelaten, actief en voor deze bron
  geregistreerd zijn, net als bij een gewone verbinding;
- er precies twee tegenpartijen zijn en één daarvan in het register voor de
  andere mag handelen; anders `DELEGATION_NOT_REGISTERED`.

Welke van de twee de delegator is, ziet de autosign niet. Een contract dat
andersom is getekend (Hypotheek-BV als delegatee namens de integrator) wordt dus
toegelaten. Bij de eerste aanroep weigert de policy het alsnog, omdat de
richting dan wél in het token staat. Toelating per dienst of use case kan pas
als OpenFSC de grantdata in de autosign-input meestuurt.

### 4. Registratie in de catalogus

In het **DvTP-toelatingsregister**, als `integrations` in de
deploymentconfiguratie:

```json
{"integrator_peer_id": "99999999900000001100",
 "service_provider_peer_id": "99999999900000000300"}
```

Deze registratie van alleen de integrator en de dienstverlener is een
tussenstap. Volgens de
[werkhypothese van Q-94](https://github.com/ICTU/GBO-TO/issues/178#issuecomment-7949442150)
omvat een mandaat één of meer diensten van de dienstverlener.
[REQ-106](https://ictu.github.io/GBO-TO/main/requirements/consent/#req-106)
vereist ook een geldigheidsperiode.
[#702](https://github.com/ICTU/GBO-demo/issues/702) voegt beide toe aan het
mandaat.

Regel-ID's horen bij de policies van één bron en staan daarom niet in het
mandaat. Welke data sets een dienstverlener mag vragen staat per dienst in
`service_providers` van hetzelfde register (zie
[consent-flow.md](consent-flow.md#weigeringen-en-uitkomsten)). Een consent bevat
daardoor alleen geregistreerde data sets, en de regel van de bron controleert
dat het consent dekt wat er gevraagd wordt. Dat begrenst ook de integrator. Een
configuratie die nog `rules` bij een integratie noemt, laat het register niet
starten.

Het register levert elke integratie aan OpenFTV als `acts_for` op de entry van
de integrator: een lijst met per dienstverlener `{"peer_id": "…"}`. De autosign
en de request-policy lezen hetzelfde feed.

Het contract alleen is niet genoeg. Het zegt dat drie partijen mogen verbinden,
en het blijft geldig nadat een integrator is geschorst. Het register wordt per
aanroep gelezen: schorsen of een mandaat intrekken werkt vanaf de eerstvolgende
beslissing.

De integratie staat nog in configuratie en niet in de beheer-UI. Dat is bewust
klein gehouden. Een integratie laat ook niemand toe: integrator en
dienstverlener hebben elk een eigen actieve entry nodig.

### 5. Logging

- **LDV bij de bron:** `bron-sidecar` en `graphql-server` leggen de integrator
  vast als `foreignOperation.processor`
  (`https://fsc.gbo.overheid.nl/peers/…1100`), want `ForeignProcessor` leest
  `sub`. De dienstverlener staat níet in het record; LDV heeft geen veld voor
  "namens".
- **LDV bij de afnemer:** `integrator-backend` schrijft in het logboek van
  Hypotheek-BV, met `nextLogbookId` naar de bron. De
  verwerkingsverantwoordelijke is dus Hypotheek-BV; de integrator bewaart zelf
  niets.
- **FSC-transactielog van de bron:** legt beide rollen vast,
  `delegated_src_outway_peer_id=…1100` en
  `delegated_src_delegator_peer_id=…0300`.
- **ADL:** de AuthZEN-request, inclusief `subject.attributes`, en dus ook de
  delegator.

Wie aan de bronkant wil weten namens wie een verwerker vroeg, vindt dat via de
FSC-transactielog of de trace naar het logboek van de afnemer, niet in het eigen
LDV-record. Als dat eigen record het moet tonen, is het een aanpassing in
`ldv-client` (bijvoorbeeld `act.sub` meenemen) en een vraag voor de
LDV-standaard.

## Upstream-bevindingen

- **Autosign zonder grantdata:** de autosign-input heeft geen grantdata, dus
  geen richting van de delegatie en geen dienst.
- **`act.sub` is de delegator:** OpenFSC wijkt af van RFC 8693. Voor de demo
  maakt dat niet uit (zie vraag 1), maar het verdient een issue bij OpenFSC.
- **Delegator tekent handmatig:** de Manager van Hypotheek-BV heeft geen
  autosign. `seed-bri-delegation-int.sh` accepteert het contract namens
  Hypotheek-BV, zoals de beheerder dat in de Controller-UI zou doen.
- **Reden ontbreekt in de 401:** de Inway geeft de weigeringsreden nog niet
  door. Zie de ADL of de PDP-console voor de code.

## Lokaal testen

De demo gebruikt standaard de directe route: Hypotheek-BV verbindt zelf. De
integrator is opt-in. Start eerst `aspire run` of
`Gbo__Profiles=full aspire run` en daarna
`Gbo__Profiles=dvtp,integrator aspire run`. Dat maakt de integrator-peer aan
(profiel `integrator`), seedt het gedelegeerde contract (the `fsc-seed-int`
step) en start `integrator-backend`. Het toelatingsregister kent de integrator
al; zonder peer en contract doet die registratie niets.

Geef daarna consent aan Hypotheek-BV (`…0300`) en stuur de query naar
`integrator-backend`:

```bash
login=$(curl -sS -X POST localhost:9405/portal/login \
  -H 'Content-Type: application/json' -d '{"citizen_bsn":"123456789"}' | jq -r .token)
token=$(curl -sS -X POST localhost:9405/portal/consents \
  -H "Authorization: Bearer $login" -H 'Content-Type: application/json' \
  -d '{"dienstverlener_oin":"99999999900000000300","scopes":["bd:ib:2025"],"use_case":"hypotheek","validity_seconds":3600,"information_confirmed":true}' \
  | jq -r .consent_token)
curl -sS -X POST localhost:9423/api/dvtp/query \
  -H 'Content-Type: application/json' \
  -d "{\"consent_token\":\"$token\",\"belastingjaren\":[2025]}"
```

Het token van deze developer-API is vijf minuten geldig
(`CONSENT_PROOF_LIFETIME`, standaard `5m`) en heeft geen refresh token: geef na
die vijf minuten opnieuw consent, anders weigert de PDP met
`CONSENT_TOKEN_EXPIRED`.

Demo shortcut: zo'n toestemming is maar één looptijd van het token bruikbaar,
omdat deze API geen refresh token geeft.
[REQ-19](https://ictu.github.io/GBO-TO/main/requirements/consent/#req-19) vraagt
dat een toestemming binnen haar geldigheid steeds bruikbaar is. De integrator
krijgt de refresh zodra [#702](https://github.com/ICTU/GBO-demo/issues/702) hem
naar de pushed-authorization flow brengt.

| Situatie                                                            | Uitkomst                                                                                                                                                                                         |
| ------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| consent aan Hypotheek-BV, integrator gemandateerd voor Hypotheek-BV | ALLOW                                                                                                                                                                                            |
| consent aan een andere dienstverlener                               | `CONSENT_ACTOR_MISMATCH`                                                                                                                                                                         |
| integrator alleen gemandateerd voor een andere dienstverlener       | `INTEGRATOR_NOT_REGISTERED`                                                                                                                                                                      |
| geen integratie in het register                                     | `INTEGRATOR_NOT_REGISTERED`; een nieuw gedelegeerd contract blijft `proposed` met `DELEGATION_NOT_REGISTERED`                                                                                    |
| integrator gepauzeerd in het register, mandaat aanwezig             | `INTEGRATOR_NOT_REGISTERED`; een nieuw gedelegeerd contract blijft `proposed` met `PARTY_NOT_ACTIVE`                                                                                             |
| toelatingsregister onbereikbaar                                     | `PIP_UNAVAILABLE` (in de trace `INTEGRATOR_REGISTER_UNAVAILABLE`); de afnemer ziet alleen `ACCESS_DENIED`. Een nieuw gedelegeerd contract blijft `proposed` met `ADMISSION_REGISTER_UNAVAILABLE` |

De policytests dekken dezelfde gevallen voor directe en gedelegeerde aanroepen
(`dvt0001_test.rego`, `engine_test.rego`, `lvg_engine_test.rego`,
`autosign_test.rego`).
