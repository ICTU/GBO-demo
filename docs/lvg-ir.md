# LVG / Installatie Register

Dit document beschrijft hoe de demo de pilot van de Landelijke Voorziening
Gebouwen (LVG) en het Installatie Register (IR) naspeelt. Het is de bestaande
[DvTP-toestemmingsflow](consent-flow.md) met een andere afnemer en bron: er is
geen nieuw consentpatroon.

## Twee toestemmingen

| Toestemming    | Wie aan wie                                                       | Waar vastgelegd         | In GBO                     |
| -------------- | ----------------------------------------------------------------- | ----------------------- | -------------------------- |
| Eigendomscheck | burger → IR: mag bij LVG controleren of een pand van de burger is | consent-register (DvTP) | ja                         |
| Inzage         | burger → installateur: mag de gegevens van dit pand in IR inzien  | Installatie Register    | nee, mock in `keyper-mock` |

De burger geeft beide toestemmingen na elkaar: eerst in MijnOverheid, en direct
daarna in IR. Pas als beide er zijn, vraagt IR LVG naar het eigendom; alleen bij
een bevestiging legt IR de toegang voor de installateur vast.

## Componenten

| Component                                       | Rol                                                                                               |
| ----------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| `keyper-mock` (9004)                            | IR/Keyper: aanvraag installateur, goedkeuring eigenaar, installatiegegevens                       |
| `ir-backend` (9410)                             | `dienstverlener-backend` met `QUERY_KIND=lvg`: stelt de eigendomsvraag via FSC                    |
| IR-peer `…1000`                                 | eigen FSC-afnemer (`ir-*` in `fsc-infra`), zodat de actorbinding IR onderscheidt                  |
| service `lvg`                                   | extra logische bron op de gedeelde provider-peer `…0200`, achter `bd-inway`, zoals RvIG           |
| `lvg-sidecar` (alleen bereikbaar voor de Inway) | `bron-sidecar`: plaatshouder → BSN, uit het consent-token                                         |
| `lvg-graphql-server`                            | mock-LVG: `vbo(bsn, vboId) { vboId }`                                                             |
| `LVG0001`                                       | policy-regel: dezelfde consentcontroles als DVT0001, scope vastgepind op `lvg:vbo:eigendom`       |
| `logboek-lvg`                                   | Logboek Dataverwerkingen van LVG: ontsleuteling van de identiteit, doorgifte en de eigendomscheck |
| `logboek-ir`                                    | Logboek Dataverwerkingen van IR als afnemer, met `nextLogbookId` naar LVG                         |

## Flow

```mermaid
sequenceDiagram
    autonumber
    actor B as Burger
    participant K as Keyper (IR)
    participant IB as ir-backend
    participant P as Toestemmingsportaal
    participant R as Consent-register
    participant PDP as PDP LVG
    participant S as Sidecar LVG
    participant L as LVG
    B->>K: verzoek openen, naar MijnOverheid
    K->>IB: POST /api/consent/start (scope lvg:vbo:eigendom)
    IB->>P: pushed request via FSC (PAR)
    P-->>IB: request_uri
    IB-->>K: redirect_to met client_id en request_uri
    K->>P: browser naar het portaal
    P-->>B: inloggen, verzoek tonen
    B->>P: inloggen, akkoord
    P->>R: consent met versleutelde waarden per bron
    R-->>P: consent-id en consent-token
    Note over P: token onder een eenmalige code
    P-->>K: /verzoek/terug met code en state
    K->>IB: POST /api/consent/complete (code, state)
    IB->>P: code en PKCE-verifier via FSC
    P-->>IB: consent-token
    Note over IB: token in de sessie (HttpOnly-cookie)
    IB-->>K: uitkomst en consent-id, zonder token
    K-->>B: goedkeuringsscherm
    B->>K: goedkeuren (IR-toestemming voor de installateur)
    K->>IB: POST /api/dvtp/query (vbo_id)
    IB->>PDP: vbo(plaatshouder, vboId) met consent-token via IR-outway
    PDP->>R: status?
    R-->>PDP: ACTIVE
    PDP->>S: ALLOW
    Note over S: plaatshouder naar BSN, ontsleuteld uit het token
    S->>L: vbo(bsn, vboId)
    L-->>S: vboId of null
    S-->>IB: vboId of null
    IB-->>K: antwoord, zonder token
```

`ir-backend` bewaart het consent-token in zijn sessie; de browser kent alleen
het consent-id. Bij elke opvraging door de installateur stelt IR dezelfde vraag
opnieuw. Trekt de burger de toestemming in MijnOverheid in, dan weigert de PDP
die herhaalde vraag. Moet `ir-backend` het token eerst vernieuwen, dan weigert
het portaal dat en stelt IR de vraag niet. In beide gevallen geeft IR niets
vrij.

De vier uitkomsten:

| Antwoord                         | Betekenis voor IR                                 |
| -------------------------------- | ------------------------------------------------- |
| het gevraagde VBO-id             | eigendom bevestigd                                |
| `null`                           | burger is geen eigenaar van dit pand              |
| weigering door de PDP            | geen geldige toestemming; eigendom niet bevestigd |
| `consent_ended` van `ir-backend` | toestemming beëindigd; de vraag is niet gesteld   |

## Logboek Dataverwerkingen

Elke eigendomsvraag laat onder één trace records achter bij twee
Verantwoordelijken:

| Logboek | Verwerkingsactiviteit          | Door                                                 |
| ------- | ------------------------------ | ---------------------------------------------------- |
| IR      | `ir-eigendom-controleren`      | `ir-backend`, met `nextLogbookId` naar LVG           |
| LVG     | `lvg-identiteit-ontsleuteling` | `lvg-sidecar`                                        |
| LVG     | `lvg-bronquery-doorgifte`      | `lvg-sidecar`                                        |
| LVG     | `lvg-vbo-eigendom`             | `lvg-graphql-server`, ook als het antwoord `null` is |

Een vraag die de PDP weigert, bereikt LVG niet en staat alleen in het logboek
van IR. Het developer-portal volgt de keten via `nextLogbookId`.

## Developer-portal

De scope bepaalt de afnemer: `lvg:*` gaat naar het Installatie Register (peer
`…1000`, `ir-backend`), elke andere scope naar Hypotheek-BV. Scenario's:
`issuance-lvg-eigendom`, `use-lvg-eigenaar-allow` en
`use-lvg-geen-eigenaar-allow`.

## Afwijkingen van het interactiediagram van de pilot

- De burger gaat vanuit Keyper rechtstreeks naar MijnOverheid, niet via LVG.
- MijnOverheid (DvTP) controleert de toestemming; LVG zoekt het VBO-id op en
  vergelijkt. De eigendomscontrole hoort niet bij MijnOverheid.

## Demo

```bash
aspire run   # in aspire/
```

Open het Installatie Register op <http://localhost:9004> en log in het portaal
in met BSN `123456789`; die burger bezit `0632010000099412` (Meidoornhof 12).
BSN `987654321` bezit `0632010000099413` en is dus geen eigenaar van
Meidoornhof 12.

## Open punten

- Met één toestemming kan IR voor elk VBO-id vragen of de burger eigenaar is. Of
  het VBO-id in de toestemming zelf moet staan, ligt bij de pilot.
