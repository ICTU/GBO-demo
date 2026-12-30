# DvTP-toestemmingsflow

Dit document beschrijft hoe een burger toestemming verleent, hoe een
dienstverlener die toestemming gebruikt en hoe intrekking onmiddellijk in het
autorisatiebesluit doorwerkt.

`S01` is de architectuurcode die in de demo voor het consent-register wordt
gebruikt. Het is geen afzonderlijke service naast het consent-register.

## Componenten

```mermaid
flowchart LR
    Citizen["Burger"]
    ConsumerUI["Dienstverlener frontend"]
    ConsumerBE["Dienstverlener backend"]

    subgraph ConsentDomain["Toestemmingsdomein"]
        Portal["Toestemmingsportaal"]
        BSNk["BSNk-mock"]
        Register["Consent-register S01"]
        ConsentDB["Consent-database"]
    end

    subgraph FSC["OpenFSC transport"]
        Outway["FSC Outway"]
        Inway["FSC Inway"]
    end

    subgraph Authorization["Autorisatie"]
        Mapper["OpenFTV mapper"]
        Policy["Rego-policy DVT0001"]
    end

    Source["Bron-sidecar en GraphQL-bron"]

    Onboarding["Toelatingsregister"]

    Citizen --> ConsumerUI
    ConsumerUI --> ConsumerBE
    ConsumerBE -- "PAR en code via FSC" --> Portal
    ConsumerUI -- "client_id en request_uri" --> Portal
    Portal --> Onboarding
    Portal --> BSNk
    Portal --> Register
    Register --> ConsentDB
    Portal -- "code en state" --> ConsumerUI
    ConsumerBE --> Outway
    Outway --> Inway
    Inway --> Mapper
    Mapper --> Policy
    Policy --> Register
    Policy --> Inway
    Inway --> Source
    Source --> ConsumerBE
```

Het consent-token noemt de burger alleen in versleutelde waarden per bron: een
pseudoniem voor elke bron en een identiteit voor een bron op de Autorisatielijst
BSN. BSNk maakt ze voor het OIN van die bron, en alleen die bron kan ze
ontsleutelen. De dienstverlener krijgt geen identificator van de burger. Het
consent-register bewaart die waarden niet; ze worden tijdens het aanmaken van
het token kortstondig verwerkt. Voor burgergerichte listing en ownership
gebruikt het register een afzonderlijke, portaalgebonden `subject_ref`.

Die `subject_ref` leidt het portaal zelf af: een HMAC van het BSN met een
geheime sleutel van het portaal (`SUBJECT_REF_KEY`). Hetzelfde BSN geeft altijd
dezelfde verwijzing, dus het portaal vindt een burger bij elke inlog terug
zonder BSNk. Onder die verwijzing bewaart het register ook de polymorfe waarden
uit de eerste activering. Het portaal activeert een burger dus één keer, bij de
eerste toestemming; bij elke volgende toestemming laat het die waarden alleen
nog transformeren. Bekijken en intrekken roepen BSNk niet aan.

## 1. Toestemming verlenen

De dienstverlener stuurt zijn verzoek niet via de browser maar server-side, als
pushed authorization request (PAR, RFC 9126) via FSC. De browser draagt alleen
het `client_id` en een kortlevende referentie (`request_uri`) naar het portaal,
en daarna een eenmalige code terug. De dienstverlener wisselt die code via FSC
in voor het consent-token, met zijn PKCE-verifier (RFC 7636). Het token staat
nooit in een URL of in browser storage.

```mermaid
sequenceDiagram
    autonumber
    actor Citizen as "Burger"
    participant UI as "Dienstverlener frontend"
    participant BE as "Dienstverlener backend"
    participant Portal as "Toestemmingsportaal"
    participant TLR as "Toelatingsregister"
    participant BSNk as "BSNk-mock"
    participant Register as "Consent-register S01"

    Citizen->>UI: Start aanvraag
    UI->>BE: POST /api/consent/start (service, scopes)
    BE->>BE: Maak state en PKCE-verifier, bewaar ze in de sessie
    BE->>Portal: POST /par via FSC (client_id, service, scope, redirect_uri, state, code_challenge)
    Portal->>Portal: Provider = FSC peer ID uit Fsc-Authorization
    Portal->>TLR: Registratie van de provider
    TLR-->>Portal: Naam, actief, services met doel, return locations
    alt Verzoek klopt niet met de registratie
        Portal-->>BE: OAuth-fout met reason code
        BE-->>UI: Weigering, de burger gaat niet naar het portaal
    else Verzoek klopt
        Portal-->>BE: request_uri en expires_in
        BE-->>UI: Redirect-URL met alleen client_id en request_uri
    end

    UI->>Portal: /toestemming/start?client_id=…&request_uri=…
    Citizen->>Portal: Log in (start-URL vijf minuten in een cookie)
    Portal->>Portal: Resolve: bind de referentie aan de burger
    Portal-->>Citizen: Naam en doel uit de registratie, data sets, valid_until
    Citizen->>Portal: Bevestig dat de informatie gelezen is, geef toestemming of weiger

    opt Toestemming
        Portal->>Portal: subject_ref = HMAC van het BSN
        Portal->>BSNk: Activeer (eerste keer) en transformeer per bron
        BSNk-->>Portal: Versleutelde waarden per bron
        Portal->>Register: Maak consent met waarde per bron, subject_ref, OIN, scopes en client_peer
        Register-->>Portal: Consent-id, consent-token, expires_at en refresh token
        Portal->>Portal: Leg ze onder een eenmalige code (60 s)
    end
    Portal-->>Citizen: Bevestiging, daarna redirect_uri met code en state (of error en state)

    Citizen->>UI: Volgt de redirect
    UI->>UI: Lees code en state, haal ze uit de adresbalk
    UI->>BE: POST /api/consent/complete (code, state)
    BE->>BE: Controleer state
    BE->>Portal: POST /token via FSC (code, code_verifier)
    Portal-->>BE: access_token (het consent-token), expires_in, refresh_token
    BE->>BE: Bewaar token, refresh token en verloopmoment in de sessie (HttpOnly-cookie)
    BE-->>UI: Uitkomst, zonder token
```

Later vernieuwt de provider het consent-token met zijn refresh token, zonder de
burger (wanneer, staat in
[Vernieuwen bij de provider](#vernieuwen-bij-de-provider)):

```mermaid
sequenceDiagram
    autonumber
    participant BE as "Dienstverlener backend"
    participant Portal as "Toestemmingsportaal"
    participant BSNk as "BSNk-mock"
    participant Register as "Consent-register S01"

    BE->>Portal: POST /token via FSC (grant_type=refresh_token, refresh_token)
    Portal->>Portal: Client = FSC peer ID uit Fsc-Authorization
    Portal->>Register: POST /proofs/refresh/check (refresh_token, client_peer)
    alt Token geweigerd
        Register-->>Portal: invalid_grant of invalid_scope
        Portal-->>BE: Dezelfde fout, zonder aanroep van BSNk
    else Token geldig
        Register-->>Portal: consent_id, subject_ref en scopes, zonder waarden
        Portal->>Register: GET /subjects/{subject_ref}/polymorphic
        Register-->>Portal: PI en PP
        Portal->>BSNk: Transformeer per bron
        BSNk-->>Portal: Versleutelde waarden per bron
        Portal->>Register: POST /proofs/refresh (refresh_token, client_peer, waarden per bron)
        Register-->>Portal: Nieuw consent-token en expires_at
        Portal-->>BE: access_token en expires_in, zonder nieuw refresh_token
    end
```

De pseudonimisering is ongewijzigd: bij de eerste toestemming van een burger
activeert het portaal het BSN bij BSNk en bewaart het register de polymorfe
waarden onder `subject_ref`; bij elke toestemming leest het portaal de
Autorisatielijst BSN (hooguit eens per `BSN_AUTHORISATION_LIST_MAX_AGE`) en laat
het de waarden per bron transformeren. Het register bewaart het consent zonder
die waarden en ondertekent het token met ES256. Bij elke refresh laat het
portaal de waarden opnieuw transformeren (zie
[Looptijd van het token en vernieuwen](#looptijd-van-het-token-en-vernieuwen)).

Dit wijkt af van figuur 4 van het Globaal Ontwerp, waar de dienstverlener scope
en doelbinding in de redirect meegeeft en de toestemmingsvoorziening het
consent-id en de versleutelde waarden via een redirect terugstuurt: in de demo
gaat het verzoek server-side via FSC en gaat alleen een eenmalige code door de
browser.

### Weigeringen en uitkomsten

Het portaal controleert het verzoek bij PAR tegen de registratie van de provider
in het toelatingsregister, in deze volgorde. Een geweigerd verzoek bereikt de
burger niet.

De data sets worden in twee stappen gecontroleerd. Eerst moet elke data set
bekend zijn bij het portaal (`UNKNOWN_SCOPE`); daarna moet elke data set
geregistreerd zijn voor de gevraagde service van deze provider
(`SCOPE_NOT_REGISTERED`). Een data set die bij een andere service van dezelfde
provider of bij een andere provider is geregistreerd, telt niet. Het portaal
weigert het hele verzoek en versmalt het niet tot de geregistreerde data sets.

De provider krijgt de weigering als antwoord op zijn eigen PAR-verzoek: de
HTTP-status, `error`, `reason` en een `error_description` die zegt wat er aan
het verzoek mankeert. De
[backend van de provider](../services/dienstverlener-backend/README.md#asking-for-consent)
geeft de foutvelden door aan de frontend en bepaalt de HTTP-status op basis van
de fout. Bij `SCOPE_NOT_REGISTERED` blijft de status `400`. Wat de provider
daarvan aan de burger toont, bepaalt hij zelf. De twee demo-providers tonen de
burger één zin, dat het ophalen (of de controle) via MijnOverheid niet gestart
kan worden, met "Probeer het later opnieuw" alleen als opnieuw proberen kan
helpen: bij een storing zonder reden en bij een `503`. Draagt het antwoord een
`reason` of een `error_description`, dan staat daaronder een dichtgeklapt blok
"Alleen voor de demo" met de status en de drie velden, onvertaald.

| Moment              | HTTP | `error`                   | `reason`                         | Wanneer                                                                                                                                                                                                                                             |
| ------------------- | ---- | ------------------------- | -------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| PAR                 | 401  | `invalid_client`          |                                  | Geen `Fsc-Authorization`                                                                                                                                                                                                                            |
| PAR                 | 413  | `invalid_request`         | `INITIATION_INCOMPLETE`          | De body is groter dan 64 KiB                                                                                                                                                                                                                        |
| PAR                 | 400  | `invalid_request`         | `INITIATION_INCOMPLETE`          | De body is niet `application/x-www-form-urlencoded`, een parameter komt meer dan eens voor, of de body bevat een `request_uri`                                                                                                                      |
| PAR                 | 400  | `invalid_request`         | `INITIATION_INCOMPLETE`          | Verplicht veld ontbreekt (`response_type=code`, `client_id`, `service`, `scope`, `redirect_uri`, `state`, `code_challenge` met `S256`), of `valid_until` is ongeldig                                                                                |
| PAR                 | 503  | `temporarily_unavailable` | `ADMISSION_REGISTER_UNAVAILABLE` | Het toelatingsregister is niet bereikbaar (fail closed)                                                                                                                                                                                             |
| PAR                 | 400  | `unauthorized_client`     | `PARTY_NOT_ACTIVE`               | De peer is niet toegelaten of niet actief                                                                                                                                                                                                           |
| PAR                 | 400  | `invalid_request`         | `INITIATION_MISMATCH`            | `client_id` is niet de FSC peer die pusht, de service is niet bij de provider geregistreerd, of `client_name` of `purpose` wijkt af van de registratie                                                                                              |
| PAR                 | 400  | `invalid_scope`           | `UNKNOWN_SCOPE`                  | Een onbekende data set                                                                                                                                                                                                                              |
| PAR                 | 400  | `invalid_scope`           | `SCOPE_NOT_REGISTERED`           | Een bekende data set die niet voor de gevraagde service van deze provider is geregistreerd                                                                                                                                                          |
| PAR                 | 400  | `invalid_request`         | `RETURN_URL_NOT_REGISTERED`      | `redirect_uri` is geen geregistreerde return location (exacte vergelijking)                                                                                                                                                                         |
| PAR                 | 500  | `server_error`            |                                  | Interne fout: het verzoek kan niet worden bewaard                                                                                                                                                                                                   |
| Resolve, beslissing | 401  |                           |                                  | Geen of ongeldig portaaltoken van de burger                                                                                                                                                                                                         |
| Beslissing          | 400  |                           |                                  | De body is geen `{"decision": "grant" of "deny", "scopes": [...], "information_confirmed": true}`                                                                                                                                                   |
| Beslissing          | 400  |                           | `CONFIRMATION_MISSING`           | Een `grant` zonder `"information_confirmed": true`: de burger heeft niet bevestigd de informatie over dienstverlener, doel, gegevens en looptijd te hebben gezien. Er komt geen consent en geen aanroep van BSNk; de referentie blijft bruikbaar    |
| Beslissing          | 400  |                           |                                  | Een `grant` zonder data sets, met een lege data set of met een data set die dubbel genoemd wordt; de referentie blijft bruikbaar                                                                                                                    |
| Resolve, beslissing | 404  |                           | `REQUEST_URI_UNKNOWN`            | Onbekende referentie                                                                                                                                                                                                                                |
| Resolve, beslissing | 410  |                           | `REQUEST_URI_EXPIRED`            | Verlopen referentie (`PAR_REQUEST_LIFETIME`, standaard 10 minuten)                                                                                                                                                                                  |
| Resolve, beslissing | 410  |                           | `REQUEST_URI_SPENT`              | Referentie al gebruikt voor een beslissing                                                                                                                                                                                                          |
| Resolve             | 400  |                           | `CLIENT_ID_MISMATCH`             | `client_id` in de URL is niet de provider die de referentie pushte                                                                                                                                                                                  |
| Resolve, beslissing | 403  |                           | `REQUEST_URI_OTHER_CITIZEN`      | Referentie is al aan een andere burger gebonden                                                                                                                                                                                                     |
| Beslissing          | 403  |                           | `REQUEST_URI_NOT_RESOLVED`       | Beslissing zonder voorafgaande resolve                                                                                                                                                                                                              |
| Beslissing          | 400  |                           |                                  | Een `grant` met een data set die niet gevraagd is; de referentie blijft bruikbaar                                                                                                                                                                   |
| Resolve, beslissing | 502  |                           |                                  | Interne fout, zoals een ontbrekende opslag van verzoeken of een subject reference die niet af te leiden is                                                                                                                                          |
| `/token`            | 401  | `invalid_client`          |                                  | Geen `Fsc-Authorization`                                                                                                                                                                                                                            |
| `/token`            | 413  | `invalid_request`         |                                  | De body is groter dan 64 KiB                                                                                                                                                                                                                        |
| `/token`            | 400  | `invalid_request`         |                                  | De body is niet `application/x-www-form-urlencoded`, een parameter komt meer dan eens voor, `grant_type` ontbreekt, `code` of `redirect_uri` ontbreekt (code), `refresh_token` ontbreekt (refresh), of `client_id` is niet de FSC peer die aanroept |
| `/token`            | 400  | `unsupported_grant_type`  |                                  | Een andere `grant_type` dan `authorization_code` of `refresh_token`                                                                                                                                                                                 |
| `/token`            | 400  | `invalid_grant`           |                                  | Code onbekend, al ingewisseld, ouder dan 60 seconden, van een andere provider, met een andere `redirect_uri` dan in het verzoek, of met een verkeerde `code_verifier`                                                                               |
| `/token` (refresh)  | 400  | `invalid_grant`           |                                  | Refresh token onbekend of van een andere client (FSC peer), of de toestemming is ingetrokken of voorbij `valid_until`; BSNk wordt niet aangeroepen                                                                                                  |
| `/token` (refresh)  | 400  | `invalid_scope`           |                                  | Een `scope` die niet de hele toestemming is                                                                                                                                                                                                         |
| `/token`            | 500  | `server_error`            |                                  | Interne fout, zoals een ontbrekende opslag van codes, of bij een refresh: BSNk of het register geeft geen antwoord, of het logboek bevestigt de transformatie niet. De provider houdt dan zijn huidige token tot `exp`                              |

Bij een geweigerde referentie toont het portaal één foutpagina, zonder link en
zonder redirect. Na een beslissing gaat de burger naar de geregistreerde return
location:

| Beslissing            | Return-URL                     | Uitkomst bij de provider                                        |
| --------------------- | ------------------------------ | --------------------------------------------------------------- |
| Toestemming           | `?code=…&state=…`              | `granted`; het token staat in de sessie van de provider-backend |
| Geweigerd             | `?error=access_denied&state=…` | `denied`; geen consent                                          |
| Consent maken mislukt | `?error=server_error&state=…`  | `failed`                                                        |

### Demo shortcuts

- De registratie van providers (services, doel, data sets per service, return
  locations) staat in de config van het toelatingsregister, niet in zijn
  database. Een echte uitrol beheert die in het register of een
  dienstencatalogus.
- De data sets staan per jaar uitgeschreven in de registratie (`bd:ib:2025`,
  `bd:ib:2024`). De dienstencatalogus
  ([#382](https://github.com/ICTU/GBO-demo/issues/382)) leidt ze af van het
  wettelijke plafond per use case en neemt deze registratie over.
- Het toelatingsregister controleert niet of een geregistreerde data set
  bestaat: de lijst bekende data sets staat in het portaal
  (`CONSENT_KNOWN_SCOPES`). Een data set met een tikfout wordt geregistreerd en
  is dan nooit aan te vragen. De dienstencatalogus (#382) kent de data sets en
  kan dat wel controleren.
- De data sets worden alleen bij PAR tegen de registratie gecontroleerd, niet
  opnieuw bij de beslissing van de burger.
- De demo-providers tonen bij een geweigerde start de `reason` en de
  `error_description` van het portaal in hun eigen scherm, in een blok dat als
  demo-hulpmiddel is gemarkeerd, zodat de oorzaak zonder de ontwikkeltools van
  de browser te zien is. Een echte provider kiest zelf zijn melding voor de
  burger en legt de reden vast in zijn eigen log.
- consent-portal-backend leest het toelatingsregister rechtstreeks over het
  Docker-netwerk `dvtp-onboarding`, zonder eigen read-listener of mTLS.
- Request store en code store zijn in-memory, met één replica: een herstart laat
  open verzoeken en codes vervallen.
- De FSC-listener van het portaal (`/par`, `/token`) vertrouwt
  `Fsc-Authorization` zonder de handtekening te verifiëren. Hij is, net als
  `consent-status`, alleen via `cr-inway` bereikbaar (`FSC_LISTEN_HOST`, zie
  [FSC-listeners achter de Inway](fsc-service-isolation.md)). Een echte uitrol
  verifieert het token of zet mTLS tussen Inway en service.
- De bekende data sets zijn backend-config naast de teksten van de portal.
- De portal-login (mock-DigiD) is een bearer-token in `sessionStorage`; een
  echte uitrol houdt de sessie van de burger server-side achter een
  HttpOnly-cookie.
- `valid_until` wordt niet tegen de registratie gecontroleerd, en een provider
  die tussen PAR en beslissing wordt gedeactiveerd, krijgt binnen de looptijd
  van het verzoek nog een consent.
- De sessies van de provider-backends zijn in-memory. In de demo draaien alle
  frontends op één host, dus de browser stuurt de sessiecookie van elke provider
  naar de `/api`-proxy van elke frontend; een echte uitrol geeft elke provider
  een eigen origin.
- De directe `POST /portal/consents` blijft bestaan als developer-API (token in
  het antwoord, doel uit het verzoek); het developer portal en de integrator
  gebruiken die. Een verzoek zonder data set, met een data set die het portaal
  niet kent of zonder doel (`use_case`) weigert die API met `400` en reden
  `CONSENT_SCOPE_MISSING`, voordat BSNk wordt aangeroepen; er wordt dan niets
  vastgelegd en er is geen standaarddoel (#601). Die API slaat de
  toelatingscontroles van het pushed request over: ook een inactieve of
  niet-geregistreerde dienstverlener krijgt er een consent mee, en wie een
  portal-login heeft, kan er via de `/portal-api`-proxy van het portaal een
  token voor elke `dienstverlener_oin` mee laten maken. Ook deze API weigert een
  consent zonder `"information_confirmed": true` met `CONFIRMATION_MISSING`; het
  developer portal stuurt die bevestiging namens de burger mee. Het developer
  portal bewaart de tokens die het zo krijgt in `sessionStorage`. De belofte
  hierboven dat het token nooit in een URL of in browser storage staat, geldt
  dus voor de stroom van de dienstverlener, niet voor deze API. Een echte uitrol
  heeft zo'n endpoint niet voor tokens van burgers, of beperkt het tot de
  ontwikkelomgeving.

Het token bevat de bindings waarop de PDP later beslist:

- `consent_id` en `jti`. De `jti` is 16 willekeurige bytes als base64url zonder
  padding: 128 bits, de minimale entropie die het NL GOV Assurance profile for
  OAuth 2.0 vraagt;
- `encrypted_subject`: per bron, onder haar OIN, een versleuteld pseudoniem
  (`pseudonym`) en, als de bron op de Autorisatielijst BSN staat, een
  versleutelde identiteit (`identity`), elk met de sleutelversie;
- scopes en optionele veldselecties;
- `dienstverlener_oin`;
- issuer, audience en geldigheid via `iat`, `nbf`, `exp` en `valid_until`.
  `valid_until` is het einde van de toestemming; `exp` mag daarvóór liggen (een
  kortlevend proof), maar niet erna. De PDP weigert een proof met `exp` na
  `valid_until` met `CONSENT_CONTEXT_INVALID`.

### Looptijd van het token en vernieuwen

`valid_until` is het einde van de toestemming. `exp` is het einde van dit ene
token: het vroegste van nu plus `CONSENT_PROOF_LIFETIME` (een duration,
standaard `5m`) en `valid_until`. Met `CONSENT_PROOF_LIFETIME=0` is `exp` gelijk
aan `valid_until`, zoals vóór de refresh. Het register geeft `exp` ook als
`expires_at` terug, zodat de aanroeper het token niet hoeft te parsen.

Een korte looptijd begrenst hoe lang een uitgelekt token bruikbaar is, en hoe
lang een token geldt dat met een vervangen signing key van het register is
ondertekend: na een herstart van het register met een nieuwe sleutel is er na
hooguit vijf minuten geen geldig token met de oude `kid` meer. Dat geldt voor
tokens die met een looptijd zijn uitgegeven: met `CONSENT_PROOF_LIFETIME=0`, en
voor tokens die een Postgres-register uitgaf voordat de looptijd aanstond, geldt
een token tot het einde van zijn toestemming. Die grens gaat over de sleutel van
het register. De versleutelde waarden in een token zijn gemaakt voor één
sleutelversie van elke bron
([BSNK-08](https://ictu.github.io/GBO-TO/main/requirements/pseudonymization/#bsnk-08)),
en een bron moet een oude sleutelversie bewaren zolang tokens met die versie in
gebruik zijn. Omdat het portaal de waarden bij elke refresh opnieuw laat maken,
draagt een vernieuwd token de sleutelversie van dat moment; dat verkort die
periode.

Noemt `POST /consents` een `client_peer` (de FSC-peer van de client die het
pushed request deed), dan geeft het register ook een refresh token: 32
willekeurige bytes, base64url. Het register bewaart daarvan alleen de SHA-256,
met de peer. Versleutelde waarden bewaart het ook dan niet. Een refresh gaat
daarom in twee stappen, elk via een intern endpoint van het register:

1. `POST /proofs/refresh/check` (`refresh_token`, `client_peer` en optioneel
   `scope`): het register controleert of het token bekend is, of het bij die
   peer hoort, of de toestemming `ACTIVE` is en of `valid_until` nog niet
   voorbij is. Het antwoord is de toestemming zonder waarden: `consent_id`,
   `subject_ref`, `dienstverlener_oin`, `scopes` en `scope_entries`.
2. `POST /proofs/refresh`, met dezelfde velden plus `encrypted_subject` in de
   vorm van `POST /consents`: de waarden die BSNk voor deze refresh opnieuw
   maakte. Het register controleert token en toestemming opnieuw, ondertekent
   een nieuw token voor dezelfde toestemming over die waarden, met een nieuwe
   `jti`, en vergeet de waarden weer, net als bij `POST /consents`.

Het refresh token wordt niet geroteerd: één token per toestemming, gebonden aan
de peer, herbruikbaar tot `valid_until`. Beide stappen weigeren een onbekend
token, een andere peer, een ingetrokken en een verlopen toestemming met
`invalid_grant`, een `scope` die niet de hele toestemming is met
`invalid_scope`, en een verzoek zonder token of peer met `invalid_request`; stap
2 ook ontbrekende of onvolledige waarden. Elk nieuw token is een verwerking
`gbo-toestemmingsbewijs-vernieuwen` voor de client; lukt het vastleggen niet,
dan geeft het register geen token (`server_error`). De controle in stap 1 legt
niets vast: de refresh wordt één keer vastgelegd, bij het ondertekenen. De
directe developer-API geeft geen `client_peer` mee en krijgt dus geen refresh
token: het token is vijf minuten geldig, en daarna geeft een nieuwe
`POST /portal/consents` een nieuw consent met een nieuw token. Het developer
portal vult een verlopen token niet meer in, maar toont "Bewijs verlopen: geef
opnieuw toestemming".

Demo shortcut: een toestemming via de directe developer-API (het developer
portal, het profiel `integrator`) is daardoor maar één looptijd van het token
bruikbaar, omdat die API geen refresh token geeft.
[REQ-19](https://ictu.github.io/GBO-TO/main/requirements/consent/#req-19) vraagt
dat een toestemming binnen haar geldigheid steeds bruikbaar is. De integrator
krijgt de refresh zodra [#702](https://github.com/ICTU/GBO-demo/issues/702) hem
naar de pushed-authorization flow brengt.

De provider gebruikt het refresh token op het token endpoint van het portaal
over FSC (RFC 6749 §6): `POST /token` met `grant_type=refresh_token`,
`refresh_token` en optioneel `scope` en `client_id`. De client is de FSC peer
uit `Fsc-Authorization`, dezelfde die het pushed request deed en de code
inwisselde. Het portaal doet dan drie dingen:

1. Het laat het register het token controleren (stap 1 hierboven), met die peer
   als `client_peer`. Bij een weigering geeft het dezelfde fout door en roept
   het BSNk niet aan.
2. Het leest de polymorfe waarden onder de `subject_ref` van de toestemming en
   laat BSNk ze per bron transformeren, net als bij het geven van de
   toestemming: met de Autorisatielijst BSN en de sleutelversie van elke bron
   van nu. Een bron die niet meer op de lijst staat, krijgt alleen een
   pseudoniem. Die transformatie legt het portaal vast als dezelfde verwerking
   als bij de toestemming (`gbo-bsn-pseudonimisering`, aanleiding
   `toestemmingsbewijs-vernieuwen`), voordat de waarden het portaal verlaten.
3. Het laat het register een nieuw token over die waarden ondertekenen (stap 2
   hierboven).

Het antwoord heeft `access_token`, `token_type`, `expires_in` (seconden tot
`exp`, uit `expires_at`), `scope` en `consent_id`, maar geen nieuw
`refresh_token`: de provider houdt het token dat hij bij de code exchange kreeg.
Ook de code exchange geeft nu `expires_in` en `refresh_token`. Geeft BSNk of het
register geen antwoord, dan antwoordt het portaal `server_error` en houdt de
provider zijn huidige token tot `exp`. Het portaal zelf bewaart geen refresh
tokens.

Of BSNk een transformatie toestaat terwijl de burger niet is ingelogd, is nog
open: de specificatie vraagt dat de aanvrager de gebruiker authenticeert vóór
een transformatie
([BSNK-04](https://ictu.github.io/GBO-TO/main/requirements/pseudonymization/#bsnk-04),
open vraag [Q-91](https://github.com/ICTU/GBO-TO/issues/158)). De demo gaat
ervan uit dat het mag; de BSNk-mock transformeert altijd.

Intrekken werkt al bij de eerstvolgende vraag, omdat de PDP de status bij elke
vraag ophaalt; die controle blijft ook met korte tokens nodig.

Demo shortcut: een refresh laat BSNk transformeren voor de bronnen die nu in
`CONSENT_SOURCES` staan, niet voor de bronnen van de toestemming. Komt er na een
toestemming een bron bij, dan krijgt die bij de volgende refresh een waarde
zonder dat de burger daarvoor toestemming gaf. Dat sluiten
[BSNK-04](https://ictu.github.io/GBO-TO/main/requirements/pseudonymization/#bsnk-04)
en [F-78](https://ictu.github.io/GBO-TO/main/traceability/findings/#f-78) uit:
een extra bron vraagt een nieuwe toestemming. In de demo staat er standaard één
bron in `CONSENT_SOURCES`, dus dit speelt alleen als iemand die lijst uitbreidt
terwijl een toestemming loopt. Een echte uitrol transformeert alleen voor de
bronnen van de toestemming, bijvoorbeeld uit de dienstencatalogus
([#382](https://github.com/ICTU/GBO-demo/issues/382)).

### Vernieuwen bij de provider

De provider-backend (`dienstverlener-backend`, ook als `ir-backend`) bewaart in
de sessie het token, het refresh token en het moment waarop het token verloopt
(nu plus `expires_in`). Vóór elke vraag met het token uit de sessie kijkt hij of
het binnen 60 seconden verloopt; zo ja, dan haalt hij eerst een nieuw token. Die
marge ligt ruim boven de 30 seconden klokverschil die de PDP toestaat, zodat een
token onderweg niet als verlopen wordt geweigerd, en ruim onder een looptijd van
minuten, zodat een sessie ongeveer één keer per looptijd vernieuwt. Hij
vernieuwt bij gebruik, niet op de achtergrond: een sessie zonder vragen kost
geen refreshes. Het refresh token blijft gelijk, dus de sessie bewaart na een
refresh alleen het nieuwe token en zijn verloopmoment. Twee vragen tegelijk
mogen allebei vernieuwen: elk krijgt een geldig token, en de sessie houdt het
token dat het langst geldt.

```mermaid
sequenceDiagram
    autonumber
    actor Citizen as "Burger"
    participant UI as "Dienstverlener frontend"
    participant BE as "Dienstverlener backend"
    participant Portal as "Toestemmingsportaal"

    UI->>BE: POST /api/dvtp/query, zonder token
    BE->>BE: Lees token en verloopmoment uit de sessie
    opt Token verloopt binnen 60 s
        BE->>Portal: POST /token via FSC (grant_type=refresh_token, refresh_token)
        Portal->>Portal: Register controleert, BSNk transformeert, register ondertekent (diagram hierboven)
        alt Toestemming loopt
            Portal-->>BE: access_token en expires_in
            BE->>BE: Nieuw token en verloopmoment in de sessie, zelfde refresh token
        else Ingetrokken of voorbij valid_until
            Portal-->>BE: 400 invalid_grant
            BE->>BE: Haal de toestemming uit de sessie
        end
    end
    alt Toestemming uit de sessie gehaald
        BE-->>UI: 403 consent_ended
        UI-->>Citizen: "De toestemming is beëindigd. Vraag opnieuw toestemming." met een knop
    else Geldig token
        BE->>BE: Stel de vraag met het token (zie Toestemming gebruiken)
        BE-->>UI: Antwoord van de bron
    end
```

- **`invalid_grant`**: de toestemming is ingetrokken of voorbij `valid_until`.
  De backend haalt haar uit de sessie en stelt de vraag niet; deze en elke
  volgende vraag in die sessie krijgt `403` met
  `{"allowed": false, "error": "consent_ended", "error_description": "…"}`.
  Hypotheek-BV en het Installatie Register tonen dan "De toestemming is
  beëindigd. Vraag opnieuw toestemming." met een knop die een nieuw verzoek
  start.
- **Portaal, BSNk of register onbereikbaar** (of een andere weigering): de
  backend gebruikt het huidige token tot het verloopt en logt dat; daarna geeft
  de vraag `502` `consent_portal_unavailable`, en de volgende vraag probeert het
  opnieuw.

De backend logt elke refresh (`consent token refreshed`, met `consent_id` en het
nieuwe verloopmoment), nooit een token. Geen antwoord aan de browser bevat het
token of het refresh token.

Demo shortcut: de sessie leeft 12 uur, dus de provider houdt het refresh token
niet langer vast dan dat, ook al geldt de toestemming 90 dagen. Een echte
provider bewaart het per toestemming, server-side.

Demo shortcuts: beide endpoints van het register zijn, net als `POST /consents`,
zonder authenticatie bereikbaar op het `backend`-netwerk; een echte uitrol
beperkt ze tot de portal-backend. De binding van het refresh token aan de client
steunt op `Fsc-Authorization`: de FSC-listener van het portaal vertrouwt die
header zonder hem te verifiëren (zie de shortcuts hierboven); een echte uitrol
verifieert het token.

De bestaande API-veldnaam `dienstverlener_oin` bevat in deze flow de FSC Peer ID
waarmee de PDP de token aan `subject.id` bindt, of, als een integrator namens de
dienstverlener verbindt, aan de delegator uit de FSC-verbinding (zie
[Integrator namens een dienstverlener](integrator.md)). De voorgedefinieerde
issuance-scenario's van het developer portal vullen dit veld vanuit
`DVTP_CONSUMER_PEER_ID` of, voor `lvg:`-scopes, `IR_CONSUMER_PEER_ID`; alleen
lokaal gelden bij ontbrekende configuratie de defaults `99999999900000000300` en
`99999999900000001000`. Handmatig ingevoerde en opgeslagen payloads worden niet
door deze configuratie overschreven.

## 2. Toestemming gebruiken

Verloopt het token uit de sessie binnen 60 seconden, dan vernieuwt de
provider-backend het eerst (zie
[Vernieuwen bij de provider](#vernieuwen-bij-de-provider)); dit diagram begint
met een geldig token.

```mermaid
sequenceDiagram
    autonumber
    participant UI as "Dienstverlener frontend"
    participant BE as "Dienstverlener backend"
    participant OUT as "FSC Outway"
    participant IN as "FSC Inway"
    participant MAP as "OpenFTV mapper"
    participant Register as "Consent-register S01"
    participant POL as "Rego-policy DVT0001"
    participant SC as "Sidecar bij de bron"
    participant DEC as "Decryptiecomponent van de bron"
    participant SRC as "Gegevensbron"

    UI->>BE: Verstuur gegevensvraag (token uit de sessie)
    BE->>BE: Lees scopes, zet de plaatshouder als subject
    Note right of BE: Dit is geen verificatie

    BE->>OUT: GraphQL, consent-token in Authorization (Bearer)
    OUT->>IN: Verstuur via FSC-contract en mTLS
    IN->>MAP: Vraag autorisatiebesluit met FSC-context en alle headers
    MAP->>POL: Verstrek query-, FSC-context en consent-token

    opt Sleutelcache is leeg, verlopen of kid is onbekend
        POL->>Register: Haal JWKS op (http.send, rechtstreeks)
        Register-->>POL: Publieke ES256-sleutels
    end
    POL->>POL: Verifieer token, bindings en tijdclaims

    POL->>Register: Controleer status van exact consent-id (http.send over FSC via de Outway van de PDP, zonder cache)
    Register-->>POL: ACTIVE, REVOKED of niet gevonden

    POL->>POL: Controleer actor, plaatshouder, scope en geldigheid

    alt Alle controles slagen
        POL-->>IN: ALLOW
        IN->>SC: Stuur de aanvraag door, Authorization ongewijzigd
        SC->>DEC: Ontsleutel de waarde voor deze bron, met de eigen sleutels
        DEC-->>SC: BSN
        SC->>SRC: GraphQL-aanvraag met het BSN op de plek van de plaatshouder
        SRC-->>IN: Gegevens
        IN-->>BE: Gegevens
        BE-->>UI: Toon resultaat
    else Een controle faalt
        POL-->>IN: DENY met reden
        IN-->>BE: Toegang geweigerd
        BE-->>UI: Toon afwijzing en trace
    end
```

Het consent-token reist alleen als `Authorization: Bearer <token>` (NL GOV OAuth
profile §4.2, RFC 6750); FSC laat die header ongemoeid. Elk Bearer-token brengt
het verzoek onder het consent-regime, dus een Bearer-token dat geen geldig
consent-token is, weigert de policy (bijvoorbeeld met
`CONSENT_SIGNATURE_INVALID`). Twee `Authorization`-waarden voegt de Inway samen
met `,`; zo'n waarde is nooit een geldig token.

PDP en sidecar moeten hetzelfde token gebruiken: anders zou de sidecar een token
lezen dat de PDP nooit controleerde. Policy en sidecar (`consentTokenFrom`)
lezen het daarom met dezelfde regels uit dezelfde samengevoegde header, en
draaien dezelfde testgevallen (`_token_cases` in
`policies/gbo/consent_test.rego`). De Inway haalt elke header die de aanvrager
in `Connection` noemt weg, maar pas nadat de PDP besliste. Noemt hij daar
`Authorization`, dan beoordeelt de PDP het token terwijl de sidecar het nooit
krijgt. De mapper van de PDP weigert daarom elke `Connection`-waarde behalve
`close` en `keep-alive` (`COVERAGE_UNVERIFIABLE UNSUPPORTED_TRANSPORT`).

De policy haalt het consent zelf op, tijdens de evaluatie (`http.send` vanuit
`policies/gbo/consent.rego`); de mapper verifieert en raadpleegt niets. De
status vraagt ze over FSC op, via de eigen Outway van de PDP (`pdp-outway` →
`cr-inway` → `consent-register:4012`), waar de Inway de peer authenticeert. Het
register geeft de status alleen aan een PDP uit `STATUS_PEERS` die de status
rechtstreeks opvraagt. Zonder geldige peer volgt `401`. Bij een andere peer of
een gedelegeerde aanroep volgt `403` voordat het register de toestemming
opzoekt.

De JWKS is openbaar en komt rechtstreeks van het register. De JWKS wordt vijf
minuten gecachet en direct opnieuw opgehaald bij een onbekende `kid`. De status
van het specifieke consent wordt bij iedere aanvraag zonder cache online
gecontroleerd, zodat een intrekking bij de eerstvolgende aanvraag doorwerkt.
JWT-tijdclaims hebben 30 seconden tolerantie voor klokverschil. Elke aanroep
heeft een timeout van twee seconden; een onbereikbaar register levert een
expliciete weigering op, geen ongedefinieerde regel.

De policy geeft alleen `ALLOW` wanneer alle volgende relaties kloppen:

```text
geldige ondertekening en geregistreerde claims
+ consent bestaat, is ACTIVE en is nog geldig
+ FSC-delegator (anders subject.id) == dienstverlener_oin uit het token
+ bij delegatie: integrator actief en gemandateerd voor die dienstverlener
+ het subject in de GraphQL-query is een plaatshouder die de regel accepteert
+ de scope van de regel, gevraagde jaren en velden vallen binnen het consent
= ALLOW
```

De dienstverlener noemt het subject met een plaatshouder en niet met een eigen
waarde: het subject kan zo alleen de burger van het geverifieerde consent zijn.
De plaatshouder zegt welke vorm de API van de bron neemt: `consent:identity`
voor een API die een BSN neemt, `consent:pseudonym` voor een API die het eigen
pseudoniem van de bron neemt. Elke regel noemt de plaatshouders die zijn API
accepteert; een andere waarde wordt geweigerd met `CONSTRAINT_MISMATCH`.
`DVT0001` en `LVG0001` accepteren alleen `consent:identity`; geen demobron neemt
nog een pseudoniem aan.

De plaatshouder moet meekomen in de variabele `bsn` (`variables.bsn`), niet in
een andere variabele (`bsn: $x`), niet letterlijk in de querytekst
(`ingeschrevenPersoon(bsn: "consent:identity")`) en niet als default van de
variabele in de operatie. Een plaatshouder op een andere plek bereikt de bron
ongewijzigd en noemt daar niemand. De policy weigert zo'n verzoek daarom ook met
`CONSTRAINT_MISMATCH`. `lib.subject_variables` in de policy moet gelijk blijven
aan de configuratie van de sidecars.

De sidecar start alleen als `PSEUDONYM_VARS` één variabele aanwijst (standaard
`bsn` bij elke demobron). Krijgt de sidecar in die variabele een lijst, dan
antwoordt hij met `400` voordat hij iets ontsleutelt of doorstuurt. Dit geldt
ook zonder consent-token. De controle beperkt zich tot die ene variabele. Andere
variabelen mogen lijsten bevatten, bijvoorbeeld voor belastingjaren.

Pas na de `ALLOW` zet de sidecar bij de bron het BSN of haar eigen pseudoniem op
de plek van de plaatshouder. De bron ontsleutelt daarvoor zelf de waarde van die
vorm die het token voor haar OIN draagt, met sleutels die ze vooraf heeft
gekregen en zonder BSNk aan te roepen. Als pseudoniem gebruikt de sidecar de
pseudoniemwaarde (`pseudonymValue`): die blijft gelijk als de bron nieuwe
sleutels krijgt. Een waarde die voor een andere partij is gemaakt, accepteert de
bron niet. Een bron die niet op de Autorisatielijst BSN staat, heeft alleen een
pseudoniem: een vraag naar haar identiteit faalt bij de sidecar. Zonder
consent-token (de EUDI-route) stuurt de sidecar de aanvraag na de controle
ongewijzigd door.

Dat de vervanging pas na de beslissing komt, hangt eraan dat alleen de Inway de
sidecar kan bereiken. In de demo luistert de sidecar daarom alleen op zijn adres
in het netwerk dat hij deelt met de Inway die hem publiceert
(`bd-inway-services`), en publiceert hij zijn poort alleen op loopback van de
Docker-host. Een afnemer die de sidecar rechtstreeks zou bereiken, sloeg de PDP
over. Zie [`fsc-service-isolation.md`](fsc-service-isolation.md).

Ontbrekende, ongeldige of niet-beschikbare context faalt gesloten met een
gerichte reden, zoals `CONSENT_SIGNATURE_INVALID`, `CONSENT_TOKEN_EXPIRED`,
`CONSENT_CONTEXT_INVALID`, `CONSENT_KEYS_UNAVAILABLE`, `CONSENT_ACTOR_MISMATCH`,
`INTEGRATOR_NOT_REGISTERED`, `CONSTRAINT_MISMATCH`, `CONSENT_STATUS_UNAVAILABLE`
of `CONSENT_WITHDRAWN`.

## 3. Toestemming intrekken

```mermaid
sequenceDiagram
    autonumber
    actor Citizen as "Burger"
    participant Portal as "Toestemmingsportaal"
    participant Register as "Consent-register S01"
    participant PDP as "OpenFTV PDP"

    Citizen->>Portal: Open Mijn toestemmingen
    Portal->>Portal: subject_ref = HMAC van het BSN
    Portal->>Register: Zoek toestemmingen via subject_ref
    Register-->>Portal: Toestemmingen van deze burger

    Citizen->>Portal: Trek consent in
    Portal->>Register: Trek exact consent-id in
    Register->>Register: Zet status op REVOKED

    PDP->>Register: Controleer status bij volgende aanvraag
    Register-->>PDP: REVOKED
    PDP->>PDP: DENY met CONSENT_WITHDRAWN
```

Het portaal controleert eerst of het consent van de ingelogde burger is. Bij een
onbekend consent-id of een consent van een andere burger geeft het portaal
hetzelfde antwoord (`404` met reden `CONSENT_NOT_FOUND`). Zo blijft verborgen of
het consent bestaat. Het register blijft in beide gevallen ongewijzigd (#602).

Een burger kan alleen een eigen actief consent intrekken (#600). Is het al
ingetrokken of verlopen, dan geeft het portaal `409` met reden
`CONSENT_NOT_REVOCABLE`. Ook het register weigert in dat geval
`DELETE /consents/{id}`. De status blijft ongewijzigd en er komt geen nieuw
`toestemming-intrekken`-record in het logboek.

Een ander actief consent voor dezelfde burger kan het ingetrokken consent niet
vervangen: de PDP controleert altijd uitsluitend het `consent_id` uit het
ondertekende token.

Na de intrekking weigert het register ook elke refresh (`invalid_grant`). Zodra
het token van de provider binnen de marge komt, haalt de provider-backend de
toestemming daarom uit de sessie en krijgt de vraag `consent_ended` (zie
[Vernieuwen bij de provider](#vernieuwen-bij-de-provider)).

## 4. Gebruik van een toestemming inzien

Een burger ziet in MijnOverheid wanneer een toestemming is gebruikt: datum,
dienstverlener en bron (#687). De sidecar bij de bron meldt elke levering onder
een toestemming bij de gegevensgebruik-index (`data-usage-index`) naast het
consent-register, en legt haar daarna vast in een eigen leveringslogboek, los
van het logboek van de bron (#689). Opent de burger het consent, dan zoekt het
register de registraties op en leest het elke trace terug in het
leveringslogboek van de bron (#686). Alles tussen organisaties loopt over FSC,
ook de opvraging van de index door het register.

```mermaid
sequenceDiagram
    autonumber
    actor Citizen as "Burger"
    participant IN as "Inway van de bron"
    participant SC as "Sidecar bij de bron"
    participant LL as "Leveringslogboek van de bron"
    participant BOUT as "Outway van de bron"
    participant CRIN as "cr-inway"
    participant IDX as "Gegevensgebruik-index"
    participant Portal as "Toestemmingsportaal"
    participant Register as "Consent-register S01"
    participant CROUT as "cr-outway"

    IN->>SC: Aanvraag na de ALLOW (met consent-token)
    Note over SC: De bron antwoordt 200, het doorgifterecord gaat naar het logboek van de bron, zoals altijd
    SC->>BOUT: POST /data-usage-index/registrations
    BOUT->>CRIN: FSC-dienst data-usage-index
    CRIN->>IDX: logbook_id, trace_id, consent_id
    SC->>LL: Leveringsrecord (burger, geen consent)
    SC-->>IN: Gegevens

    Citizen->>Portal: Open het consent
    Portal->>Register: GET /consents/{id}/uses (na eigenaarscontrole)
    Register->>CROUT: GET /data-usage-lookup/registrations
    CROUT->>CRIN: FSC-dienst data-usage-lookup (alleen het register)
    CRIN->>IDX: Registraties onder dit consent
    par per bron, met een tijdslimiet
        Register->>CROUT: POST /ldv-lezen-bd/data-processing-operations {traceId}
        CROUT->>IN: FSC: de PDP van de bron toetst LDV_READ_FSC
        IN->>LL: Leesfunctie (4018), beperkt antwoord
    end
    Register-->>Portal: Gebruik, en een melding per bron die niet te lezen is
```

### Het contract voor een bron

Een bron die onder een toestemming levert, doet per levering twee dingen voordat
de gegevens teruggaan, in deze volgorde:

1. De trace melden bij de index, via de Outway van haar eigen FSC-peer:

   ```http
   POST /data-usage-index/registrations
   Content-Type: application/json

   {"logbook_id": "99999999900000000200/ldv-lezen-bd",
    "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
    "grondslag_type": "consent",
    "grondslag_ref": "<consent_id uit het token>"}
   ```

2. Een leveringsrecord vastleggen in een eigen leveringslogboek, onder dezelfde
   trace, met de burger als betrokkene en zonder het consent.

Lukt een van de twee niet, dan krijgt de afnemer een fout en geen gegevens. De
registratie gaat voorop: het register telt elk record onder een geregistreerde
trace als gebruik, dus een record van een levering die daarna alsnog is
tegengehouden mag niet achterblijven. Een registratie zonder record geeft geen
gebruik.

- `logbook_id` is de Peer ID van de bron, een schuine streep en de naam van de
  FSC-leesdienst van het leveringslogboek. De naam is nodig omdat BD en LVG een
  peer delen. De index weigert (403) een registratie voor een andere peer.
- De bron meldt alleen na een `200` op een aanvraag met een consent-token.
- Een herhaling is veilig: de index antwoordt dan `200`.
- De bron publiceert de leesfunctie van het leveringslogboek als FSC-dienst met
  een grant voor het register, en neemt de regel `LDV_READ_FSC` op in haar
  PDP-policy.

In de demo doet de sidecar beide stappen (`DATA_USAGE_INDEX_URL`,
`DATA_USAGE_LOGBOOK_ID`, `DELIVERY_LOGBOOK_URL`, `DELIVERY_ACTIVITY`). Zonder
die instellingen legt een sidecar geen leveringen vast.

### Wat telt als gebruik

Elk record dat het register onder de trace terugleest in het leveringslogboek is
een gebruik, op de starttijd van dat record. Een registratie zonder record geeft
geen gebruik. Een registratie waarvan het register het logboek niet kan lezen
omdat er geen leesdienst voor is ingesteld, geeft ook geen gebruik: het register
logt een waarschuwing en de burger ziet niets.

Kan het register de index niet bereiken, dan toont de pagina een melding in
plaats van een lege lijst; kan het één bron niet lezen, dan toont ze een melding
voor die bron en het gebruik bij de andere bronnen (besluit D2). Geeft een bron
meer dan 500 records onder één trace, dan toont de pagina dat er daar meer
gebruik is dan de lijst laat zien.

Het register legt het teruglezen vast als eigen verwerking
(`gbo-toestemming-gebruik-lezen`), met de burger als betrokkene en de namen van
de gelezen bronnen, zonder de trace-id's.

### Bekende beperking: één trace onder twee toestemmingen

Het register vindt gebruik per trace, en het leveringsrecord noemt het consent
niet. Hergebruikt een afnemer één trace-id voor leveringen onder twee
toestemmingen, dan telt elke levering als gebruik van beide. Een latere
oplossing kan de span-id aan de registratie toevoegen.

## Beveiligingsgrens

Het demo-token is een bearer-token. De actorbinding voorkomt dat een andere
FSC-consument het token gebruikt, maar maakt replay door dezelfde consument niet
onmogelijk. De looptijd van vijf minuten begrenst hoe lang dat kan; een
productie-implementatie moet daarnaast proof-of-possession aan de FSC- of
mTLS-identiteit toevoegen.
