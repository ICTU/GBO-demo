# Bronnen configureren en activeren

Een handmatig beheerd bestand in `sources/configured/` is de enige trigger om
een bron te onboarden. Een FSC-contract alleen maakt dus nooit een bron aan. De
bestandsnaam zonder extensie is de stabiele `source_id`: zo wordt
`belastingdienst.yaml` de bron `belastingdienst`. Iedere logische bron verwijst
naar een vooraf beheerde set met een issuer- en een statuscertificaat, met
dezelfde sleutel als de `source_id`. De reconciler leest de juridische OIN en
organisatienaam uit die certificaten; dezelfde waarden staan daarom niet
nogmaals in de bronconfig. De reconciler mint of vernieuwt geen certificaten.

De bron blijft eigenaar van `/.well-known/gbo`. Dat document bevat per type de
GraphQL-query, parameters, concrete walletaanbiedingen, de kaartpresentatie en
de claims. GBO genereert daaruit de mapping en de Type Metadata. GBO bevat geen
bron- of jaarcatalogus en de bron publiceert geen GraphQL-schema.

## Architectuur

De onboardingconfiguratie beschrijft alleen **waar** de metadata gevonden kan
worden en **hoe** deze wordt opgehaald. De certificaten leveren de identiteit,
de FSC-contracten geven toegang en de metadata van de bron beschrijft het
inhoudelijke product. Na validatie maakt de reconciler daar runtimeconfiguratie
voor de EUDI-componenten van.

```mermaid
flowchart LR
    subgraph Desired["Door de beheerder beheerde gewenste toestand"]
        S["source_id.yaml<br/>transport en metadata locator"]
        K["Source certificate Secret<br/>leaf keys en certificaten plus publieke CA's"]
        C["FSC-contracten<br/>metadata- en dataservicegrants"]
    end

    subgraph Provider["Bronhouder"]
        G["GBO-metadata<br/>query, offers, display en claims"]
        D["GraphQL-dataservice"]
    end

    subgraph Onboarding["GBO-onboarding"]
        R["Source reconciler"]
        F["FSC Manager en Outway"]
        P["PostgreSQL Source Registry<br/>status, candidates en<br/>immutable releases"]
    end

    subgraph Runtime["EUDI-runtime"]
        A["EUDI-adapter<br/>active snapshots, offers en Type Metadata"]
        M["Issuance-materializer<br/>release plus private keys"]
        I["Credential issuer<br/>gegenereerde configuratie bij startup"]
        U["Developer portal en landingspagina"]
    end

    S --> R
    K --> R
    C --> F
    R -->|"FSC-metadataverzoek"| F
    F --> G
    G --> F
    F --> R
    R -->|"gevalideerde candidate"| P
    R -->|"demo auto-promote"| P
    P --> A
    P --> M
    M --> I
    U -->|"GET /eudi-offers.json"| A
    I -->|"attestation request"| A
    A -->|"FSC-dataverzoek"| F
    F --> D
```

De reconciler krijgt bewust geen Kubernetes-APIrechten. Certificaten en
contracten worden vooraf beheerd; de reconciler leest ze en schrijft uitsluitend
naar de Source Registry. De adapter leest de actieve release met een read-only
database-account. De issuance-materializer combineert diezelfde release met het
private-key-Secret in een tijdelijk runtimevolume. Een gecontroleerde restart
van de credential issuer blijft nodig wanneer de actieve release wijzigt.

## Waarom valideren en activeren twee stappen zijn

Een geldige bron wordt niet automatisch gebruikt voor walletuitgifte. De
bronmetadata bepaalt namelijk welke gegevens worden opgehaald, hoe die naar
claims worden vertaald, wat de wallet toont en welke certificaten de credential
issuer gebruikt. Een bronhouder mag die operationele uitgifte niet eenzijdig en
onmiddellijk kunnen wijzigen.

Onboarding bestaat daarom uit twee expliciete fasen:

1. **Reconciliation** haalt de bronmetadata op en controleert identiteit,
   transport, FSC-contracten, schema, mapping, geldigheid en certificaten. Het
   resultaat is een complete maar nog niet actieve kandidaat met status
   `rollout_required`.
2. **Promotie** maakt uit één gevalideerde kandidaatset alle runtimeproducten en
   activeert die als één consistente release.

De promotie levert vier samenhangende producten op:

| Product                 | Gebruikt door                      | Functie                                               |
| ----------------------- | ---------------------------------- | ----------------------------------------------------- |
| Actieve bronsnapshot    | EUDI-adapter                       | Bron, query, mapping, FSC-grant en geldigheidsvenster |
| Immutable Type Metadata | Wallet via EUDI-adapter            | VCT, claimschema en walletpresentatie                 |
| Issuerconfiguratie      | Credential issuer                  | Offers, disclosure, certificaten en trust anchors     |
| `eudi-offers.json`      | Developer-portal en landingspagina | De uitgiftekeuzes die een gebruiker kan starten       |

Deze producten moeten uit exact dezelfde kandidaatset komen. Een gedeeltelijke
uitrol kan bijvoorbeeld een offer tonen waarvoor de issuer nog geen configuratie
heeft, of een credential uitgeven waarvan de publieke Type Metadata ontbreekt.
De issuer herlaadt zijn productconfiguratie niet dynamisch; een promotie vereist
daarom altijd een gecontroleerde rollout.

In een wegwerpbare demo mag de expliciete goedkeuring worden overgeslagen met
`reconcile-sources --auto-promote`. De reconciler genereert en promoveert dan na
elke reconciliation automatisch, uit de bronnen die bruikbaar zijn; een bron die
faalt blijft erbuiten of gaat mee op zijn vorige versie binnen de grace. Dit
verandert niets aan de technische noodzaak om de issuer na een gewijzigde
configuratie te herstarten. De optie staat standaard uit en hoort niet in een
productieomgeving.

## Transportprofielen

### FSC

```yaml
metadata_endpoint:
  transport: fsc
  provider_peer_id: "0000009958MINBZK0000"
  service_reference: gbo-metadata-bd
```

GBO resolveert zowel het geconfigureerde metadatacontract als de dataservice uit
actuele FSC-contracten. Dit blijft de bedoelde vorm: beide benen
geauthenticeerd, met twee gescheiden services. `provider_peer_id` selecteert de
FSC-provider van beide contracten en mag exact twintig alfanumerieke tekens
bevatten. Het vaste pad `/.well-known/gbo`, het datatransport en grant-hashes
worden automatisch ingevuld. De twintigcijferige juridische OIN en
organisatienaam komen uit de vooraf beheerde certificaatset en moeten
overeenkomen met het brondocument.

GBO volgt geen redirects, ook niet via FSC: het document zou dan van een ander
adres komen en toch als geauthenticeerd gelden. Een redirect telt als een
mislukte verversing (`METADATA_FETCH_FAILED`).

Meerdere logische bronnen mogen hetzelfde FSC-Peer ID gebruiken. `source_id`, de
metadata-service en gelijknamige certificaatset blijven per bron uniek. De
lokale Belastingdienst- en RvIG-bronnen gebruiken dit model.

### Unsecured

De meegeleverde unsecured voorbeeldbron staat bewust in `sources/local-demo/`.
Alleen de AppHost (lokaal) monteert dit bestand. Simulatie- en
productieconfiguraties gebruiken uitsluitend `sources/configured/` en bieden
deze bron dus niet aan.

```yaml
metadata_endpoint:
  transport: unsecured
  endpoint: http://unsecured-graphql-server:4000/.well-known/gbo
```

`unsecured` accepteert absolute HTTP- en HTTPS-endpoints. GBO stuurt geen
FSC-headers en volgt geen redirects. De OIN in het document moet nog steeds
overeenkomen met het vooraf beheerde certificaat, maar de transportlaag
authenticeert die identiteit niet. De status bevat daarom altijd
`transport_authenticated: false`.

Dit profiel is bedoeld voor demonstraties of afgeschermde netwerken. HTTPS maakt
het profiel niet brongebonden: zonder apart vastgelegde client- of
serveridentiteit blijft het `unsecured`. Autorisatie van het dataverzoek blijft
de verantwoordelijkheid van het gepubliceerde bronendpoint.

### File

```yaml
metadata_endpoint:
  transport: file
  path: centric/gbo.json
data_access:
  transport: fsc
  provider_peer_id: "99999999900000000300"
```

`file` leest het brondocument uit de door de beheerder beheerde
metadatadirectory (`--metadata-dir`, in de AppHost `source-metadata/`). Het pad
is relatief aan die directory en mag er niet uit ontsnappen; symlinks worden na
resolutie opnieuw gecontroleerd. Het profiel bestaat voor bronnen die zelf geen
`/.well-known/gbo` publiceren.

Wat vervalt is het ophalen, niet de controle. Het document wordt nog steeds
tegen het schema gevalideerd, de OIN moet nog steeds overeenkomen met de vooraf
beheerde certificaatset, en promotie blijft een aparte stap. Wat wél verandert
is wie inhoudelijk tekent: zonder bronendpoint neemt de beheerder de
productbeschrijving van een ander over. Leg vast wie daarmee akkoord is.

Een bestand heeft geen eigen versheid. De bytes leveren de ETag, dus een
ongewijzigd document verlengt de freshness zoals een `304` dat doet.
`expires_at` moet minimaal een uur in de toekomst liggen; anders wordt de bron
`stale` en daarna `blocked`. Dat een document onderhoud vraagt is de reden om de
bron alsnog naar een eigen metadata-endpoint te bewegen, niet een vaste taak.

### De twee benen afzonderlijk kiezen

`data_access` is optioneel. Zonder dat blok gebruikt het databeen hetzelfde
transport als het metadatabeen, precies zoals voorheen. Mét dat blok kiest een
bron ze los van elkaar:

| metadata    | data        | Toegestaan                                                |
| ----------- | ----------- | --------------------------------------------------------- |
| `fsc`       | `fsc`       | ja; de twee services moeten verschillen                   |
| `fsc`       | `unsecured` | nee                                                       |
| `unsecured` | `fsc`       | ja                                                        |
| `unsecured` | `unsecured` | ja                                                        |
| `file`      | `fsc`       | ja                                                        |
| `file`      | `unsecured` | ja                                                        |
| `file`      | —           | nee; een bestand zegt niets over het bereiken van de bron |

Een bron is één FSC-peer. `provider_peer_id` staat daarom op het been dat FSC
spreekt en mag niet op beide staan. De dataservice en de grant-hash blijven
afgeleid uit respectievelijk het brondocument en de actuele contracten; ze zijn
geen beheerdersinvoer.

Een gescheiden combinatie is een onboardingfase, geen eindtoestand. Bij
`unsecured` of `file` metadata arriveert de _beschrijving_ van een
FSC-geauthenticeerde datacall over een niet-geauthenticeerd kanaal: wie dat
document beheerst, bepaalt query, mapping en de claims die in de wallet
belanden. Wat de schade begrenst is dat het Peer ID uit de eigen configuratie
komt, de grant-hash het contract vastpint, de OIN tegen het certificaat wordt
gecontroleerd en promotie een expliciete stap blijft. De status rapporteert
daarom beide benen afzonderlijk als `transport_authenticated` en
`data_transport_authenticated`; één vlag zou deze combinatie onzichtbaar maken.

## Proces

```mermaid
sequenceDiagram
    participant O as Beheerder
    participant K as Certificaatopslag
    participant R as Source reconciler
    participant F as FSC Manager en Outway
    participant B as Bron
    participant P as PostgreSQL Source Registry
    participant A as EUDI-adapter
    participant M as Issuance-materializer
    participant I as Credential issuer
    participant U as Portal

    O->>R: Voeg source_id.yaml met transport en metadata locator toe
    O->>K: Plaats source_id leaf keys en certificaten
    R->>K: Laad certificaatset
    R->>R: Lees Peer ID uit config en leid OIN en organisatienaam af
    alt FSC
        R->>F: Vind metadata-grant voor geconfigureerde provider Peer ID
        R->>F: Haal metadata met de vastgezette grant op
        F->>B: Geauthenticeerd FSC-verzoek
    else Onbeveiligd voor lokale ontwikkeling
        R->>B: Haal absolute HTTP(S)-metadata-URL op
    end
    R->>R: Valideer schema, identiteit, geldigheid, query, mapping, offers en Type Metadata
    opt FSC-transport
        R->>F: Controleer het dataservicecontract uit de gevalideerde metadata
    end
    R->>P: Schrijf kandidaat en status rollout_required
    alt Demo met auto-promote
        R->>P: Maak immutable release en wijzig active_release_id transactioneel
    else Productie met expliciete promotie
        O->>P: Keur een complete kandidaatset goed en promoveer die
    end
    A->>P: Poll active release en lifecycle, laad gewijzigd materiaal read-only
    A->>A: Vervang de in-memory snapshot atomair
    M->>P: Laad de actieve release read-only
    M->>M: Combineer release en certificate Secret in emptyDir
    M-->>I: Schrijf issuer.json en de sleutelbestanden
    U->>A: Vraag dynamische offercatalogus op
    A-->>U: Beschikbare issuance-offers
```

Een promotie schrijft eerst een release met immutable materiaal en wijzigt
daarna binnen dezelfde databasetransactie de singleton `active_release_id`. Een
hercontrole die alleen freshness- en stale-grace-tijden verlengt, hergebruikt
dezelfde release-ID en werkt uitsluitend die lifecycle-observaties bij. De
adapter pollt de actieve toestand en vervangt zijn in-memory snapshot atomair.
Alleen bij een gewijzigd release-ID laadt hij het complete materiaal opnieuw;
ook volledig nieuwe bronnen worden zo zichtbaar zonder restart. De issuer leest
zijn configuratie alleen bij het opstarten, dus die pod of container moet na
promotie wel gecontroleerd worden herstart. De frontends halen de offercatalogus
dynamisch bij de adapter op en hoeven niet te herstarten.

De reconciler draait bij startup, daarna periodiek met `--watch`, of eenmalig
met `reconcile-sources --once`. In watch-modus worden de configuratiebestanden
bij iedere cyclus opnieuw gelezen. `ETag`/`If-None-Match`, monotone versies,
immutable bytes, freshness en stale grace worden door de reconciler bewaakt; de
HTTP-issuance-runtime haalt zelf nooit bronmetadata op.

Per bron staat de actuele toestand duurzaam in de Source Registry:

- `pending`: de controle is gestart;
- `rollout_required`: een complete kandidaat wacht op configgeneratie;
- `active`: kandidaat en uitgerolde snapshot zijn gelijk;
- `stale`: ophalen of valideren faalt, maar de vorige snapshot zit nog binnen
  stale grace;
- `blocked`: er is geen bruikbare snapshot of stale grace is verstreken.

Deze toestand is applicatiestatus en geen Kubernetes `Condition`. Een gezonde
reconcilerpod kan dus `Ready` zijn terwijl een bron terecht `rollout_required`
of `blocked` is. Het deploymentrunbook moet beide niveaus controleren.

Een fout bij één bron beschadigt kandidaten van andere bronnen en de bestaande
actieve release niet. Promotie van een nieuwe complete release faalt wel wanneer
een handmatig geconfigureerde bron `pending`, `stale` of `blocked` is; een bron
kan daardoor niet stil uit de walletproducten verdwijnen.

## Claims en Type Metadata

Een attestation bestaat uit `type_id`, `type_version`, `offers`, `graphql`,
`mapping_profile`, `display` en `claims`, en optioneel `mdoc` (zie
[Een attestation ook als mdoc](#een-attestation-ook-als-mdoc)). Iedere claim
staat precies één keer in `claims`; de sleutel is de claimnaam in het
credential:

```json
"display": {
  "nl-NL": {
    "name": "Akte van overlijden",
    "description": "Overlijdensgegevens van de huwelijkspartner",
    "summary": "{{overledene_voornamen}} ({{datum_overlijden}})",
    "rendering": { "simple": { "background_color": "#3b3b46", "text_color": "#ffffff" } }
  }
},
"claims": {
  "datum_overlijden": {
    "source": { "pointer": "/datum_overlijden", "datatype": "date" },
    "label": { "nl-NL": "Datum overlijden" }
  },
  "overledene_voorvoegsel": {
    "source": { "pointer": "/overledene_voorvoegsel", "datatype": "string", "optional": true },
    "label": { "nl-NL": "Voorvoegsel overledene" },
    "description": { "nl-NL": "Alleen aanwezig als er een voorvoegsel is" },
    "sd": "allowed"
  }
}
```

- `source` is exact één `gbo-simple-v1`-regel en wordt door dat profiel
  gevalideerd; zie [`gbo-simple-v1.md`](gbo-simple-v1.md). Labels en `sd` zijn
  EUDI-presentatie en blijven buiten het profiel.
- `label` is verplicht in minstens één taal; `description` is optioneel, maar
  alleen in talen waarvoor ook een label bestaat.
- `display` is per taal gekeyd, zodat dubbele talen niet kunnen voorkomen.
- Een `{{placeholder}}` in `summary` moet exact een claimnaam zijn; anders
  weigert onboarding het document.
- De volgorde van `claims` en van de talen is de volgorde in de wallet.
- Claimnamen die de issuer of wallet zelf zet (`vct`, `iss`, `status`, `cnf`,
  `iat`, `nbf`, `exp`, `sub`, `attestation_qualification`) zijn niet toegestaan.
- Het formaat is gesloten: onbekende velden worden geweigerd. Er is geen escape
  hatch om losse Type Metadata-velden door te geven; uitbreiding is een
  GBO-wijziging.

GBO genereert de gepubliceerde Type Metadata volledig:

| Type Metadata               | Afgeleid uit                                                                                                |
| --------------------------- | ----------------------------------------------------------------------------------------------------------- |
| `name`, `description`       | de eerste taal in `display`                                                                                 |
| `display[]`                 | `display`, met `lang` uit de sleutel                                                                        |
| `claims[].path` en `svg_id` | de claimnaam                                                                                                |
| `claims[].display[]`        | `label` en `description`                                                                                    |
| `claims[].sd`               | `sd`, standaard `always`                                                                                    |
| `schema.properties`         | `source.datatype`: `date` wordt `string` met `format: date`, `gYear` wordt `integer`, de rest blijft gelijk |
| `schema.required`           | alle claims zonder `optional: true`, plus `vct` en `vct#integrity`                                          |
| `vct`, `vct#integrity`      | de VCT-URL en de gepubliceerde bytes                                                                        |

nl-wallet valideert ieder uitgegeven credential tegen dat schema. Omdat het
schema uit dezelfde regels komt als de projectie, kan een bron geen schema
publiceren dat afwijkt van wat de mapping werkelijk vult. Volgen latere SD-JWT
VC-drafts een andere vorm (zoals het wegvallen van `schema`), dan is dat een
wijziging in GBO en niet in ieder brondocument.

Vastgelegde keuzes:

- **`sd` standaard `always`.** Privacy by default; alleen afwijkingen worden
  opgeschreven. `allowed` en `never` zijn uitdrukbaar, omdat rulebooks sommige
  claims als niet selectief openbaar voorschrijven.
- **Geen `unit`.** Niets las het veld en SD-JWT VC Type Metadata kent het niet.
  Een eenheid die de gebruiker moet zien hoort in de claim-`description`, zoals
  `"Bedrag in euro's"`.
- **De vorm van `claims` hoort bij `schema_version` `1.0`.** De vorm is in place
  gewijzigd, omdat er nog geen externe bronnen waren; `mapping`,
  `attribute_schema` en `type_metadata` worden niet meer geaccepteerd. Een
  registry die nog kandidaten van een oudere adapter bevat (snapshot
  `schema_version` anders dan `3.0` of `4.0`), behandelt die als afwezig: de
  reconciler haalt de metadata volledig opnieuw op en activeert de bron opnieuw.
  Een kandidaat die daarna nog steeds niet laadbaar is, wordt niet gepromoveerd.
  Tot de nieuwe release actief is, weigert de issuance-runtime de oude release.
- **Een uitbreiding krijgt een hogere `schema_version`.** `1.1` voegt de
  capability `asi` toe, `1.2` het veld `mdoc`. Een document zonder die velden
  hoeft niet mee; een adapter die een versie niet kent, weigert het document in
  plaats van een veld stil over te slaan.
- **`number` blijft geweigerd** voor de EUDI-capability: de NL Wallet (v0.7.2)
  kan geen niet-integrale waarden representeren.

## Een attestation ook als mdoc

Met `mdoc` geeft GBO een attestation ook uit als ISO mdoc, naast de SD-JWT VC:

```json
"schema_version": "1.2",
...
"mdoc": { "doctype": "nl.ictu.gbo.inkomensverklaring.1" }
```

- De bron kiest het `doctype`: een omgekeerde domeinnaam met een eigen
  toevoeging. Het moet uniek zijn, ook over bronnen heen: hebben twee bronnen
  hetzelfde `doctype`, dan wordt de promotie geweigerd en blijft de actieve
  release staan. De doctypes van de PID zijn niet toegestaan. Het cijfer aan het
  eind gaat alleen omhoog als bestaande lezers de mdoc niet meer begrijpen, los
  van `type_version`.
- De mdoc heeft dezelfde claims, met dezelfde namen, in de namespace met de naam
  van het `doctype`. Een claim met datatype `date` wordt een `full-date`.
- Iedere offer van het type krijgt een tweede configuratie en een tweede
  uitgifteaanbod, met `-mdoc` achter de sleutel. `eudi-offers.json` noemt die
  sleutel als `mdoc_key`. Alleen het developer-portal maakt er een eigen keuze
  van; de landingspagina toont hem niet.
- Het uitgiftecertificaat van de bron ondertekent ook de mdoc. ISO/IEC 18013-5
  vraagt daarin een `countryName`; een certificaat van vóór die toevoeging moet
  opnieuw worden gemaakt. Voor de demobronnen doet de AppHost dat bij de start.
- Het registratiecertificaat noemt ieder type met zijn formaat. Voeg je `mdoc`
  toe aan een bestaande bron, draai dan na de promotie
  `aspire/scripts/provision.sh wallet-registration SOURCE_ID=<source_id>`
  opnieuw. Tot die tijd weigert de materializer de issuerconfiguratie.
- Beide vormen delen de statuslijst van het type.
- Een bron met `mdoc` krijgt snapshotversie `5.0` in de Source Registry, met of
  zonder `asi`. Een adapter van vóór `mdoc` haalt zo'n bron na een rollback
  opnieuw op, in plaats van de kandidaat zonder `mdoc` te herschrijven.
- Zonder https op `ISSUER_PUBLIC_URL` is er alleen een SD-JWT VC.

Een wijziging van claims of display verandert de gepubliceerde Type Metadata en
dus de integriteitswaarde. Verhoog daarom `type_version` (een nieuwe VCT), zodat
eerder uitgegeven credentials naar hun eigen, ongewijzigde bytes blijven
verwijzen.

## Attributen voor verificatie (`asi`)

Vanaf `schema_version` `1.1` kan een bron naast `eudi` de capability `asi`
publiceren: de attributen die ze aanbiedt voor verificatie via de ASIP (ETSI TS
119 478). In `1.0` is `asi` niet toegestaan.

De reconciler controleert `asi` met de regels hieronder en neemt het mee in de
release. De ASIP leest de actieve release (standaard elke 5 seconden, zonder
herstart) en gebruikt de beschrijving voor drie dingen:

- de vraag aan de bron, per verzoek;
- de naam van de bron in elk verify- en retrieve-antwoord
  (`authentic_source.legal_name`);
- de discovery-records: één per attribuut, met het land uit
  `authentic_source.country`.

Zonder actuele beschrijving, omdat de bron er geen heeft of omdat haar metadata
verlopen is, antwoordt de ASIP met 503 op verify, retrieve en discovery.

- **Een fout in `asi` weigert de hele bron**, ook als `eudi` klopt. Zo werkt een
  foute attestation ook; de actieve release blijft staan.
- **De query van `asi` volgt dezelfde transportregels als die van `eudi`.** Het
  endpoint past bij het datatransport (een pad bij FSC, een absolute URL bij
  unsecured), en `service_reference` is dezelfde FSC-dataservice als die van de
  attestations: één document gebruikt één dataservice.
- **Een document met alleen `asi` wordt nog geweigerd.** Het schema staat het
  toe, maar onboarding eist per bron een issuer- en een statuscertificaat, en
  welke certificaten een bron nodig heeft die alleen verificatie aanbiedt, is
  nog niet uitgewerkt.
- **Een bron met `asi` krijgt snapshotversie `4.0`** in de Source Registry;
  zonder `asi` blijft het `3.0`. Een adapter van vóór `asi` leest alleen `3.0`.
  Na een rollback haalt hij een bron met `asi` dus opnieuw op en weigert hij het
  1.1-document, in plaats van de kandidaat zonder `asi` te herschrijven. Bronnen
  zonder `asi` merken niets van de rollback.
- **De attribuutcatalogus staat naast het schema** (`asi-attributes.json` in de
  map van `--schema`). Kan de reconciler hem niet lezen, dan worden alleen de
  bronnen met `asi` geweigerd; bronnen zonder `asi` gaan door.

```json
"asi": {
  "version": "1.0",
  "authentic_source": { "legal_name": "Basisregistratie Personen", "country": "NL" },
  "graphql": {
    "service_reference": "brp",
    "endpoint": "/graphql",
    "document": "query Asi($bsn: BSN!) { ingeschrevenPersoon(bsn: $bsn) { ...Selected } }",
    "subject_variable": "bsn",
    "result_pointer": "/data/ingeschrevenPersoon"
  },
  "attributes": [
    {
      "identifier": "https://gbo.example/attributes/address/1",
      "on": "Ingezetene",
      "fields": {
        "street":       { "pointer": "/woontOp/straatnaam" },
        "house_number": { "join": ["/woontOp/huisnummer", "/woontOp/huisletter", "/woontOp/huisnummertoevoeging"], "separator": " " },
        "postal_code":  { "pointer": "/woontOp/postcode" },
        "city":         { "pointer": "/woontOp/woonplaatsnaam" },
        "country":      { "const": "NL" }
      }
    },
    {
      "identifier": "https://gbo.example/attributes/nationality/1",
      "fields": {
        "nationalities": { "each": "/heeftNationaliteit", "pointer": "/nationaliteit" }
      }
    }
  ]
}
```

- **Eén query.** `document` bevat precies één operatie, een query, met
  `subject_variable` als variabele. De query is één pad van velden dat eindigt
  in alleen `...Selected`: geen vaste velden ernaast, geen fragmenten en geen
  directives. Een type kies je met `on`, niet met een fragment. De ASIP vervangt
  `...Selected` per verzoek door de velden die de gevraagde attributen nodig
  hebben: `/woontOp/straatnaam` wordt `woontOp { straatnaam }`, en `on` zet het
  in `... on Ingezetene { … }`. Een verzoek blijft zo één vraag aan de bron, met
  alleen de nodige velden.
- **De vorm van de waarde is van GBO.** `identifier` moet voorkomen in GBO's
  attribuutcatalogus
  [`schemas/asi-attributes.json`](../schemas/asi-attributes.json), die per
  identifier een `value_schema` geeft. Dat is een voorlopige plek tot de
  EU-catalogus van attributen de schema's levert; de identifiers zijn tot dan
  placeholders. De schema's gebruiken alleen `type`, `properties`, `required`,
  `items` en `format`.
- **De bron koppelt haar eigen velden.** `fields` heeft per lid van het
  `value_schema` precies één bewerking:

  | Bewerking            | Betekenis                                                                                                                |
  | -------------------- | ------------------------------------------------------------------------------------------------------------------------ |
  | `pointer`            | kopieer het veld                                                                                                         |
  | `join` + `separator` | voeg minstens twee velden samen; lege delen vallen weg, getallen worden tekst                                            |
  | `const`              | een vaste waarde, van het type van het lid                                                                               |
  | `each` + `pointer`   | per element van de lijst bij `each` het veld bij `pointer`; alleen voor een lijst-lid, en een lijst-lid heeft het altijd |

  Pointers zijn JSON Pointers (RFC 6901) met GraphQL-veldnamen en lijstindexen
  als segment, relatief aan `result_pointer` (en binnen `each` aan het element).
  Een index kiest één element uit een lijst (`/besluiten/0/vervaldatum`); de
  ASIP vraagt dan de hele lijst op (`besluiten { vervaldatum }`). Een index
  voorbij het einde is een waarde die de bron niet heeft. Ieder verplicht lid
  heeft een koppeling; een veld dat geen lid is, wordt geweigerd.

- **Wat niet gecontroleerd wordt.** Onboarding controleert de vorm, niet het
  GraphQL-schema van de bron en niet of de policy van de bron de selectie
  toestaat. Een verschil blijkt bij het eerste testverzoek.

De vorm van adres en naam in de demo is voorlopig: `house_number` bevat
huisletter en toevoeging, `family_name` het voorvoegsel. De PID splitst een
adres sinds Uitvoeringsverordening (EU) 2026/1731 anders, en de vorm in de
EU-catalogus is nog niet bekend.

## Wat staat waar?

| Gegeven                                                                             | Eigenaar/bron                                                                             |
| ----------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| `source_id`                                                                         | Bestandsnaam van de GBO-bronconfiguratie                                                  |
| Transport en metadata-locator                                                       | Inhoud van de GBO-bronconfiguratie                                                        |
| Datatransport en FSC-peer                                                           | Inhoud van de GBO-bronconfiguratie                                                        |
| Brondocument zonder bronendpoint                                                    | Beheerde metadatadirectory (`--metadata-dir`)                                             |
| Juridische `source_oin`, organisatienaam en certificatenset                         | Vooraf beheerde certificaten onder de sleutel `source_id`                                 |
| FSC provider Peer ID, services en grant-hashes                                      | actuele FSC-contracten                                                                    |
| GraphQL-endpoint, query, parameters, offers en mapping                              | `/.well-known/gbo` van de bron                                                            |
| Kaartnaam, kleur, kaartlogo, summary en claimlabels                                 | `display` en `claims` in het brondocument                                                 |
| Claimschema, `required`, `svg_id` en `vct`                                          | Door GBO gegenereerde Type Metadata                                                       |
| Attributen voor verificatie en hun koppeling op de eigen velden                     | `asi` in `/.well-known/gbo` van de bron                                                   |
| Vorm van een attribuutwaarde (`value_schema`) per identifier                        | GBO's attribuutcatalogus `schemas/asi-attributes.json`                                    |
| Getoonde issuernaam en issuerlogo                                                   | vooraf beheerde issuercertificaten                                                        |
| Kandidaten, statussen, immutable releases, Type Metadata en publieke offercatalogus | PostgreSQL Source Release Registry                                                        |
| Actieve release                                                                     | transactionele singleton `active_release_id`                                              |
| Private keys                                                                        | Kubernetes Secret of lokale secretopslag; uitsluitend gemount in de issuance-materializer |
| Publieke certificaatidentiteit en SHA-256-digest                                    | Source Release Registry                                                                   |

De maximale mappingfunctionaliteit staat in
[`gbo-simple-v1.md`](gbo-simple-v1.md). Onbekende functies en velden worden
geweigerd. Source-owned resolvers met domeinselectie blijven security-sensitive
broncode en moeten fail-closed regressietests hebben.

## Lokaal

Plaats voor een echte testwallet eerst de reeds vertrouwde ontwikkel-CA's in
`.local/secrets/development-ca/`, of zet `ONBOARDING_SECRETS_DIR` op een
beheerde secrets-root met de submap `development-ca/`; zie de
[volledige demo met EUDI](../README.md#the-complete-demo-with-eudi). Onboarding
genereert uitsluitend brongebonden leafcertificaten. De issuer- en reader-CA
worden nooit gegenereerd en ontbrekende CA-bestanden laten de setup direct
stoppen; dat geldt ook voor de andere eenmalige stappen daar. Daarna voert de
AppHost met het `eudi`-profiel de volledige onboarding uit en start hij de demo:

```sh
Gbo__Profiles=eudi aspire run      # in aspire/
```

De onboarding start de drie bronnen, maakt de FSC-contracten, maakt expliciet
lokale leafcertificaten voor `belastingdienst`, `rvig` en `demo-unsecured`,
draait één reconciliation en promoveert de complete release atomair. Registreer
de bronnen daarna één keer als walletpartij met
`aspire/scripts/provision.sh demo-wallet-registrations` en start de AppHost
opnieuw: dan schrijft `credential-issuer-materialize` de issuerconfiguratie uit
de release naar een lokaal runtimevolume en start de credential issuer. Na een
latere metadatawijziging voert een restart van `credential-issuer-materialize`
en daarna `eudi-credential-issuer` in het Aspire-dashboard de vereiste
rematerialisatie en restart uit. Komt er een attestatietype bij, draai dan eerst
`aspire/scripts/provision.sh demo-wallet-registrations`: het
registratiecertificaat noemt de geactiveerde typen.

### Inspectie en rollback

Inspecteer uitsluitend de niet-geheime identiteit, versies en freshness van de
actieve release:

```sh
docker run --rm --network "$(docker inspect -f '{{range $n, $_ := .NetworkSettings.Networks}}{{$n}}{{end}}' "$(docker ps -q --filter label=com.docker.compose.service=postgres-eudi)")" \
  -e SOURCE_REGISTRY_DATABASE_URL -e SOURCE_REGISTRY_SCHEMA=source_registry \
  "$(docker inspect -f '{{.Config.Image}}' "$(docker ps -aq --filter label=com.docker.compose.service=source-reconciler | head -1)")" \
  ./eudi-adapter inspect-source-registry
```

met `SOURCE_REGISTRY_DATABASE_URL` het writer-account
(`postgres://source_registry:<wachtwoord>@postgres-eudi:5432/source_registry`;
het wachtwoord: `aspire secret get Parameters:source-registry-password` in
`aspire/`).

Een eerdere immutable release blijft in PostgreSQL beschikbaar. Activeer die
atomair met het writer-account door het release-ID uit de inspectie of de
operationele historie expliciet op te geven:

```sh
# zelfde docker run als hierboven, met:
  ./eudi-adapter activate-source-release --release-id=<sha256-release-id>
```

De adapter neemt de complete release bij zijn volgende refresh over. Draai
daarna een restart van `credential-issuer-materialize` en daarna
`eudi-credential-issuer` in het Aspire-dashboard om de issuerconfiguratie uit
dezelfde release te rematerialiseren en de issuer te herstarten. In Kubernetes
gebeurt dit door de issuance-pod opnieuw aan te maken, zodat de init-container
opnieuw draait. Een onbekend release-ID wijzigt de actieve pointer niet.

Het commando laadt de doelrelease eerst zoals de adapter dat doet, en weigert
een release die de adapter niet kan laden, ook dan zonder de actieve pointer te
wijzigen. Releases van vóór snapshotschema `3.0` (de claims-once-vorm) blijven
in PostgreSQL staan, maar zijn met deze adapter geen rollbackdoel. Wie naar zo'n
release terug wil, moet ook de adapter terugzetten naar een versie die dat
schema leest.

Een release hoort bij de certificaten van toen. Zijn het uitgifte- of
statuscertificaat van een bron daarna vernieuwd, dan weigert
`credential-issuer-materialize` die release. Zet dan ook de oude
certificaatbestanden terug, of promoveer de oude metadata opnieuw onder een
hogere `version`.

Een reconciler met `--watch --auto-promote` respecteert deze handmatige rollback
zolang de bruikbare bronnen dezelfde release opleveren als die waarvan de
operator is teruggegaan. Nieuwe broninhoud, of een bron die wegvalt of terugkomt
terwijl een andere bruikbaar blijft, geeft een andere release. Die wordt wel
automatisch geactiveerd; een rollback is dus geen permanente freeze.

Tijdens een rollback houdt de reconciler ook de teruggezette release vers. Elke
bron die hij nog kan controleren, blijft bruikbaar tot uiterlijk de `expires_at`
van de teruggezette versie. Staat een oude release net weer aan, dan is zijn
freshness nog die van toen: tot de eerstvolgende ronde antwoordt de adapter
mogelijk met 503. Draai de reconciler daarom direct na het activeren, of wacht
één interval.

## Productie

Gebruik hetzelfde adapterimage voor drie afzonderlijke rollen:

- één reconciler-Deployment met `reconcile-sources --watch --migrate`, één
  replica en het registry writer-account, of een CronJob met `--once`;
- de stateless HTTP-adapter met een read-only registry-account;
- een issuance init-container met een read-only registry-account, het
  certificaat-Secret en een schrijfbare runtime-`emptyDir`.

De rollen gebruiken dezelfde applicatie-eigen Source Registry, maar met
least-privilege credentials. Voorbeeldwaarden staan in
[`source-reconciler-values.yaml`](../deploy/helm/gbo-app/examples/source-reconciler-values.yaml),
[`eudi-adapter-values.yaml`](../deploy/helm/gbo-app/examples/eudi-adapter-values.yaml)
en
[`eudi-credential-issuer-values.yaml`](../deploy/helm/gbo-app/examples/eudi-credential-issuer-values.yaml).

Het aanmaken van de registrydatabase en het toepassen van het schema zijn geen
onderdeel van die drie rollen. Het zijn eenmalige taken, en ze draaien als Job
via `job.enabled` in dezelfde chart:
[`source-registry-bootstrap-values.yaml`](../deploy/helm/gbo-app/examples/source-registry-bootstrap-values.yaml)
en
[`source-registry-migrations-values.yaml`](../deploy/helm/gbo-app/examples/source-registry-migrations-values.yaml).
Een schemawijziging draait daarmee één keer per release en nooit gelijktijdig
met zichzelf, wat een init-container niet kan garanderen. Rol de bootstrap-Job
uit, dan de migratie-Job, en pas daarna de reconciler, de adapter en de
credential issuer. De issuer heeft twee Jobs van zichzelf, voor zijn database en
schema. Welke vorm bij welke taak hoort — Deployment, Job of init-container —
staat in [`deploy/helm/gbo-app/README.md`](../deploy/helm/gbo-app/README.md).

Voer een eerste Kubernetes-activatie bij voorkeur in twee gecontroleerde stappen
uit. Laat eerst een eenmalige reconciler-Job de complete kandidaatset naar de
registry promoveren en controleer dat alle statussen `active` zijn. Rol daarna
pas de adapter en de credential issuer uit. Daarmee kan de adapter niet vóór de
promotie gezond starten met een lege release. Een latere metadatawijziging volgt
dezelfde expliciete goedkeuringsgrens.

Voor een demo kan dezelfde reconciler automatisch promoveren:

```text
reconcile-sources --watch --auto-promote --storage-backend=postgres
```

Auto-promotie geeft de reconciler bewust geen Kubernetes-APIrechten en
verwijdert dus niet zelf pods. De beheerder of deploymentautomatisering moet de
credential issuer gecontroleerd herstarten nadat de actieve release verandert.
De adapter neemt zowel gewijzigde als volledig nieuwe bronnen dynamisch over; de
frontends lezen de offercatalogus eveneens dynamisch. Een expliciete rollback
naar een bestaande release blijft actief totdat nieuwe kandidaatinhoud een nog
niet eerder opgeslagen release oplevert.

Certificaatprovisioning blijft een afzonderlijk, bevoegd beheerproces. Alleen
dat proces heeft de CA-private keys nodig. De reconciler krijgt via een Secret-
projectie uitsluitend publieke issuer- en statusleafs plus publieke
CA-certificaten. Alleen de issuance init-container krijgt de bijbehorende
leaf-private keys.

`--migrate` past versioned migrations toe onder een PostgreSQL advisory lock.
Geef daarbij `--database-reader-role=<rol>` mee om alleen `SELECT` op immutable
release-tabellen en de actieve pointer te verlenen; candidates en statuses
blijven voor dat runtime-account onzichtbaar. De database en beide rollen zelf
worden door het platform geprovisioneerd.

Gebruik `inspect-source-registry` met het reader-account voor diagnose. Maak
voor `activate-source-release` een korte beheer-Job met het writer-account; geef
het release-ID expliciet mee en verwijder de Job na afloop. Geef deze
beheeroperatie niet aan de stateless adapter of de credential issuer.

### Upgrade vanaf v0.6.1

De scheiding tussen FSC-identiteit en juridische bronidentiteit wijzigt enkele
deploymentcontracten bewust fail-closed:

- iedere FSC-bronconfiguratie krijgt `metadata_endpoint.provider_peer_id`; de
  bestandsnaam vervangt het vroegere `source_id`-veld; `source_oin`, naam,
  certset, metadata-path en `data_access` verdwijnen uit deze configuratie en
  worden uit certificaten, vaste conventies, metadata en actuele contracten
  afgeleid;
- de reconciler gebruikt `--consumer-peer-id` of `FSC_CONSUMER_PEER_ID`;
  `--consumer-oin` en `ISSUER_OIN` vervallen;
- het DvTP-register krijgt een JSON-configuratie via `ONBOARDING_CONFIG_PATH`,
  met `source_holders`, `system_participants` en optionele `seed_participants`;
- de OpenFTV PIP-feed gebruikt `peer_id` en `allowed_source_peer_ids`.

Rol eerst de DvTP-configuratie en de nieuwe register-/PDP-images samen uit. Laat
daarna de source reconciler ten minste één succesvolle ronde uitvoeren voordat
de HTTP-adapter als functioneel wordt beschouwd; zo worden bestaande activaties
aangevuld met `provider_peer_id`. De runtime kan zonder CA-private keys starten
zodra alle brongebonden leafbestanden en beide publieke CA-certificaten aanwezig
zijn.

Voor Kubernetes staan voorbeelden in
[`dvtp-onboarding-register-values.yaml`](../deploy/helm/gbo-app/examples/dvtp-onboarding-register-values.yaml),
[`dvtp-onboarding-configmap.yaml`](../deploy/helm/gbo-app/examples/dvtp-onboarding-configmap.yaml),
[`source-reconciler-values.yaml`](../deploy/helm/gbo-app/examples/source-reconciler-values.yaml)
en
[`eudi-adapter-values.yaml`](../deploy/helm/gbo-app/examples/eudi-adapter-values.yaml).
