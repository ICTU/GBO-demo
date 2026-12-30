# Levenscyclus van bronmetadata en Type Metadata

Alle uitgifte loopt via geonboarde bronmetadata. Zonder geldige actieve
snapshots start de adapter wel met een health-endpoint, maar blijven
attestatieverzoeken fail-closed. Er bestaat geen catalogus- of
formatterfallback.

## Procesconfiguratie

| Proces                  | Instelling                         | Betekenis                                                                                        |
| ----------------------- | ---------------------------------- | ------------------------------------------------------------------------------------------------ |
| Reconciler              | `--type-metadata-base-url`         | Publieke basis-URL van de adapter; lokaal afgeleid uit `EUDI_BRI_URL`.                           |
| Reconciler              | `SOURCE_REGISTRY_DATABASE_URL`     | Read-write PostgreSQL-verbinding voor kandidaten, statussen en atomische promotie.               |
| Adapter                 | `SOURCE_REGISTRY_DATABASE_URL`     | Alleen-lezen verbinding; de adapter wisselt zijn complete in-memory release atomair.             |
| Alle registry-clients   | `SOURCE_REGISTRY_SCHEMA`           | Logisch schema, standaard `source_registry`.                                                     |
| Adapter                 | `SOURCE_REGISTRY_REFRESH_INTERVAL` | Interval waarmee de actieve releasepointer en lichte lifecycle-observaties worden gecontroleerd. |
| Issuance init-container | `SOURCE_REGISTRY_DATABASE_URL`     | Alleen-lezen verbinding om één actieve release te materialiseren.                                |

OIN, type-id, transport, query, mapping en eventuele FSC-servicebinding worden
uit het activatierecord gelezen en niet als losse runtimevariabelen
geconfigureerd. Eén `SourceRelease` bevat immutable typen, offers en publieke
certificaatidentiteiten van de volledige bronset. De observatietijden voor
freshness en stale grace horen niet bij de release-identiteit en mogen bij een
succesvolle hercontrole worden verlengd. Private keys en secretpaden hebben geen
representatie in het registry-model.

## Ophalen en geldigheid

- Alleen de reconciler haalt bronmetadata op, via het handmatig geregistreerde
  transport en metadata-endpoint. De issuance-runtime pollt bronnen of FSC nooit
  zelf.
- Met een ETag stuurt de reconciler bij de volgende controle `If-None-Match`.
  Een `304` verlengt alleen de cachetermijn; iedere `200` wordt opnieuw volledig
  gevalideerd.
- GBO weigert versieterugdraaiing en gewijzigde bytes onder dezelfde versie. Een
  ongeldige kandidaat vervangt de laatste complete kandidaat niet.
- Bij acceptatie moet minimaal één uur brongeldigheid resteren. Een succesvolle
  controle is maximaal vijftien minuten fresh en daarna maximaal één uur stale,
  nooit langer dan `expires_at` van de bron.
- De actieve issuance-route toont de toestand als
  `X-GBO-Metadata-Cache: fresh|stale` en antwoordt buiten stale grace met `503`.
- `/eudi-offers.json` laat per bron de offers weg van een bron buiten stale
  grace; de andere bronnen blijven in de lijst. Pas als geen enkele bron meer
  binnen grace valt, antwoordt het met `503` (#606).

## Type Metadata

- Voor iedere typeversie maakt GBO de VCT
  `/types/{source-id}/{type-id}/v{type-version}`.
- GBO voegt `vct` en `vct#integrity` toe en berekent de integriteitswaarde over
  precies de immutable bytes die via die VCT-URL worden geserveerd.
- GBO genereert de volledige Type Metadata uit `display` en `claims` van het
  brondocument; zie
  [Claims en Type Metadata](source-onboarding.md#claims-en-type-metadata).
- Iedere `{{placeholder}}` in een wallet-`summary` moet een claimnaam zijn;
  iedere claim krijgt `svg_id` gelijk aan die naam.
- Gepubliceerde typeversies worden niet automatisch verwijderd. Een
  retentiebeleid mag een versie pas verwijderen wanneer geen geldig credential
  er nog naar kan verwijzen.

De gevalideerde `gbo-simple-v1`-mapping produceert rechtstreeks het
`IssuableDocument`, zonder bron-specifieke conversies in de adapter. nl-wallet
zet `vct` vanuit `attestation_type` en gebruikt de geïnstalleerde Type
Metadata-bytes voor `vct#integrity`; beide worden daarom niet als gewone
attributes meegestuurd.

## Kandidaten, releases en rollout

De reconciler schrijft complete kandidaten en de actuele status per bron naar
PostgreSQL. `--auto-promote` bouwt na elke run een `SourceRelease` uit de
bronnen die bruikbaar zijn. De release-inhoud en release-ID blijven gelijk
wanneer een `304` alleen de observatietijden verlengt; de bestaande
lifecycle-kolommen worden dan bijgewerkt zonder nieuwe release of Type
Metadata-kopieën te maken. De release en de singleton `active_release_id` worden
in één transactie geschreven. Een `stale` bron gaat mee op zijn vorige versie
zolang die binnen de grace valt, en houdt de status `stale`. Een `blocked` bron
blijft erbuiten, ook als zijn vorige versie nog binnen de grace valt. Zo houdt
één kapotte bron de andere niet tegen (#606). Is geen enkele bron bruikbaar, dan
volgt geen promotie. De run faalt wel en noemt elke bron die faalde, zodat een
bron niet stil uit het aanbod verdwijnt. Een mislukte promotie laat de vorige
actieve release ongemoeid.

De adapter controleert de actieve pointer en bouwt een nieuwe release volledig
in geheugen voordat hij die atomair wisselt. Bij hetzelfde release-ID worden
alleen de freshness- en stale-grace-tijden in een nieuwe in-memory snapshot
overgenomen; Type Metadata en offers worden niet opnieuw geladen.
Attestatieafhandeling, `eudi-offers.json` en Type Metadata komen daardoor altijd
uit dezelfde release en vereisen geen restart.

De credential issuer leest zijn configuratie alleen bij startup. Een
init-container leest de actieve release en combineert die met het gemounte
certificaat-Secret in een pod-lokale `emptyDir`. Een gewijzigde release vereist
daarom nog steeds een gecontroleerde restart van de issuer. Lokaal voert een
restart van `credential-issuer-materialize` en daarna `eudi-credential-issuer`
in het Aspire-dashboard die materialisatie en restart uit. Automatisch een
rollout triggeren blijft bewust buiten deze implementatie.

Rollback zet `active_release_id` op een bewaarde vorige release en onthoudt van
welke release de operator terugging; zie
[Inspectie en rollback](source-onboarding.md#inspectie-en-rollback). De adapter
neemt die wijziging live over; de issuer moet daarna opnieuw worden gestart.
