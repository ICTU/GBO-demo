# test-pid-source — bronpoort of the test PID

A test fixture for the credential issuer (#614). It gives the issuer the data of
a test PID of the NL type (`urn:eudi:pid:nl:1`), so wallets without a real PID,
such as the EUDI reference wallet, can show the disclosure-based route. It is no
PID Provider and is only reachable inside the demo network.

`POST /attestations` with `{"subject": {"bsn": "..."}}` answers the issuer's
IssuableDocument contract: for a BSN in the BRP mock persons
(`services/brp-graphql-server/mockdata/personen.json`) two documents, the PID as
an SD-JWT VC (`dc+sd-jwt`, `urn:eudi:pid:nl:1`) and as an ISO mdoc (`mso_mdoc`,
`eu.europa.ec.eudi.pid.1`); an empty list for any other BSN. The issuer takes
the document of the configuration it issues. For a re-issuance the issuer wraps
the same request: `{"reissue": {"subject": {"bsn": "..."}}}`. Anything else is
a 400.

The SD-JWT VC's values take the forms of the NL Wallet's own PID issuer:

| PID claim       | BRP mock                                                                                                                                                                                                        |
| --------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `bsn`           | `bsn`                                                                                                                                                                                                           |
| `given_name`    | `voornamen`                                                                                                                                                                                                     |
| `family_name`   | `voorvoegsel` and `geslachtsnaam`                                                                                                                                                                               |
| `birthdate`     | `geboortedatum`                                                                                                                                                                                                 |
| `age_over_18`   | the date in Amsterdam; born on 29 February, 18 on 1 March in a common year                                                                                                                                      |
| `nationalities` | descriptions of `heeftNationaliteit[].nationaliteit` (`Nederlandse`, `Belgische`, `Duitse`)                                                                                                                     |
| `address`       | `woontOpBinnenland`: street, house number with letter and addition without spaces (`12B`), postal code without a space, place, country `Nederland`; left out for a person without an address in the Netherlands |

The mdoc's data elements are nested under the namespace
`eu.europa.ec.eudi.pid.1`, in the encodings of Table 6 of the PID annex (CIR
2024/2977 as amended by CIR 2026/1731):

| Data element                     | BRP mock                                                                                                                                                                               |
| -------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `family_name`                    | `voorvoegsel` and `geslachtsnaam`                                                                                                                                                      |
| `given_name`                     | `voornamen`                                                                                                                                                                            |
| `birth_date`                     | `geboortedatum` (the issuer makes it a full-date)                                                                                                                                      |
| `place_of_birth`                 | `locality` from `geboorteplaats`, `country` from `geboorteland`, each when set                                                                                                         |
| `nationality`                    | the codes of `heeftNationaliteit[].nationaliteit`                                                                                                                                      |
| `personal_administrative_number` | `bsn`                                                                                                                                                                                  |
| `resident_*`                     | `woontOpBinnenland`: country `NL`, city, postal code without a space, street with house number, letter and addition (`Coolsingel 12B`); left out without an address in the Netherlands |

No `sex` and no domestic namespace. `testdata/mdoc-pid.json` holds what the stub
gives each mock person as an mdoc; the credential issuer's tests issue an mdoc
from it (`UPDATE_TESTDATA=1 go test` rewrites it).

A person the stub cannot map (a duplicate BSN, an unreadable birthdate, an
unknown nationality, no place of birth or no nationality) stops it at startup.

`recovery_code`, which the NL Wallet's own PID carries, is left out.

The stub returns no PID metadata. The credential issuer adds `issuing_authority`
(`GBO Demo`), `issuing_country` (`NL`) and `date_of_expiry` (`expiry_date` in
the mdoc), and for an EUDI wallet `iss` (the test PID's credential issuer
identifier, named in its issuer certificate).

| Variable       |                                      |
| -------------- | ------------------------------------ |
| `PERSONS_FILE` | the BRP mock persons file (required) |
| `ADDR`         | listen address, default `:8080`      |
