package main

import (
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel"

	ldv "gbo-demo/ldv-client"
	"gbo-demo/ldv-client/ldvtest"
)

const (
	vatActivity = "bd-btw-registratie@v1"

	// Companies in mockdata/companies.json.
	companyWithVAT      = "00000001"
	companyWithEndedVAT = "00000002"
	companyWithoutVAT   = "00000003"
)

// vatSource serves the demo companies as they are on day, with logbook when
// it is not nil.
func vatSource(t *testing.T, logbook *ldvtest.Logbook, activity, day string) string {
	t.Helper()
	citizens, err := loadMockData("mockdata/citizens.json")
	if err != nil {
		t.Fatal(err)
	}
	companies, err := loadCompanies("mockdata/companies.json")
	if err != nil {
		t.Fatal(err)
	}
	now, err := time.Parse(time.DateOnly, day)
	if err != nil {
		t.Fatal(err)
	}
	tracer := otel.Tracer("graphql-server-test")
	schema, err := buildSchema(tracer, citizens, companies, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	var source *sourceLogbook
	if logbook != nil {
		source = newSourceLogbook(logbook.Client(t, "graphql-server"), ldvQueryConfig{YearActivityTemplate: "bd-ib-%d@v1", VATActivity: activity})
	}
	server := httptest.NewServer(newMux(&schema, tracer, source))
	t.Cleanup(server.Close)
	return server.URL
}

func vatQuery(kvkNummer string) string {
	return `{"query":"query($kvkNummer: KvkNummer!){btwRegistratie(kvkNummer:$kvkNummer){btwIdentificatienummer naam begindatum intracommunautaireTransacties statutaireNaam euid}}","variables":{"kvkNummer":"` + kvkNummer + `"}}`
}

func TestTheShippedVATAttestationQueryFitsTheSource(t *testing.T) {
	document := shippedAttestationQueries(t)["btw-nummer"]
	body, err := json.Marshal(map[string]any{"query": document, "variables": map[string]any{"kvkNummer": companyWithVAT}})
	if err != nil {
		t.Fatal(err)
	}
	response := queryYear(t, vatSource(t, nil, "", "2026-12-28"), nil, string(body))
	var out struct {
		Data struct {
			BtwRegistratie []map[string]any `json:"btwRegistratie"`
		} `json:"data"`
		Errors []any `json:"errors"`
	}
	if err := json.NewDecoder(response.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if len(out.Errors) != 0 || len(out.Data.BtwRegistratie) != 1 || out.Data.BtwRegistratie[0]["btwIdentificatienummer"] != "NL900000001B01" {
		t.Fatalf("answer %+v", out)
	}
}

func TestBtwRegistratieAnswersOnlyACurrentRegistration(t *testing.T) {
	current := map[string]any{
		"btwIdentificatienummer": "NL900000001B01", "naam": "Voorbeeld Installatietechniek", "begindatum": "2019-04-01",
		"intracommunautaireTransacties": true, "statutaireNaam": "Voorbeeld Installatietechniek B.V.", "euid": "NLNHR.00000001",
	}
	cases := []struct {
		name, kvkNummer, day string
		want                 map[string]any
	}{
		{"current", companyWithVAT, "2026-12-28", current},
		{"on its first day", companyWithVAT, "2019-04-01", current},
		{"before its first day", companyWithVAT, "2019-03-31", nil},
		{"after its last day", companyWithEndedVAT, "2025-07-01", nil},
		{"company without a registration", companyWithoutVAT, "2026-12-28", nil},
		{"unknown company", "00000099", "2026-12-28", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			response := queryYear(t, vatSource(t, nil, "", tc.day), nil, vatQuery(tc.kvkNummer))
			var out struct {
				Data   map[string][]map[string]any `json:"data"`
				Errors []any                       `json:"errors"`
			}
			if err := json.NewDecoder(response.Body).Decode(&out); err != nil {
				t.Fatal(err)
			}
			if len(out.Errors) != 0 {
				t.Fatalf("errors = %v", out.Errors)
			}
			registrations := out.Data["btwRegistratie"]
			if tc.want == nil {
				if registrations == nil || len(registrations) != 0 {
					t.Fatalf("btwRegistratie = %v, want an empty list", registrations)
				}
				return
			}
			if len(registrations) != 1 || len(registrations[0]) != len(tc.want) {
				t.Fatalf("btwRegistratie = %v, want one: %v", registrations, tc.want)
			}
			got := registrations[0]
			for field, want := range tc.want {
				if got[field] != want {
					t.Errorf("%s = %v, want %v", field, got[field], want)
				}
			}
		})
	}
}

// The last day of a registration still counts.
func TestBtwRegistratieAnswersOnTheLastDayOfARegistration(t *testing.T) {
	response := queryYear(t, vatSource(t, nil, "", "2025-06-30"), nil, vatQuery(companyWithEndedVAT))
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "NL900000002B01") {
		t.Fatalf("no registration on its last day: %s", body)
	}
}

// LDV calls a legal person a Betrokkene too, so a lookup of a company the
// source knows is recorded, also when there is nothing to answer.
func TestABtwRegistratieQueryLogsTheCompany(t *testing.T) {
	cases := []struct {
		name, kvkNummer string
		records         int
	}{
		{"with a registration", companyWithVAT, 1},
		{"with an ended registration", companyWithEndedVAT, 1},
		{"unknown to the source", "00000099", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logbook := ldvtest.New(t, vatActivity)
			url := vatSource(t, logbook, vatActivity, "2026-12-28")
			if response := queryYear(t, url, nil, vatQuery(tc.kvkNummer)); response.StatusCode != http.StatusOK {
				t.Fatalf("status = %d", response.StatusCode)
			}
			records := logbook.Written()
			if len(records) != tc.records {
				t.Fatalf("wrote %d records, want %d: %+v", len(records), tc.records, records)
			}
			for _, record := range records {
				if got := record.Attributes[ldv.AttrProcessingActivityID]; got != vatActivity {
					t.Errorf("processing_activity_id = %v, want %s", got, vatActivity)
				}
				if got := record.Attributes[ldv.AttrDataSubjectIDType]; got != ldv.SubjectTypePseudonym {
					t.Errorf("data_subject_id_type = %v, want %s", got, ldv.SubjectTypePseudonym)
				}
				// The sidecar names the company by the pseudonym of its KvK
				// number; the source has to name it alike.
				want, err := logbook.Client(t, "sidecar").LocalPseudonym(tc.kvkNummer)
				if err != nil {
					t.Fatal(err)
				}
				if got := record.Attributes[ldv.AttrDataSubjectID]; got != want || strings.Contains(want, tc.kvkNummer) {
					t.Errorf("data_subject_id = %v, want the pseudonym %s", got, want)
				}
			}
		})
	}
}

// One request about a citizen and a company is two Betrokkenen, each named by
// their own reference, also when the query skips the company.
func TestAQueryAboutACitizenAndACompanyLogsEachOnThemselves(t *testing.T) {
	for name, tc := range map[string]struct {
		skip      string
		companies int
	}{"both": {"", 1}, "the company skipped": {" @skip(if: true)", 0}} {
		t.Run(name, func(t *testing.T) {
			logbook := ldvtest.New(t, vatActivity, activity2025)
			url := vatSource(t, logbook, vatActivity, "2026-12-28")
			body := `{"query":"query($citizen: BSN!, $kvkNummer: KvkNummer!){ingeschrevenPersoon(bsn:$citizen){heeftBelastingjaarAangifte(belastingjaren:[2025]){belastingjaar}} btwRegistratie(kvkNummer:$kvkNummer)` +
				tc.skip + `{naam}}","variables":{"citizen":"` + demoBSN + `","kvkNummer":"` + companyWithVAT + `"}}`
			if response := queryYear(t, url, nil, body); response.StatusCode != http.StatusOK {
				t.Fatalf("status = %d", response.StatusCode)
			}
			want := map[any]any{}
			for activity, number := range map[string]string{vatActivity: companyWithVAT, activity2025: demoBSN} {
				if activity == vatActivity && tc.companies == 0 {
					continue
				}
				pseudonym, err := logbook.Client(t, "sidecar").LocalPseudonym(number)
				if err != nil {
					t.Fatal(err)
				}
				want[activity] = pseudonym
			}
			subjects := map[any]any{}
			for _, record := range logbook.Written() {
				subjects[record.Attributes[ldv.AttrProcessingActivityID]] = record.Attributes[ldv.AttrDataSubjectID]
			}
			if !maps.Equal(subjects, want) {
				t.Fatalf("subjects per activity = %v, want %v", subjects, want)
			}
		})
	}
}

func TestABtwRegistratieThatCannotBeLoggedIsWithheld(t *testing.T) {
	cases := []struct {
		name, activity string
		refuse         bool
	}{
		{"the logbook refuses", vatActivity, true},
		{"no activity is configured", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logbook := ldvtest.New(t, vatActivity)
			url := vatSource(t, logbook, tc.activity, "2026-12-28")
			if tc.refuse {
				logbook.RefuseEverything()
			}
			response := queryYear(t, url, nil, vatQuery(companyWithVAT))
			body, _ := io.ReadAll(response.Body)
			if response.StatusCode != http.StatusInternalServerError || strings.Contains(string(body), "NL9") {
				t.Fatalf("status = %d, body = %s; want 500 without the VAT number", response.StatusCode, body)
			}
		})
	}
}
