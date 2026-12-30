package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	ldv "gbo-demo/ldv-client"
	"gbo-demo/ldv-client/ldvtest"
)

const (
	companyKvkNumber = "00000001"
	vatSourceAnswer  = `{"data":{"btwRegistratie":[{"btwIdentificatienummer":"NL900000001B01","euid":"NLNHR.00000001"}]}}`
	noVATAnswer      = `{"data":{"btwRegistratie":[]}}`
)

// vatAdapter is the adapter with one activated type about an organisation.
// asked holds the variables of every query that reached the source.
func vatAdapter(t *testing.T, logbook *ldvtest.Logbook, answer string) (endpoint string, asked *[]map[string]any) {
	t.Helper()
	if logbook == nil {
		return vatAdapterWith(t, nil, answer)
	}
	return vatAdapterWith(t, logbook.Client(t, "eudi-adapter"), answer)
}

func vatAdapterWith(t *testing.T, client *ldv.Client, answer string) (endpoint string, asked *[]map[string]any) {
	t.Helper()
	asked = &[]map[string]any{}
	outway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request proxyRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("source request: %v", err)
		}
		*asked = append(*asked, request.Variables)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(answer))
	}))
	t.Cleanup(outway.Close)
	metadata := &activeSourceMetadata{
		SourceID: "belastingdienst", SourceOIN: "99999999900000000200", TypeID: "btw-nummer",
		VCT: "https://issuer.example/types/belastingdienst/btw-nummer/v1.0",
		Definition: sourceAttestationDefinition{
			Subject: subjectOrganisation,
			Offers:  []sourceOffer{{ID: "btw_nummer", Label: "Btw-nummer"}},
			GraphQL: sourceGraphQL{
				ServiceReference: "bri", Endpoint: "/graphql", SubjectVariable: "kvkNummer",
				Document:      "query Btw($kvkNummer: KvkNummer!) { btwRegistratie(kvkNummer: $kvkNummer) { btwIdentificatienummer euid } }",
				ResultPointer: "/data/btwRegistratie",
			},
			MappingProfile: "gbo-simple-v1",
			Claims: testClaims(map[string]mappingRule{
				"vat_id": {Pointer: "/btwIdentificatienummer", Datatype: "string"},
				"euid":   {Pointer: "/euid", Datatype: "string"},
			}),
		},
	}
	cfg := config{
		Port: "0", OutwayURL: outway.URL, SourceDataTransport: sourceTransportFSC,
		SourceDataFSCServiceReference: "bri", SourceDataFSCGrantHash: "data-grant",
	}
	var books []*issuanceLogbook
	if client != nil {
		books = append(books, newIssuanceLogbook(client, nil))
	}
	server := httptest.NewServer(testMux(cfg, http.DefaultClient, metadata, books...))
	t.Cleanup(server.Close)
	return server.URL + "/attestations/belastingdienst/btw-nummer", asked
}

// ebwoidDisclosure is a disclosed EBWOID as the credential issuer posts it.
func ebwoidDisclosure(euid string) string {
	return `[{"id":"ebwoid","attestations":[{"attestation_type":"uri:eu.ebw.oid.1","format":"dc+sd-jwt","attributes":{"id":"` + euid + `","name":"Voorbeeld B.V."}}]}]`
}

func postSubject(t *testing.T, endpoint, body string) (int, string) {
	t.Helper()
	response, err := http.Post(endpoint, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	answer, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, string(answer)
}

func TestACompanyIsAskedForByTheKvKNumberOfItsEUID(t *testing.T) {
	endpoint, asked := vatAdapter(t, nil, vatSourceAnswer)
	status, body := postSubject(t, endpoint, ebwoidDisclosure("NLNHR."+companyKvkNumber))
	if status != http.StatusOK {
		t.Fatalf("status = %d, body = %s", status, body)
	}
	if len(*asked) != 1 || len((*asked)[0]) != 1 || (*asked)[0]["kvkNummer"] != companyKvkNumber {
		t.Errorf("source variables = %v, want only kvkNummer %s", *asked, companyKvkNumber)
	}
	var documents []attestation
	if err := json.Unmarshal([]byte(body), &documents); err != nil {
		t.Fatal(err)
	}
	if len(documents) != 1 || documents[0].Attributes["vat_id"] != "NL900000001B01" {
		t.Errorf("documents = %+v", documents)
	}
}

func TestACompanyWithoutDataIsNotFound(t *testing.T) {
	endpoint, _ := vatAdapter(t, nil, noVATAnswer)
	if status, body := postSubject(t, endpoint, ebwoidDisclosure("NLNHR.00000003")); status != http.StatusNotFound {
		t.Fatalf("status = %d, body = %s, want 404", status, body)
	}
}

// Only an EBWOID of a Dutch company says which company is asking. Anything
// else is refused before it is logged and before the source is asked.
func TestARequestThatEstablishesNoCompanyIsRefused(t *testing.T) {
	pid := func(attributes string) string {
		return `[{"id":"pid","attestations":[{"attestation_type":"urn:eudi:pid:nl:1","attributes":` + attributes + `}]}]`
	}
	valid := ebwoidDisclosure("NLNHR." + companyKvkNumber)
	cases := map[string]string{
		"a PID":                          pid(`{"bsn":"` + walletBSN + `"}`),
		"a PID with an EUID":             pid(`{"id":"NLNHR.00000001"}`),
		"a company of another country":   ebwoidDisclosure("SEBOLREG.123456789"),
		"another Dutch register":         ebwoidDisclosure("NLXXX.00000001"),
		"a number that is too short":     ebwoidDisclosure("NLNHR.0000001"),
		"a number that is too long":      ebwoidDisclosure("NLNHR.000000011"),
		"a bare KvK number":              ebwoidDisclosure(companyKvkNumber),
		"an EBWOID without an id":        strings.Replace(valid, `"id":"NLNHR`, `"other":"NLNHR`, 1),
		"a BSN from an offer caller":     `{"subject":{"bsn":"` + walletBSN + `"}}`,
		"a company from an offer caller": `{"subject":{"id":"NLNHR.00000001"}}`,
		"a BSN from a login":             `{"subject":{"bsn":"` + walletBSN + `"},"origin":"login"}`,
		"two disclosures":                strings.TrimSuffix(valid, "]") + "," + strings.TrimPrefix(valid, "["),
		"nothing":                        `[]`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			logbook := ldvtest.New(t, allGBOActivities()...)
			endpoint, asked := vatAdapter(t, logbook, vatSourceAnswer)
			if status, answer := postSubject(t, endpoint, body); status != http.StatusBadRequest {
				t.Errorf("status = %d, body = %s, want 400", status, answer)
			}
			if len(*asked) != 0 {
				t.Errorf("the source was asked: %v", *asked)
			}
			if records := logbook.Written(); len(records) != 0 {
				t.Errorf("wrote %d records for a request that names no company", len(records))
			}
		})
	}
}

// An EBWOID names no citizen, so it opens nothing about a person.
func TestAnEBWOIDIsRefusedForAnAttestationAboutAPerson(t *testing.T) {
	plain := ebwoidDisclosure("NLNHR." + companyKvkNumber)
	for name, disclosure := range map[string]string{
		"without a BSN":       plain,
		"with a BSN":          strings.Replace(plain, `"name":`, `"bsn":"`+walletBSN+`","name":`, 1),
		"with a BSN in a map": strings.Replace(plain, `"name":`, `"person":{"bsn":"`+walletBSN+`"},"name":`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			logbook := ldvtest.New(t, allGBOActivities()...)
			url := issuanceUnderTest(t, logbook)
			status, body := postSubject(t, url+"/attestations/belastingdienst/inkomensverklaring?jaar=2025", disclosure)
			if status != http.StatusBadRequest || len(logbook.Written()) != 0 {
				t.Fatalf("status = %d, body = %s, records = %d; want 400 and none", status, body, len(logbook.Written()))
			}
		})
	}
}

// Otherwise a published offer could name the company or citizen the source
// is asked about, instead of the wallet that asks.
func TestAnOfferParameterCannotReplaceTheSubject(t *testing.T) {
	var document sourceMetadataDocument
	if err := json.Unmarshal(mutateShippedIncomeAttestation(t, func(map[string]any) {}), &document); err != nil {
		t.Fatal(err)
	}
	definition := document.eudiAttestations()[0]
	if err := validateSourceAttestation(definition); err != nil {
		t.Fatal(err)
	}
	for name := range definition.GraphQL.Parameters {
		definition.GraphQL.SubjectVariable = name
	}
	if err := validateSourceAttestation(definition); err == nil || !strings.Contains(err.Error(), "subject variable") {
		t.Errorf("a parameter with the name of the subject variable passed: %v", err)
	}
}

func TestACompanyIssuanceLogsTheEBWOIDExtraction(t *testing.T) {
	logbook := ldvtest.New(t, allGBOActivities()...)
	endpoint, _ := vatAdapter(t, logbook, vatSourceAnswer)
	if status, body := postSubject(t, endpoint, ebwoidDisclosure("NLNHR."+companyKvkNumber)); status != http.StatusOK {
		t.Fatalf("status = %d, body = %s", status, body)
	}
	records := logbook.Written()
	extraction := ldvtest.ByName(records, "dataverwerking.ebwoid-kvk-extractie")
	assembly := ldvtest.ByName(records, "dataverwerking.attestatie-samenstellen")
	if len(records) != 2 || len(extraction) != 1 || len(assembly) != 1 {
		t.Fatalf("want the EBWOID extraction and the assembly, got %+v", records)
	}
	if got := extraction[0].Attributes[ldv.AttrProcessingActivityID]; got != ebwoidExtractionActivity {
		t.Errorf("processing_activity_id = %v, want %s", got, ebwoidExtractionActivity)
	}
	if assembly[0].ParentSpanID != extraction[0].SpanID {
		t.Error("the assembly record should hang under the EBWOID extraction")
	}
	raw, err := json.Marshal(records)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), companyKvkNumber) {
		t.Errorf("a record names the company by its KvK number: %s", raw)
	}
}

func TestAQueryThatIsNotAboutTheDisclosedSubjectIsRefused(t *testing.T) {
	const declared = "query Q($kvkNummer: KvkNummer!, $other: KvkNummer!) "
	for name, tc := range map[string]struct {
		document string
		valid    bool
	}{
		"about the subject":               {declared + "{ btwRegistratie(kvkNummer: $kvkNummer) { euid } }", true},
		"about an offer's company":        {declared + "{ btwRegistratie(kvkNummer: $other) { euid } }", false},
		"the subject in another argument": {declared + "{ btwRegistratie(kvkNummer: $other, gemachtigde: $kvkNummer) { euid } }", false},
		"the subject as a citizen":        {declared + "{ btwRegistratie(bsn: $kvkNummer) { euid } }", false},
		"about a fixed company":           {declared + `{ btwRegistratie(kvkNummer: "00000001") { euid } }`, false},
		"a second lookup":                 {declared + "{ a: btwRegistratie(kvkNummer: $kvkNummer) { euid } b: btwRegistratie(kvkNummer: $other) { euid } }", false},
		"a lookup in a fragment":          {declared + "{ ...F } fragment F on Query { btwRegistratie(kvkNummer: $other) { euid } }", false},
		"the subject below the lookup":    {declared + "{ btwRegistratie(kvkNummer: $other) { euid(of: $kvkNummer) } }", false},
	} {
		t.Run(name, func(t *testing.T) {
			var document sourceMetadataDocument
			if err := json.Unmarshal(mutateShippedIncomeAttestation(t, func(map[string]any) {}), &document); err != nil {
				t.Fatal(err)
			}
			definition := document.eudiAttestations()[0]
			definition.Subject = subjectOrganisation
			definition.GraphQL.SubjectVariable, definition.GraphQL.Document = "kvkNummer", tc.document
			if err := validateSourceAttestation(definition); (err == nil) != tc.valid {
				t.Errorf("%v, want valid %v", err, tc.valid)
			}
		})
	}
}

// The policies read a company from the variable $kvkNummer only.
func TestACompanyIsAskedForInTheVariableThePoliciesRead(t *testing.T) {
	for variable, valid := range map[string]bool{"kvkNummer": true, "subject": false} {
		var document sourceMetadataDocument
		if err := json.Unmarshal(mutateShippedIncomeAttestation(t, func(map[string]any) {}), &document); err != nil {
			t.Fatal(err)
		}
		definition := document.eudiAttestations()[0]
		definition.Subject = subjectOrganisation
		definition.GraphQL.SubjectVariable = variable
		definition.GraphQL.Document = "query Q($" + variable + ": KvkNummer!) { btwRegistratie(kvkNummer: $" + variable + ") { euid } }"
		if err := validateSourceAttestation(definition); (err == nil) != valid {
			t.Errorf("$%s: %v, want valid %v", variable, err, valid)
		}
	}
}

// As the adapter runs: a record is kept in its outbox before the source is
// asked, and delivered to the logbook later.
func TestACompanyIssuanceWhoseRecordCannotBeKeptNeverReachesTheSource(t *testing.T) {
	client := ldvtest.New(t, allGBOActivities()...).Client(t, "eudi-adapter")
	outbox, err := ldv.OpenOutbox(filepath.Join(t.TempDir(), "outbox.jsonl"), client)
	if err != nil {
		t.Fatal(err)
	}
	client.UseOutbox(outbox)
	endpoint, asked := vatAdapterWith(t, client, vatSourceAnswer)
	if err := outbox.Close(); err != nil {
		t.Fatal(err)
	}
	if status, body := postSubject(t, endpoint, ebwoidDisclosure("NLNHR."+companyKvkNumber)); status != http.StatusInternalServerError {
		t.Errorf("status = %d, body = %s, want 500", status, body)
	}
	if len(*asked) != 0 {
		t.Errorf("the source was asked although the record was not kept: %v", *asked)
	}
}

func TestSourceMetadataNamesTheSubjectOfAnAttestation(t *testing.T) {
	schema := compileSourceMetadataSchema(t)
	for subject, valid := range map[string]bool{subjectPerson: true, subjectOrganisation: true, "company": false, "": false} {
		payload := mutateShippedIncomeAttestation(t, func(a map[string]any) { a["subject"] = subject })
		var document any
		if err := json.Unmarshal(payload, &document); err != nil {
			t.Fatal(err)
		}
		if err := schema.Validate(document); (err == nil) != valid {
			t.Errorf("schema on subject %q: %v, want valid %v", subject, err, valid)
		}
	}
	var definition sourceAttestationDefinition
	var document sourceMetadataDocument
	if err := json.Unmarshal(mutateShippedIncomeAttestation(t, func(map[string]any) {}), &document); err != nil {
		t.Fatal(err)
	}
	definition = document.eudiAttestations()[0]
	definition.Subject = "company"
	if err := validateSourceAttestation(definition); err == nil || !strings.Contains(err.Error(), "subject") {
		t.Errorf("an unknown subject passed: %v", err)
	}
}
