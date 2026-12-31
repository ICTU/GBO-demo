package main

import (
	"bytes"
	"consent-register/uses"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	ldv "gbo-demo/ldv-client"
	"gbo-demo/ldv-client/ldvtest"
)

// The portal-scoped reference this register works with. It is a pseudonym,
// derived by the portal; the register never sees the BSN behind it.
const testSubjectRef = "EP-3f9a1c77b2"

// What the portal hands over for the token: the citizen as one source may
// read them. The register does not look inside the value.
const testEncryptedValue = "dmFsdWUtdm9vci1kZS1icm9u"

var testEncryptedSubject = map[string]any{
	"99999999900000000200": map[string]any{
		"identity":  map[string]any{"key_set_version": 20260101, "value": testEncryptedValue},
		"pseudonym": map[string]any{"key_set_version": 20260101, "value": testEncryptedValue},
	},
}

// registerUnderTest returns the register's URL plus the pieces a test needs to
// drain the outbox: records are committed with the mutation and delivered
// afterwards, so a test asserts on both halves rather than on a single write.
func registerUnderTest(t *testing.T, logbook *ldvtest.Logbook) (string, ConsentStore, *registerLogbook) {
	t.Helper()
	issuer, err := NewConsentIssuer(config{SigningKeyID: "test-key", TokenIssuer: "test-issuer", TokenAudience: "test-audience"})
	if err != nil {
		t.Fatalf("consent issuer: %v", err)
	}
	store := NewStore()
	client := newRegisterLogbook(logbook.Client(t, "consent-register"))
	server := httptest.NewServer(newMux(store, issuer, client, uses.Service{}))
	t.Cleanup(server.Close)
	return server.URL, store, client
}

// statusUnderTest serves the status listener over the same store and
// logbook as the register the test already runs.
func statusUnderTest(t *testing.T, store ConsentStore, client *registerLogbook) string {
	t.Helper()
	server := httptest.NewServer(newStatusMux(store, client))
	t.Cleanup(server.Close)
	return server.URL
}

// testPDPPeer is the FSC peer the status lookups in these tests come from.
const testPDPPeer = "99999999900000000500"

// fscAuthorization is the Fsc-Authorization header an Inway forwards: a
// token for the connecting peer. Only its payload is read on this side.
func fscAuthorization(t *testing.T, peer string) string {
	t.Helper()
	payload, err := json.Marshal(map[string]any{"sub": peer, "iss": "99999999900000000100"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return "Bearer header." + base64.RawURLEncoding.EncodeToString(payload) + ".signature"
}

// getStatus asks the status listener, as the given peer when it is not empty.
func getStatus(t *testing.T, statusURL, consentID, peer string) *http.Response {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, statusURL+"/consents/"+consentID+"/status", nil)
	if err != nil {
		t.Fatalf("build status request: %v", err)
	}
	if peer != "" {
		request.Header.Set("Fsc-Authorization", fscAuthorization(t, peer))
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	t.Cleanup(func() { _ = response.Body.Close() })
	return response
}

// drain delivers everything the outbox holds, so the fake logbook sees it.
func drain(t *testing.T, client *registerLogbook, store ConsentStore) {
	t.Helper()
	if err := client.deliverOutbox(t.Context(), store); err != nil {
		t.Fatalf("deliver outbox: %v", err)
	}
}

func allGBOActivities() []string {
	return []string{
		consentGrantActivity, consentRevokeActivity,
		consentStatusActivity, consentListActivity, "gbo-overig@v1",
	}
}

func grant(t *testing.T, url string) string {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"encrypted_subject":  testEncryptedSubject,
		"subject_ref":        testSubjectRef,
		"dienstverlener_oin": "99999999900000001400",
		"scopes":             []string{"bd:ib:2025"},
		"use_case":           "hypotheek",
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	response, err := http.Post(url+"/consents", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("post consent: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d", response.StatusCode)
	}
	var created struct {
		ConsentID string `json:"consent_id"`
	}
	if err := json.NewDecoder(response.Body).Decode(&created); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return created.ConsentID
}

// Recording a consent is a Dataverwerking of the voorziening, named by the
// portal-scoped reference the register stores — never an encrypted value,
// which exists here only inside the signed token.
func TestGrantingAConsentIsLogged(t *testing.T) {
	logbook := ldvtest.New(t, allGBOActivities()...)
	url, store, client := registerUnderTest(t, logbook)

	consentID := grant(t, url)

	drain(t, client, store)
	records := logbook.Written()
	if len(records) != 1 {
		t.Fatalf("wrote %d records, want 1: %+v", len(records), records)
	}
	record := records[0]
	if record.Name != "dataverwerking.toestemming-verlenen" {
		t.Errorf("name = %q", record.Name)
	}
	if got := record.Attributes[ldv.AttrProcessingActivityID]; got != consentGrantActivity {
		t.Errorf("processing_activity_id = %v, want %s", got, consentGrantActivity)
	}
	if got := record.Attributes[ldv.AttrDataSubjectID]; got != testSubjectRef {
		t.Errorf("data_subject_id = %v, want the portal-scoped reference", got)
	}
	if got := record.Attributes[ldv.AttrDataSubjectIDType]; got != ldvSubjectTypePortalSubject {
		t.Errorf("data_subject_id_type = %v, want %s", got, ldvSubjectTypePortalSubject)
	}
	if got := record.Attributes["dpl.gbo.consentId"]; got != consentID {
		t.Errorf("dpl.gbo.consentId = %v, want %s", got, consentID)
	}
	// The encrypted value is for the party it names, not an identifier this
	// register may write down.
	encoded, _ := json.Marshal(record)
	if strings.Contains(string(encoded), testEncryptedValue) {
		t.Errorf("the encrypted subject leaked into the record: %s", encoded)
	}
}

// The status check is what makes a revocation take effect, so it is a
// processing in its own right rather than a read-only lookup.
func TestStatusAndRevocationAreLogged(t *testing.T) {
	logbook := ldvtest.New(t, allGBOActivities()...)
	url, store, client := registerUnderTest(t, logbook)
	consentID := grant(t, url)
	statusURL := statusUnderTest(t, store, client)

	checkStatus := func(want string) {
		t.Helper()
		response := getStatus(t, statusURL, consentID, testPDPPeer)
		var body map[string]string
		if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
			t.Fatalf("decode status: %v", err)
		}
		if response.StatusCode != http.StatusOK || body["consent_id"] != consentID || body["status"] != want {
			t.Fatalf("status endpoint = %d %v, want 200 for %s with %s", response.StatusCode, body, consentID, want)
		}
	}
	checkStatus("ACTIVE")
	if status, body := revoke(t, url, consentID); status != http.StatusOK {
		t.Fatalf("revoke = %d %v", status, body)
	}
	checkStatus("REVOKED")

	// Deliver both lookups after revocation. Each must still carry the
	// answer the register gave at the time of that lookup.
	drain(t, client, store)
	records := logbook.Written()
	statuses := ldvtest.ByName(records, "dataverwerking.toestemming-status")
	if len(statuses) != 2 {
		t.Fatalf("expected two status records, got %+v", records)
	}
	for i, want := range []string{"active", "revoked"} {
		record := statuses[i]
		if record.Status != ldv.StatusOK {
			t.Errorf("%s lookup: operation status = %q, want OK", want, record.Status)
		}
		if got := record.Attributes["dpl.gbo.consentStatus"]; got != want {
			t.Errorf("lookup %d: dpl.gbo.consentStatus = %v, want %q", i, got, want)
		}
		if got := record.Attributes["dpl.gbo.consentId"]; got != consentID {
			t.Errorf("dpl.gbo.consentId = %v, want %s", got, consentID)
		}
		// The processor is the peer that asked, as the Inway vouched for it.
		if got, want := record.Attributes[ldv.AttrForeignOperationProcessor], ldv.DefaultPeerURIBase+"/"+testPDPPeer; got != want {
			t.Errorf("processor = %v, want %s", got, want)
		}
	}
	revocations := ldvtest.ByName(records, "dataverwerking.toestemming-intrekken")
	if len(revocations) != 1 {
		t.Fatalf("expected one revocation record, got %+v", records)
	}
	if got := revocations[0].Attributes[ldv.AttrProcessingActivityID]; got != consentRevokeActivity {
		t.Errorf("processing_activity_id = %v, want %s", got, consentRevokeActivity)
	}
	// The consent's new status follows from the verwerkingsactiviteit
	// (gbo-toestemming-intrekken), so it is not repeated as an attribute.
	if got := revocations[0].Attributes["dpl.gbo.consentId"]; got == nil {
		t.Errorf("the revocation record should name the consent: %#v", revocations[0].Attributes)
	}
	// Every record of one citizen's consent names the same Betrokkene.
	for _, record := range records {
		if got := record.Attributes[ldv.AttrDataSubjectID]; got != testSubjectRef {
			t.Errorf("record %q names %v", record.Name, got)
		}
	}
}

// Citizen inzage is a processing too.
func TestListingACitizensConsentsIsLogged(t *testing.T) {
	logbook := ldvtest.New(t, allGBOActivities()...)
	url, store, client := registerUnderTest(t, logbook)
	grant(t, url)

	response, err := http.Get(url + "/consents?subject_ref=" + testSubjectRef)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	_ = response.Body.Close()

	drain(t, client, store)
	listings := ldvtest.ByName(logbook.Written(), "dataverwerking.toestemming-inzage")
	if len(listings) != 1 {
		t.Fatalf("expected one inzage record, got %+v", logbook.Written())
	}
	if got := listings[0].Attributes["dpl.gbo.consentCount"]; got != float64(1) {
		t.Errorf("dpl.gbo.consentCount = %v, want 1", got)
	}
}

// An unscoped listing would read every citizen's consents — a Dataverwerking
// about all of them at once, which cannot be logged against a single
// Betrokkene. Rather than log it wrongly or not at all, the route refuses it.
func TestAnUnscopedListingIsRefused(t *testing.T) {
	logbook := ldvtest.New(t, allGBOActivities()...)
	url, _, _ := registerUnderTest(t, logbook)
	grant(t, url)

	before := len(logbook.Written())
	response, err := http.Get(url + "/consents")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", response.StatusCode)
	}
	if got := len(logbook.Written()); got != before {
		t.Fatalf("a refused listing wrote %d records", got-before)
	}
}

// The outbox is what makes the mutation and its record atomic, so a logbook
// that is down no longer fails the citizen's action — and no longer loses the
// record either. Both halves are asserted, because either alone would be the
// bug this replaced.
func TestAConsentSurvivesALogbookOutageAndIsLoggedAfterwards(t *testing.T) {
	logbook := ldvtest.New(t, allGBOActivities()...)
	url, store, client := registerUnderTest(t, logbook)
	logbook.RefuseEverything()

	consentID := grant(t, url)
	if consentID == "" {
		t.Fatal("the consent should be created even though the logbook is refusing")
	}

	// Nothing reached the logbook, and delivery reports that.
	if err := client.deliverOutbox(t.Context(), store); err == nil {
		t.Fatal("delivery should fail while the logbook refuses")
	}
	if len(logbook.Written()) != 0 {
		t.Fatalf("logbook accepted %d records while refusing", len(logbook.Written()))
	}
	// But the record is not lost: it is in the outbox, committed with the
	// consent it describes.
	pending, err := store.PendingRecords(t.Context(), 10)
	if err != nil {
		t.Fatalf("pending: %v", err)
	}
	if len(pending) != 1 {
		t.Fatalf("outbox holds %d records, want the consent's own", len(pending))
	}
}

// The transactional guarantee, from the other side: a store that refuses the
// write leaves neither a consent nor a record.
func TestAFailedStoreLeavesNeitherConsentNorRecord(t *testing.T) {
	logbook := ldvtest.New(t, allGBOActivities()...)
	issuer, err := NewConsentIssuer(config{SigningKeyID: "test-key", TokenIssuer: "test-issuer", TokenAudience: "test-audience"})
	if err != nil {
		t.Fatalf("consent issuer: %v", err)
	}
	store := &failingStore{Store: NewStore()}
	client := newRegisterLogbook(logbook.Client(t, "consent-register"))
	server := httptest.NewServer(newMux(store, issuer, client, uses.Service{}))
	defer server.Close()

	body, err := json.Marshal(map[string]any{
		"encrypted_subject": testEncryptedSubject, "subject_ref": testSubjectRef,
		"dienstverlener_oin": "99999999900000001400", "scopes": []string{"bd:ib:2025"},
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	response, err := http.Post(server.URL+"/consents", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", response.StatusCode)
	}
	pending, err := store.PendingRecords(t.Context(), 10)
	if err != nil {
		t.Fatalf("pending: %v", err)
	}
	if len(pending) != 0 {
		t.Fatalf("outbox holds %d records for a consent that was never stored", len(pending))
	}
}

// failingStore refuses to create, so the atomicity can be tested from the
// failing side.
type failingStore struct {
	*Store
}

func (f *failingStore) Create(context.Context, *Consent, []byte) error {
	return errors.New("storage is down")
}

// A status query for a consent that does not exist touched nobody's data.
func TestAMissingConsentLogsNothing(t *testing.T) {
	logbook := ldvtest.New(t, allGBOActivities()...)
	_, store, client := registerUnderTest(t, logbook)

	response := getStatus(t, statusUnderTest(t, store, client), "c-does-not-exist", testPDPPeer)
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", response.StatusCode)
	}
	drain(t, client, store)
	if records := logbook.Written(); len(records) != 0 {
		t.Fatalf("wrote %d records for a consent that does not exist: %+v", len(records), records)
	}
}
