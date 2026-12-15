package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gbo-demo/dev-portal-backend/internal/runs"
	"gbo-demo/dev-portal-backend/internal/runs/jsonlstore"
)

const (
	decisionTrace = "4bf92f3577b34da6a3ce929d0e0e4736"
	decisionSpan  = "00f067aa0ba902b7"
	childSpan     = "a1b2c3d4e5f60718"
	revokeTrace   = "0af7651916cd43dd8448eb211c80319c"
	revokeSpan    = "b7ad6b7169203331"
	testConsentID = "c0ffee00-1234-4abc-9def-00000000beef"
)

// b64 writes an id as base64, as older collector versions do; the
// collector in docker-compose.yml (0.96.0) writes hex.
func b64(hexID string) string {
	raw, err := hex.DecodeString(hexID)
	if err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// decisionExport is an OTLP-JSON export in the form the collector of
// docker-compose.yml (0.96.0) sends it with encoding json, as captured from
// it: hex ids, int64 values as strings, a string array as arrayValue. It holds the
// server span of a PAR decision, which answers 200 and so says its outcome
// in gbo.run.outcome, a child span without gbo.run.*, and a span with a flow
// nobody defined.
func decisionExport() string {
	return `{"resourceSpans":[{
  "resource":{"attributes":[{"key":"service.name","value":{"stringValue":"consent-portal-backend"}}]},
  "scopeSpans":[{"scope":{"name":"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"},"spans":[
    {"traceId":"` + decisionTrace + `","spanId":"` + decisionSpan + `","name":"POST /portal/requests/{ref}/decision","kind":2,
     "startTimeUnixNano":"1765792800120000000","endTimeUnixNano":"1765792800180000000",
     "attributes":[
       {"key":"http.request.method","value":{"stringValue":"POST"}},
       {"key":"http.response.status_code","value":{"intValue":"200"}},
       {"key":"gbo.demo.session","value":{"stringValue":"k3"}},
       {"key":"gbo.run.flow","value":{"stringValue":"dvtp.consent_decision"}},
       {"key":"gbo.run.outcome","value":{"stringValue":"deny"}},
       {"key":"gbo.run.reason_code","value":{"stringValue":"access_denied"}},
       {"key":"gbo.consent.client_name","value":{"stringValue":"Hypotheek-BV"}},
       {"key":"gbo.consent.scopes","value":{"arrayValue":{"values":[{"stringValue":"bd:ib:2025"},{"stringValue":"bd:ib:2024"}]}}}
     ],"status":{}},
    {"traceId":"` + decisionTrace + `","spanId":"` + childSpan + `","parentSpanId":"` + decisionSpan + `","name":"portal.decide","kind":1,
     "startTimeUnixNano":"1765792800130000000","endTimeUnixNano":"1765792800170000000",
     "attributes":[{"key":"gbo.demo.session","value":{"stringValue":"k3"}}],"status":{}},
    {"traceId":"` + decisionTrace + `","spanId":"1111111111111111","name":"POST /elsewhere","kind":2,
     "startTimeUnixNano":"1765792800130000000","endTimeUnixNano":"1765792800170000000",
     "attributes":[
       {"key":"http.response.status_code","value":{"intValue":"200"}},
       {"key":"gbo.run.flow","value":{"stringValue":"dvtp.consent_history"}}
     ],"status":{}}
  ]}]
}]}`
}

// revokeExport is the server span of a revocation by the citizen, with
// base64 ids. otelhttp puts the consent id in url.path; the run record must
// not take it over.
func revokeExport() string {
	return `{"resourceSpans":[{
  "resource":{"attributes":[{"key":"service.name","value":{"stringValue":"consent-portal-backend"}}]},
  "scopeSpans":[{"spans":[
    {"traceId":"` + b64(revokeTrace) + `","spanId":"` + b64(revokeSpan) + `","name":"DELETE /portal/consents/{id}","kind":2,
     "startTimeUnixNano":"1765792900000000000","endTimeUnixNano":"1765792900050000000",
     "attributes":[
       {"key":"http.request.method","value":{"stringValue":"DELETE"}},
       {"key":"url.path","value":{"stringValue":"/portal/consents/` + testConsentID + `"}},
       {"key":"http.target","value":{"stringValue":"/portal/consents/` + testConsentID + `"}},
       {"key":"http.route","value":{"stringValue":"/portal/consents/` + testConsentID + `"}},
       {"key":"http.response.status_code","value":{"intValue":"200"}},
       {"key":"gbo.run.flow","value":{"stringValue":"dvtp.consent_revocation"}}
     ],"status":{}}
  ]}]
}]}`
}

func newRunsServer(t *testing.T) (*httptest.Server, *runs.Service) {
	t.Helper()
	store, err := jsonlstore.New(filepath.Join(t.TempDir(), "runs.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	svc, err := runs.New(store, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(newMux(config{}, newTraceHub(time.Minute), nil, svc))
	t.Cleanup(srv.Close)
	return srv, svc
}

func exportTraces(t *testing.T, srv *httptest.Server, body string) {
	t.Helper()
	resp, err := http.Post(srv.URL+"/v1/traces", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/v1/traces: status %d", resp.StatusCode)
	}
}

func allRuns(t *testing.T, svc *runs.Service) []runs.Record {
	t.Helper()
	sub, cancel := svc.Subscribe(runs.Filter{}, runs.NoCursor)
	defer cancel()
	return sub.Backlog
}

// The collector's export becomes exactly one run: the span that carries
// gbo.run.flow, read from the real wire form. Its explicit gbo.run.outcome
// (deny) wins over the status (200). A span without a flow is no run, a span
// with an unknown flow is refused, and the collector's retry of the same
// export adds nothing.
func TestSpanWithRunFlowBecomesARecord(t *testing.T) {
	srv, svc := newRunsServer(t)
	exportTraces(t, srv, decisionExport())
	exportTraces(t, srv, decisionExport()) // collector retry

	got := allRuns(t, svc)
	if len(got) != 1 {
		t.Fatalf("got %d runs, want 1: %+v", len(got), got)
	}
	want := runs.Record{
		Seq:         1,
		RunID:       decisionTrace + "-" + decisionSpan,
		TraceID:     decisionTrace,
		Flow:        "dvtp.consent_decision",
		Service:     "consent-portal-backend",
		Origin:      runs.OriginSpan,
		Outcome:     "deny",
		ReasonCode:  "access_denied",
		DemoSession: "k3",
		StartedAt:   time.Date(2025, 12, 15, 10, 0, 0, 120_000_000, time.UTC),
		FinishedAt:  time.Date(2025, 12, 15, 10, 0, 0, 180_000_000, time.UTC),
		Label:       "Toestemming · Hypotheek-BV · bd:ib:2025, bd:ib:2024",
		Payload:     json.RawMessage(`{"client_name":"Hypotheek-BV","scopes":["bd:ib:2025","bd:ib:2024"]}`),
	}
	gotJSON, _ := json.Marshal(got[0])
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("run record\n got  %s\n want %s", gotJSON, wantJSON)
	}
}

// producersExport holds one server span of each other producer, with the
// attribute names as those services set them: an ASI retrieve
// (asi-provider), an EUDI issuance without data (eudi-adapter) and a consent
// issuance (consent-portal-backend). None sets gbo.run.outcome: the outcome
// is the status otelhttp recorded.
func producersExport() string {
	return `{"resourceSpans":[
 {"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"asi-provider"}}]},
  "scopeSpans":[{"spans":[
    {"traceId":"` + asiTrace + `","spanId":"` + asiSpan + `","name":"POST /retrieve","kind":2,
     "startTimeUnixNano":"1765793000000000000","endTimeUnixNano":"1765793000040000000",
     "attributes":[
       {"key":"http.response.status_code","value":{"intValue":"200"}},
       {"key":"gbo.run.flow","value":{"stringValue":"asi.retrieve"}},
       {"key":"gbo.fsc.transaction_id","value":{"stringValue":"0198c0de-7a11-7000-8000-00000000a51a"}},
       {"key":"gbo.asi.data_service","value":{"stringValue":"rdw-kentekens"}}
     ],"status":{}}]}]},
 {"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"eudi-adapter"}}]},
  "scopeSpans":[{"spans":[
    {"traceId":"` + eudiTrace + `","spanId":"` + eudiRunSpan + `","name":"POST /source-attestation","kind":2,
     "startTimeUnixNano":"1765793100000000000","endTimeUnixNano":"1765793100070000000",
     "attributes":[
       {"key":"gbo.demo.session","value":{"stringValue":"k7"}},
       {"key":"http.response.status_code","value":{"intValue":"404"}},
       {"key":"gbo.run.flow","value":{"stringValue":"eudi.issuance"}},
       {"key":"gbo.run.reason_code","value":{"stringValue":"no_data"}},
       {"key":"dpl.gbo.sourceId","value":{"stringValue":"brp"}},
       {"key":"dpl.gbo.typeId","value":{"stringValue":"pid"}}
     ],"status":{}}]}]},
 {"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"consent-portal-backend"}}]},
  "scopeSpans":[{"spans":[
    {"traceId":"` + issueTrace + `","spanId":"` + issueSpan + `","name":"POST /consents","kind":2,
     "startTimeUnixNano":"1765793200000000000","endTimeUnixNano":"1765793200030000000",
     "attributes":[
       {"key":"http.response.status_code","value":{"intValue":"200"}},
       {"key":"gbo.run.flow","value":{"stringValue":"dvtp.consent_issuance"}},
       {"key":"gbo.consent.consumer_oin","value":{"stringValue":"99999999900000000300"}},
       {"key":"gbo.consent.scopes","value":{"arrayValue":{"values":[{"stringValue":"bd:ib:2025"}]}}}
     ],"status":{}}]}]}
]}`
}

const (
	asiTrace    = "5c1f0a9e3b7d4e2f8a6b0c4d2e1f3a5b"
	asiSpan     = "c3d2e1f0a9b8c7d6"
	eudiTrace   = "6d2e1b0f4c8e5f3a9b7c1d5e3f2a4b6c"
	eudiRunSpan = "d4e3f2a1b0c9d8e7"
	issueTrace  = "7e3f2c1a5d9f6a4b0c8d2e6f4a3b5c7d"
	issueSpan   = "e5f4a3b2c1d0e9f8"
)

// Each producer's own attributes reach the run record under the names that
// producer sets: the FSC transaction id and data service of ASI, the source
// and type of EUDI, the consumer OIN of a consent issuance. The developer
// portal reads the transaction id from the record, so a misspelled name in
// runFromSpan would break it without an error anywhere.
func TestProducerAttributesReachTheRecord(t *testing.T) {
	srv, svc := newRunsServer(t)
	exportTraces(t, srv, producersExport())

	want := []runs.Record{{
		Seq:              1,
		RunID:            asiTrace + "-" + asiSpan,
		TraceID:          asiTrace,
		Flow:             "asi.retrieve",
		Service:          "asi-provider",
		Origin:           runs.OriginSpan,
		Outcome:          "allow",
		FscTransactionID: "0198c0de-7a11-7000-8000-00000000a51a",
		StartedAt:        time.Date(2025, 12, 15, 10, 3, 20, 0, time.UTC),
		FinishedAt:       time.Date(2025, 12, 15, 10, 3, 20, 40_000_000, time.UTC),
		Label:            "ASI retrieve · rdw-kentekens",
		Payload:          json.RawMessage(`{"data_service":"rdw-kentekens"}`),
	}, {
		Seq:         2,
		RunID:       eudiTrace + "-" + eudiRunSpan,
		TraceID:     eudiTrace,
		Flow:        "eudi.issuance",
		Service:     "eudi-adapter",
		Origin:      runs.OriginSpan,
		Outcome:     "deny",
		ReasonCode:  "no_data",
		DemoSession: "k7",
		StartedAt:   time.Date(2025, 12, 15, 10, 5, 0, 0, time.UTC),
		FinishedAt:  time.Date(2025, 12, 15, 10, 5, 0, 70_000_000, time.UTC),
		Label:       "EUDI-uitgifte · brp/pid",
		Payload:     json.RawMessage(`{"source_id":"brp","type_id":"pid"}`),
	}, {
		Seq:        3,
		RunID:      issueTrace + "-" + issueSpan,
		TraceID:    issueTrace,
		Flow:       "dvtp.consent_issuance",
		Service:    "consent-portal-backend",
		Origin:     runs.OriginSpan,
		Outcome:    "allow",
		StartedAt:  time.Date(2025, 12, 15, 10, 6, 40, 0, time.UTC),
		FinishedAt: time.Date(2025, 12, 15, 10, 6, 40, 30_000_000, time.UTC),
		Label:      "Uitgifte toestemming · bd:ib:2025",
		Payload:    json.RawMessage(`{"consumer_oin":"99999999900000000300","scopes":["bd:ib:2025"]}`),
	}}

	got := allRuns(t, svc)
	if len(got) != len(want) {
		t.Fatalf("got %d runs, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		gotJSON, _ := json.Marshal(got[i])
		wantJSON, _ := json.Marshal(want[i])
		if string(gotJSON) != string(wantJSON) {
			t.Errorf("run %d\n got  %s\n want %s", i+1, gotJSON, wantJSON)
		}
	}
}

// statusSpan is a server span of an EUDI issuance as the collector sends
// it: status as an intValue string, and outcome only when the producer set
// one. An empty status or outcome leaves the attribute out.
func statusSpan(t *testing.T, status, outcome string) otlpSpan {
	t.Helper()
	attrs := `{"key":"gbo.run.flow","value":{"stringValue":"eudi.issuance"}}`
	if status != "" {
		attrs += `,{"key":"http.response.status_code","value":{"intValue":"` + status + `"}}`
	}
	if outcome != "" {
		attrs += `,{"key":"gbo.run.outcome","value":{"stringValue":"` + outcome + `"}}`
	}
	var sp otlpSpan
	if err := json.Unmarshal([]byte(`{"traceId":"`+eudiTrace+`","spanId":"`+eudiRunSpan+`","attributes":[`+attrs+`]}`), &sp); err != nil {
		t.Fatal(err)
	}
	return sp
}

// The outcome of a run is its HTTP status, on the line OTel draws for a
// server span: below 400 allow, 4xx deny (a malformed request included),
// 5xx error. gbo.run.outcome, set only where the status cannot tell (the
// PAR decision answers 200), overrides it. Without either the outcome is
// unknown, so the store refuses the record instead of guessing.
func TestRunOutcomeFollowsTheStatusUnlessSet(t *testing.T) {
	cases := []struct {
		status, outcome, want string
	}{
		{"200", "", "allow"},
		{"201", "", "allow"},
		{"302", "", "allow"},
		{"400", "", "deny"},
		{"401", "", "deny"},
		{"404", "", "deny"},
		{"409", "", "deny"},
		{"410", "", "deny"},
		{"499", "", "deny"},
		{"500", "", "error"},
		{"502", "", "error"},
		{"503", "", "error"},
		{"200", "deny", "deny"},
		{"200", "error", "error"},
		{"", "", ""},
	}
	for _, c := range cases {
		rec, ok := runFromSpan("eudi-adapter", eudiTrace, eudiRunSpan, statusSpan(t, c.status, c.outcome))
		if !ok {
			t.Fatalf("status %q outcome %q: no record for a span with a flow", c.status, c.outcome)
		}
		if rec.Outcome != c.want {
			t.Errorf("status %q outcome %q: outcome %q, want %q", c.status, c.outcome, rec.Outcome, c.want)
		}
	}
}

// Only gbo.run.flow makes a span a run: a span with an outcome or a reason
// but no flow (a discovery request whose error writer named a reason) is
// none.
func TestSpanWithoutRunFlowIsNoRun(t *testing.T) {
	var sp otlpSpan
	if err := json.Unmarshal([]byte(`{"traceId":"`+asiTrace+`","spanId":"`+asiSpan+`","attributes":[
		{"key":"http.response.status_code","value":{"intValue":"500"}},
		{"key":"gbo.run.outcome","value":{"stringValue":"error"}},
		{"key":"gbo.run.reason_code","value":{"stringValue":"internal"}}]}`), &sp); err != nil {
		t.Fatal(err)
	}
	if rec, ok := runFromSpan("asi-provider", asiTrace, asiSpan, sp); ok {
		t.Fatalf("span without gbo.run.flow became run %+v", rec)
	}
}

func TestRunLabelWithoutDetailsShowsTheReason(t *testing.T) {
	cases := []struct {
		flow, reason string
		payload      map[string]any
		want         string
	}{
		{"dvtp.consent_decision", "REQUEST_URI_EXPIRED", map[string]any{}, "Toestemming · REQUEST_URI_EXPIRED"},
		{"dvtp.consent_decision", "access_denied", map[string]any{"client_name": "Hypotheek-BV"}, "Toestemming · Hypotheek-BV"},
		{"eudi.issuance", "no_data", map[string]any{"source_id": "brp", "type_id": "pid"}, "EUDI-uitgifte · brp/pid"},
		{"asi.retrieve", "", map[string]any{"data_service": "rdw-kentekens"}, "ASI retrieve · rdw-kentekens"},
	}
	for _, c := range cases {
		if got := runLabel(c.flow, c.reason, c.payload); got != c.want {
			t.Errorf("runLabel(%s, %s, %v) = %q, want %q", c.flow, c.reason, c.payload, got, c.want)
		}
	}
}

// On a revocation url.path holds the consent id, which identifies the
// citizen in the consumer's logbook. The run record must not carry it.
func TestRevocationRunHoldsNoConsentID(t *testing.T) {
	srv, svc := newRunsServer(t)
	exportTraces(t, srv, revokeExport())
	got := allRuns(t, svc)
	if len(got) != 1 || got[0].Flow != "dvtp.consent_revocation" {
		t.Fatalf("got runs %+v, want the revocation", got)
	}
	b, _ := json.Marshal(got[0])
	if strings.Contains(string(b), testConsentID) {
		t.Fatalf("run record holds the consent id: %s", b)
	}
}

type sseLine struct{ event, data string }

// readSSE sends the events of r on a channel until the stream ends.
func readSSE(r *bufio.Reader) <-chan sseLine {
	out := make(chan sseLine, 16)
	go func() {
		defer close(out)
		var ev sseLine
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\n")
			switch {
			case line == "" && ev.event != "":
				out <- ev
				ev = sseLine{}
			case strings.HasPrefix(line, "event: "):
				ev.event = line[len("event: "):]
			case strings.HasPrefix(line, "data: "):
				ev.data = line[len("data: "):]
			}
		}
	}()
	return out
}

func openEvents(t *testing.T, srv *httptest.Server, traceID string) <-chan sseLine {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/events?trace_id="+traceID, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return readSSE(bufio.NewReader(resp.Body))
}

// waitRun reads events until a run, and returns it with the spans before it.
func waitRun(t *testing.T, events <-chan sseLine) (runs.Record, int) {
	t.Helper()
	spans := 0
	for {
		select {
		case ev, ok := <-events:
			if !ok {
				t.Fatal("/events ended without a run")
			}
			switch ev.event {
			case "span":
				spans++
			case "run":
				var rec runs.Record
				if err := json.Unmarshal([]byte(ev.data), &rec); err != nil {
					t.Fatal(err)
				}
				return rec, spans
			}
		case <-time.After(2 * time.Second):
			t.Fatal("no run event within 2s")
		}
	}
}

// The portal may open /events before the record exists (it follows its own
// run) or after (it picked a run from the list). Both must get it, and only
// the run of their own trace.
func TestEventsSendsTheRunOfItsTrace(t *testing.T) {
	srv, _ := newRunsServer(t)
	before := openEvents(t, srv, decisionTrace)

	exportTraces(t, srv, revokeExport()) // another trace's run first
	exportTraces(t, srv, decisionExport())

	rec, _ := waitRun(t, before)
	if rec.TraceID != decisionTrace || rec.Outcome != "deny" {
		t.Fatalf("/events opened before got run %+v, want the decision of its trace", rec)
	}

	after := openEvents(t, srv, decisionTrace)
	rec, spans := waitRun(t, after)
	if rec.TraceID != decisionTrace {
		t.Fatalf("/events opened after got run of trace %s, want %s", rec.TraceID, decisionTrace)
	}
	if spans != 3 {
		t.Fatalf("/events opened after sent %d spans before the run, want the 3 of the trace", spans)
	}
}

// A collector retry delivers spans again; the live strip shows each once.
func TestRetriedSpansReachTheStripOnce(t *testing.T) {
	srv := httptest.NewServer(newMux(config{}, newTraceHub(time.Minute), nil, nil))
	t.Cleanup(srv.Close)
	exportTraces(t, srv, decisionExport())
	exportTraces(t, srv, decisionExport())

	events := openEvents(t, srv, decisionTrace)
	spans := 0
	for {
		select {
		case ev := <-events:
			if ev.event == "span" {
				spans++
			}
			continue
		case <-time.After(200 * time.Millisecond):
		}
		break
	}
	if spans != 3 {
		t.Fatalf("/events sent %d spans after a retried export, want 3", spans)
	}
}

func TestWithoutARunStoreThereIsNoRunsEndpoint(t *testing.T) {
	srv := httptest.NewServer(newMux(config{}, newTraceHub(time.Minute), nil, nil))
	t.Cleanup(srv.Close)
	exportTraces(t, srv, decisionExport())
	resp, err := http.Get(srv.URL + "/runs")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /runs without a store: %d, want 404", resp.StatusCode)
	}
}
