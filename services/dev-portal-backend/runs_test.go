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
// server span of a PAR decision with the gbo.run.* attributes, a child span
// without them, and a span with a flow nobody defined.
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
       {"key":"gbo.run.flow","value":{"stringValue":"dvtp.consent_history"}},
       {"key":"gbo.run.outcome","value":{"stringValue":"allow"}}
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
       {"key":"gbo.run.flow","value":{"stringValue":"dvtp.consent_revocation"}},
       {"key":"gbo.run.outcome","value":{"stringValue":"allow"}}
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
// gbo.run.outcome, read from the real wire form. A span without it is no
// run, a span with an unknown flow is refused, and the collector's retry of
// the same export adds nothing.
func TestSpanWithRunOutcomeBecomesARecord(t *testing.T) {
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
