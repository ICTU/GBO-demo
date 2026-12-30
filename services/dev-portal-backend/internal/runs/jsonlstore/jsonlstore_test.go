package jsonlstore

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gbo-demo/dev-portal-backend/internal/runs"
)

func open(t *testing.T, path string) *runs.Service {
	t.Helper()
	store, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := runs.New(store, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func backlogJSON(t *testing.T, svc *runs.Service) string {
	t.Helper()
	sub, cancel := svc.Subscribe(runs.Filter{}, runs.NoCursor)
	defer cancel()
	b, err := json.Marshal(sub.Backlog)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A restarted backend reads the file back: the stream shows the same runs,
// and new runs continue the seq so a client's cursor stays valid.
func TestReopenedStoreContinuesSeqAndBacklog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "var", "runs.jsonl")
	first := open(t, path)
	finished := time.Date(2026, 12, 15, 10, 0, 0, 180_000_000, time.UTC)
	for _, r := range []runs.Record{
		{RunID: "t1-s1", TraceID: "t1", Flow: "dvtp.consent_decision", Service: "consent-portal-backend", Origin: runs.OriginSpan,
			Outcome: "deny", ReasonCode: "access_denied", DemoSession: "k3", FinishedAt: finished,
			Label: "Toestemming · Hypotheek-BV · bd:ib:2025", Payload: json.RawMessage(`{"scopes":["bd:ib:2025"]}`)},
		{RunID: "q1", TraceID: "t2", Flow: "dvtp.query", Origin: runs.OriginAdapter, Outcome: "allow", FinishedAt: finished,
			Response: json.RawMessage(`{"data":{"inkomen":1}}`)},
	} {
		if _, _, err := first.Append(r); err != nil {
			t.Fatal(err)
		}
	}
	before := backlogJSON(t, first)

	second := open(t, path)
	if after := backlogJSON(t, second); after != before {
		t.Fatalf("backlog after reopen differs:\nbefore %s\nafter  %s", before, after)
	}
	r, created, err := second.Append(runs.Record{RunID: "t3-s1", Flow: "eudi.issuance", Outcome: "allow"})
	if err != nil || !created || r.Seq != 3 {
		t.Fatalf("first run after reopen: seq %d created %v err %v, want seq 3", r.Seq, created, err)
	}
	if _, created, _ := second.Append(runs.Record{RunID: "q1", Flow: "dvtp.query", Outcome: "allow"}); created {
		t.Fatal("a run_id from before the reopen was stored again")
	}
}

// A write cut off by a crash leaves a line without a newline. The next
// record must still be readable after a restart.
func TestCutOffLineDoesNotSwallowTheNextRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runs.jsonl")
	first := open(t, path)
	if _, _, err := first.Append(runs.Record{RunID: "a", Flow: "asi.verify", Outcome: "allow"}); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"seq":2,"run_id":"b","flo`)
	_ = f.Close()

	second := open(t, path)
	if _, _, err := second.Append(runs.Record{RunID: "c", Flow: "asi.retrieve", Outcome: "deny"}); err != nil {
		t.Fatal(err)
	}
	third := open(t, path)
	sub, cancel := third.Subscribe(runs.Filter{}, runs.NoCursor)
	defer cancel()
	var got []string
	for _, r := range sub.Backlog {
		got = append(got, r.RunID)
	}
	if len(got) != 2 || got[0] != "a" || got[1] != "c" {
		t.Fatalf("runs after the cut-off line = %v, want [a c]", got)
	}
}

func TestMissingFileIsAnEmptyStore(t *testing.T) {
	svc := open(t, filepath.Join(t.TempDir(), "runs.jsonl"))
	if got := backlogJSON(t, svc); got != "null" {
		t.Fatalf("backlog of a new store = %s, want none", got)
	}
}
