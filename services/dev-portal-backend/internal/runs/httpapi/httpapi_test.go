package httpapi

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gbo-demo/dev-portal-backend/internal/runs"
)

type memStore struct{ recs []runs.Record }

func (m *memStore) Load() ([]runs.Record, error) { return nil, nil }
func (m *memStore) Append(r runs.Record) error   { m.recs = append(m.recs, r); return nil }

func newServer(t *testing.T, heartbeat time.Duration) (*httptest.Server, *runs.Service) {
	t.Helper()
	svc, err := runs.New(&memStore{}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(&Handler{Runs: svc, Heartbeat: heartbeat})
	t.Cleanup(srv.Close)
	return srv, svc
}

func post(t *testing.T, srv *httptest.Server, body string) (int, runs.Record) {
	t.Helper()
	resp, err := http.Post(srv.URL, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var rec runs.Record
	_ = json.NewDecoder(resp.Body).Decode(&rec)
	return resp.StatusCode, rec
}

// sseEvent is one parsed event; a comment line comes back as event ":".
type sseEvent struct{ event, id, data string }

type sseReader struct {
	t  *testing.T
	br *bufio.Reader
}

func openStream(t *testing.T, srv *httptest.Server, query, lastEventID string) *sseReader {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+query, nil)
	if lastEventID != "" {
		req.Header.Set("Last-Event-ID", lastEventID)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content type %q, want text/event-stream", ct)
	}
	return &sseReader{t: t, br: bufio.NewReader(resp.Body)}
}

// next reads the next event or comment, failing after a second.
func (s *sseReader) next() sseEvent {
	s.t.Helper()
	got := make(chan sseEvent, 1)
	go func() {
		var ev sseEvent
		for {
			line, err := s.br.ReadString('\n')
			if err != nil {
				close(got)
				return
			}
			line = strings.TrimRight(line, "\n")
			switch {
			case line == "":
				if ev != (sseEvent{}) {
					got <- ev
					return
				}
			case strings.HasPrefix(line, ":"):
				got <- sseEvent{event: ":", data: strings.TrimSpace(line[1:])}
				return
			case strings.HasPrefix(line, "event: "):
				ev.event = line[len("event: "):]
			case strings.HasPrefix(line, "id: "):
				ev.id = line[len("id: "):]
			case strings.HasPrefix(line, "data: "):
				ev.data = line[len("data: "):]
			}
		}
	}()
	select {
	case ev, ok := <-got:
		if !ok {
			s.t.Fatal("stream ended")
		}
		return ev
	case <-time.After(2 * time.Second):
		s.t.Fatal("no event within 2s")
	}
	return sseEvent{}
}

// until reads events up to and including the comment want, and returns the
// events before it.
func (s *sseReader) until(want string) []sseEvent {
	s.t.Helper()
	var out []sseEvent
	for {
		ev := s.next()
		if ev.event == ":" && ev.data == want {
			return out
		}
		out = append(out, ev)
	}
}

func runIDOf(t *testing.T, ev sseEvent) string {
	t.Helper()
	var rec runs.Record
	if err := json.Unmarshal([]byte(ev.data), &rec); err != nil {
		t.Fatalf("event %q data %q: %v", ev.event, ev.data, err)
	}
	return rec.RunID
}

func TestPostStoresOnceAndRefusesWhatIsNotARun(t *testing.T) {
	srv, _ := newServer(t, time.Hour)

	status, rec := post(t, srv, `{"seq":99,"origin":"span","run_id":"q1","trace_id":"t1","flow":"dvtp.query","outcome":"deny","policy_code":"FIELD_NOT_PERMITTED"}`)
	if status != http.StatusCreated {
		t.Fatalf("first post: status %d, want 201", status)
	}
	if rec.Seq != 1 || rec.Origin != runs.OriginAdapter || rec.PolicyCode != "FIELD_NOT_PERMITTED" {
		t.Fatalf("stored seq %d origin %q policy_code %q; want seq 1 set by the store, origin adapter, the posted code", rec.Seq, rec.Origin, rec.PolicyCode)
	}
	if status, rec = post(t, srv, `{"run_id":"q1","flow":"dvtp.query","outcome":"allow"}`); status != http.StatusOK || rec.Outcome != "deny" {
		t.Fatalf("repeated run_id: status %d outcome %q, want 200 and the stored deny", status, rec.Outcome)
	}
	for _, body := range []string{
		`{"run_id":"q2","flow":"dvtp.history","outcome":"allow"}`,
		`{"run_id":"q2","flow":"dvtp.query","outcome":"unknown"}`,
		`{"flow":"dvtp.query","outcome":"allow"}`,
		`not json`,
	} {
		if status, _ := post(t, srv, body); status != http.StatusBadRequest {
			t.Errorf("post %s: status %d, want 400", body, status)
		}
	}
}

func TestStreamSendsBacklogThenLiveWithSeqAsID(t *testing.T) {
	srv, _ := newServer(t, time.Hour)
	post(t, srv, `{"run_id":"a","flow":"asi.verify","outcome":"allow","demo_session":"A"}`)
	post(t, srv, `{"run_id":"b","flow":"asi.verify","outcome":"allow","demo_session":"B"}`)

	s := openStream(t, srv, "?session=A", "")
	backlog := s.until("open")
	if len(backlog) != 1 || backlog[0].event != "run" || backlog[0].id != "1" || runIDOf(t, backlog[0]) != "a" {
		t.Fatalf("backlog of session A = %+v, want run a with id 1", backlog)
	}

	post(t, srv, `{"run_id":"c","flow":"asi.retrieve","outcome":"deny","demo_session":"B"}`)
	post(t, srv, `{"run_id":"d","flow":"asi.retrieve","outcome":"deny"}`)
	ev := s.next()
	if ev.event != "run" || ev.id != "4" || runIDOf(t, ev) != "d" {
		t.Fatalf("live event = %+v, want untagged run d with id 4 (B's run c filtered out)", ev)
	}
}

func TestLastEventIDResumesAfterIt(t *testing.T) {
	srv, _ := newServer(t, time.Hour)
	for _, id := range []string{"a", "b", "c"} {
		post(t, srv, `{"run_id":"`+id+`","flow":"eudi.issuance","outcome":"allow"}`)
	}
	got := openStream(t, srv, "", "1").until("open")
	if len(got) != 2 || got[0].id != "2" || got[1].id != "3" {
		t.Fatalf("after Last-Event-ID 1 = %+v, want runs 2 and 3", got)
	}
}

// After a recreated container the store starts over at seq 1, while the
// browser still holds its old cursor: it must be told to reset.
func TestUnknownLastEventIDResetsFirst(t *testing.T) {
	srv, _ := newServer(t, time.Hour)
	post(t, srv, `{"run_id":"a","flow":"eudi.issuance","outcome":"allow"}`)
	for _, lastID := range []string{"57", "not-a-seq"} {
		got := openStream(t, srv, "", lastID).until("open")
		if len(got) != 2 || got[0].event != "reset" || got[1].event != "run" || got[1].id != "1" {
			t.Fatalf("Last-Event-ID %s: events %+v, want reset then run 1", lastID, got)
		}
	}
}

// nginx closes a connection that is silent for 60 s; the heartbeat keeps
// an idle stream open.
func TestIdleStreamSendsHeartbeats(t *testing.T) {
	srv, _ := newServer(t, 20*time.Millisecond)
	s := openStream(t, srv, "", "")
	s.until("open")
	if ev := s.next(); ev.event != ":" || ev.data != "heartbeat" {
		t.Fatalf("idle stream sent %+v, want a heartbeat comment", ev)
	}
}
