package runs

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

// memStore is an in-memory Store that counts its writes and can fail one.
type memStore struct {
	recs    []Record
	failErr error
}

func (m *memStore) Load() ([]Record, error) { return append([]Record(nil), m.recs...), nil }

func (m *memStore) Append(r Record) error {
	if m.failErr != nil {
		err := m.failErr
		m.failErr = nil
		return err
	}
	m.recs = append(m.recs, r)
	return nil
}

var fixedNow = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

func newService(t *testing.T, store Store) *Service {
	t.Helper()
	svc, err := New(store, func() time.Time { return fixedNow })
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func run(id, session string) Record {
	return Record{RunID: id, TraceID: "t-" + id, Flow: "dvtp.consent_decision", Outcome: "allow", DemoSession: session}
}

func mustAppend(t *testing.T, svc *Service, r Record) Record {
	t.Helper()
	stored, _, err := svc.Append(r)
	if err != nil {
		t.Fatalf("append %s: %v", r.RunID, err)
	}
	return stored
}

func runIDs(recs []Record) []string {
	out := make([]string, len(recs))
	for i, r := range recs {
		out[i] = fmt.Sprintf("%s@%d", r.RunID, r.Seq)
	}
	return out
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// A collector that got no answer exports the same span again; the run
// must stay one record and must not use up a seq.
func TestAppendSameRunIDTwiceKeepsOneRecord(t *testing.T) {
	store := &memStore{}
	svc := newService(t, store)

	first, created, err := svc.Append(run("a", ""))
	if err != nil || !created || first.Seq != 1 {
		t.Fatalf("first append = seq %d created %v err %v, want seq 1 created", first.Seq, created, err)
	}
	again := run("a", "")
	again.Outcome = "deny" // a retry is the same run, whatever it says
	second, created, err := svc.Append(again)
	if err != nil || created {
		t.Fatalf("second append created=%v err=%v, want an existing record", created, err)
	}
	if second.Seq != 1 || second.Outcome != "allow" {
		t.Fatalf("second append returned seq %d outcome %q, want the stored seq 1 allow", second.Seq, second.Outcome)
	}
	if next := mustAppend(t, svc, run("b", "")); next.Seq != 2 {
		t.Fatalf("next run got seq %d, want 2: the duplicate used up a seq", next.Seq)
	}
	if len(store.recs) != 2 {
		t.Fatalf("store holds %d records, want 2", len(store.recs))
	}
}

// Last-Event-ID n resumes a stream: exactly this session's records after n,
// in seq order, with the untagged ones.
func TestSubscribeAfterCursorSendsLaterRecordsOfTheSession(t *testing.T) {
	svc := newService(t, &memStore{})
	for _, r := range []Record{run("a1", "A"), run("b1", "B"), run("u1", ""), run("a2", "A"), run("b2", "B"), run("a3", "A")} {
		mustAppend(t, svc, r)
	}
	sub, cancel := svc.Subscribe(Filter{Session: "A"}, 2)
	defer cancel()
	if sub.Reset {
		t.Fatal("cursor 2 of 6 reset the stream")
	}
	want := []string{"u1@3", "a2@4", "a3@6"}
	if got := runIDs(sub.Backlog); !equal(got, want) {
		t.Fatalf("backlog after 2 = %v, want %v", got, want)
	}
}

// A cursor above the last seq means the store was emptied (a recreated
// container): the client must reset before it gets the backlog.
func TestSubscribeBeyondTheLastSeqResets(t *testing.T) {
	svc := newService(t, &memStore{})
	mustAppend(t, svc, run("a", ""))
	mustAppend(t, svc, run("b", ""))

	sub, cancel := svc.Subscribe(Filter{}, 40)
	defer cancel()
	if !sub.Reset {
		t.Fatal("cursor 40 with last seq 2 did not reset")
	}
	if got, want := runIDs(sub.Backlog), []string{"a@1", "b@2"}; !equal(got, want) {
		t.Fatalf("backlog after reset = %v, want %v", got, want)
	}

	fresh, cancel2 := svc.Subscribe(Filter{}, NoCursor)
	defer cancel2()
	if fresh.Reset {
		t.Fatal("a client without a cursor got a reset")
	}
	atEnd, cancel3 := svc.Subscribe(Filter{}, 2)
	defer cancel3()
	if atEnd.Reset || len(atEnd.Backlog) != 0 {
		t.Fatalf("cursor at the last seq: reset %v backlog %v, want neither", atEnd.Reset, runIDs(atEnd.Backlog))
	}
	// Seq 3 was never handed out by this store, so a client that saw it
	// saw an older store: the first cursor past the end already resets.
	justPast, cancel4 := svc.Subscribe(Filter{}, 3)
	defer cancel4()
	if !justPast.Reset {
		t.Fatal("cursor 3 with last seq 2 did not reset")
	}
	if got, want := runIDs(justPast.Backlog), []string{"a@1", "b@2"}; !equal(got, want) {
		t.Fatalf("backlog after reset at cursor 3 = %v, want %v", got, want)
	}
}

func TestBacklogIsTheLastHundredRecords(t *testing.T) {
	svc := newService(t, &memStore{})
	for i := 1; i <= BacklogSize+50; i++ {
		mustAppend(t, svc, run(fmt.Sprintf("r%d", i), ""))
	}
	sub, cancel := svc.Subscribe(Filter{}, NoCursor)
	defer cancel()
	if len(sub.Backlog) != BacklogSize {
		t.Fatalf("backlog holds %d records, want %d", len(sub.Backlog), BacklogSize)
	}
	if first, last := sub.Backlog[0].Seq, sub.Backlog[len(sub.Backlog)-1].Seq; first != 51 || last != 150 {
		t.Fatalf("backlog runs seq %d..%d, want 51..150", first, last)
	}
}

// Session A sees its own runs and the untagged ones, never B's: in the
// backlog and live.
func TestSessionFilterKeepsOwnAndUntaggedRuns(t *testing.T) {
	svc := newService(t, &memStore{})
	mustAppend(t, svc, run("a1", "A"))
	mustAppend(t, svc, run("b1", "B"))
	mustAppend(t, svc, run("u1", ""))

	sub, cancel := svc.Subscribe(Filter{Session: "A"}, NoCursor)
	defer cancel()
	if got, want := runIDs(sub.Backlog), []string{"a1@1", "u1@3"}; !equal(got, want) {
		t.Fatalf("backlog of A = %v, want %v", got, want)
	}

	mustAppend(t, svc, run("b2", "B"))
	mustAppend(t, svc, run("u2", ""))
	mustAppend(t, svc, run("a2", "A"))
	var live []Record
	for len(live) < 2 {
		select {
		case r := <-sub.C:
			live = append(live, r)
		case <-time.After(time.Second):
			t.Fatalf("live runs of A = %v, want two", runIDs(live))
		}
	}
	if got, want := runIDs(live), []string{"u2@5", "a2@6"}; !equal(got, want) {
		t.Fatalf("live runs of A = %v, want %v", got, want)
	}
	select {
	case r := <-sub.C:
		t.Fatalf("A also received %s", r.RunID)
	default:
	}
}

func TestTraceFilterKeepsOnlyThatTrace(t *testing.T) {
	svc := newService(t, &memStore{})
	mustAppend(t, svc, run("a", "A"))
	mustAppend(t, svc, run("b", "B"))
	sub, cancel := svc.Subscribe(Filter{TraceID: "t-b"}, NoCursor)
	defer cancel()
	if got, want := runIDs(sub.Backlog), []string{"b@2"}; !equal(got, want) {
		t.Fatalf("backlog of trace t-b = %v, want %v", got, want)
	}
}

func TestAppendRefusesWhatIsNotARun(t *testing.T) {
	store := &memStore{}
	svc := newService(t, store)
	for name, r := range map[string]Record{
		"no run_id":       {Flow: "eudi.issuance", Outcome: "allow"},
		"unknown flow":    {RunID: "x", Flow: "eudi.attestation", Outcome: "allow"},
		"no flow":         {RunID: "x", Outcome: "allow"},
		"unknown outcome": {RunID: "x", Flow: "eudi.issuance", Outcome: "unknown"},
	} {
		if _, _, err := svc.Append(r); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
	if len(store.recs) != 0 {
		t.Fatalf("store holds %d refused records", len(store.recs))
	}
}

// A record the store could not write is not streamed and does not use up
// its seq.
func TestFailedWriteIsNotARun(t *testing.T) {
	store := &memStore{failErr: errors.New("disk full")}
	svc := newService(t, store)
	sub, cancel := svc.Subscribe(Filter{}, NoCursor)
	defer cancel()
	if _, _, err := svc.Append(run("a", "")); err == nil {
		t.Fatal("append on a failing store succeeded")
	}
	select {
	case r := <-sub.C:
		t.Fatalf("unwritten run %s was streamed", r.RunID)
	default:
	}
	if r := mustAppend(t, svc, run("a", "")); r.Seq != 1 {
		t.Fatalf("after a failed write the run got seq %d, want 1", r.Seq)
	}
}

func TestAppendStampsAMissingFinishTime(t *testing.T) {
	svc := newService(t, &memStore{})
	r := mustAppend(t, svc, run("a", ""))
	if !r.FinishedAt.Equal(fixedNow) {
		t.Fatalf("finished_at = %v, want the service clock %v", r.FinishedAt, fixedNow)
	}
	given := run("b", "")
	given.FinishedAt = fixedNow.Add(-time.Minute)
	if r := mustAppend(t, svc, given); !r.FinishedAt.Equal(given.FinishedAt) {
		t.Fatalf("finished_at = %v, want the given %v", r.FinishedAt, given.FinishedAt)
	}
}

// A subscriber that stops reading is ended, so its client reconnects from
// its cursor instead of silently missing runs; others keep receiving.
func TestSlowSubscriberIsEndedNotSkipped(t *testing.T) {
	svc := newService(t, &memStore{})
	slow, cancelSlow := svc.Subscribe(Filter{}, NoCursor)
	defer cancelSlow()
	for i := 0; i <= subscriberBuffer; i++ {
		mustAppend(t, svc, run(fmt.Sprintf("r%d", i), ""))
	}
	n := 0
	for closed := false; !closed; {
		select {
		case _, ok := <-slow.C:
			if ok {
				n++
			}
			closed = !ok
		case <-time.After(time.Second):
			t.Fatalf("slow subscriber still open after %d runs: it would silently miss the rest", n)
		}
	}
	if n != subscriberBuffer {
		t.Fatalf("slow subscriber got %d runs before its channel closed, want %d", n, subscriberBuffer)
	}
	resumed, cancel := svc.Subscribe(Filter{}, int64(n))
	defer cancel()
	if len(resumed.Backlog) != 1 || resumed.Backlog[0].Seq != int64(n+1) {
		t.Fatalf("resuming from %d gave %v, want the one missed run", n, runIDs(resumed.Backlog))
	}
}

func TestLoadContinuesTheStoredSeq(t *testing.T) {
	store := &memStore{recs: []Record{
		{Seq: 1, RunID: "a", Flow: "asi.verify", Outcome: "allow"},
		{Seq: 2, RunID: "b", Flow: "asi.retrieve", Outcome: "deny"},
	}}
	svc := newService(t, store)
	if r := mustAppend(t, svc, run("c", "")); r.Seq != 3 {
		t.Fatalf("first new run got seq %d, want 3", r.Seq)
	}
	if _, created, _ := svc.Append(run("a", "")); created {
		t.Fatal("a run_id from the store was stored again")
	}
}
