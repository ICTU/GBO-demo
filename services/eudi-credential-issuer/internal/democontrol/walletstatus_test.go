package democontrol_test

// The demo override of the wallet provider's status, #740: cases V23 to
// V27. That the issuer uses the override at issuance and in the round
// alike follows from it being the issuer's one WalletStatus; the issuance
// tests cover both uses.

import (
	"context"
	"log/slog"
	"net/http"
	"strconv"
	"testing"
	"time"

	"gbo-demo/eudi-credential-issuer/internal/democontrol"
	"gbo-demo/eudi-credential-issuer/internal/issuance"
	"gbo-demo/oid4vc-kit/statuslist"
	"gbo-demo/oid4vc-kit/x5c"
)

// listStatus is the status the wallet provider's lists give.
type listStatus map[statuslist.Reference]bool

func (l listStatus) Revoked(_ context.Context, ref statuslist.Reference, _ []x5c.Anchors) (bool, error) {
	return l[ref], nil
}

var (
	wia = issuance.StatusRef{URI: "https://wallet-provider.test/wia", Index: 1}
	ka1 = issuance.StatusRef{URI: "https://wallet-provider.test/ka", Index: 2}
	ka2 = issuance.StatusRef{URI: "https://wallet-provider.test/ka", Index: 3}
)

func ref(r issuance.StatusRef) statuslist.Reference {
	return statuslist.Reference{URI: r.URI, Index: r.Index}
}

type walletStatusEnv struct {
	overrides *democontrol.WalletStatusOverrides
	handler   http.Handler
	rounds    int
}

func newWalletStatusEnv(t *testing.T, lists listStatus) *walletStatusEnv {
	t.Helper()
	store := &democontrol.MemoryEvents{}
	log := democontrol.NewEventLog(store, time.Now, slog.Default())
	ctx := context.Background()
	now := time.Now()
	log.Record(ctx, issuance.Event{At: now, Kind: issuance.EventTokenIssued, Session: "s1", WIAStatus: issuance.WalletStatusValid, WIAStatusRef: &wia})
	log.Record(ctx, issuance.Event{At: now, Kind: issuance.EventCredentialIssued, Session: "s1", KAStatus: issuance.WalletStatusValid,
		KAStatusRefs: []issuance.StatusRef{ka1, ka2}})
	log.Record(ctx, issuance.Event{At: now, Kind: issuance.EventTokenIssued, Session: "s2", WIAStatus: issuance.WalletStatusMissing})
	e := &walletStatusEnv{overrides: democontrol.NewWalletStatusOverrides(lists)}
	e.handler = democontrol.WalletStatusHandler(e.overrides, log, func(context.Context) (issuance.WalletRound, error) {
		e.rounds++
		return issuance.WalletRound{Checked: 2, Revoked: 1}, nil
	})
	return e
}

func (e *walletStatusEnv) revoked(t *testing.T, r issuance.StatusRef) bool {
	t.Helper()
	got, err := e.overrides.Revoked(context.Background(), ref(r), nil)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestWalletStatusOverride(t *testing.T) {
	t.Run("V23 marking a session's WIA revokes its entry, nothing else", func(t *testing.T) {
		e := newWalletStatusEnv(t, listStatus{})
		code, body := call(t, e.handler, http.MethodPut, "/demo/wallet-status/overrides", `{"session":"s1","attestation":"wia","revoked":true}`)
		if code != http.StatusOK || len(body["overrides"].([]any)) != 1 {
			t.Fatalf("%d %v", code, body)
		}
		if !e.revoked(t, wia) || e.revoked(t, ka1) {
			t.Fatal("wrong entries marked")
		}
	})
	t.Run("V24 marking a session's key attestations revokes each of their entries", func(t *testing.T) {
		e := newWalletStatusEnv(t, listStatus{})
		code, body := call(t, e.handler, http.MethodPut, "/demo/wallet-status/overrides", `{"session":"s1","attestation":"ka","revoked":true}`)
		if code != http.StatusOK || len(body["overrides"].([]any)) != 2 {
			t.Fatalf("%d %v", code, body)
		}
		if !e.revoked(t, ka1) || !e.revoked(t, ka2) || e.revoked(t, wia) {
			t.Fatal("wrong entries marked")
		}
	})
	t.Run("V25 lifting the mark gives the list's status again", func(t *testing.T) {
		e := newWalletStatusEnv(t, listStatus{ref(ka2): true})
		call(t, e.handler, http.MethodPut, "/demo/wallet-status/overrides", `{"session":"s1","attestation":"ka","revoked":true}`)
		code, body := call(t, e.handler, http.MethodPut, "/demo/wallet-status/overrides", `{"session":"s1","attestation":"ka","revoked":false}`)
		if code != http.StatusOK || len(body["overrides"].([]any)) != 0 {
			t.Fatalf("%d %v", code, body)
		}
		if e.revoked(t, ka1) || !e.revoked(t, ka2) {
			t.Fatal("the list's status does not apply")
		}
	})
	t.Run("V26 a session without status entries, or an invalid request, is refused", func(t *testing.T) {
		e := newWalletStatusEnv(t, listStatus{})
		for _, body := range []string{
			`{"session":"s2","attestation":"wia","revoked":true}`,
			`{"session":"unknown","attestation":"ka","revoked":true}`,
			`{"session":"s1","attestation":"pid","revoked":true}`,
			`{"session":"s1","attestation":"wia"}`,
		} {
			if code, _ := call(t, e.handler, http.MethodPut, "/demo/wallet-status/overrides", body); code != http.StatusBadRequest {
				t.Errorf("%s: %d", body, code)
			}
		}
	})
	t.Run("V27 the marks live in memory: a new issuer has none", func(t *testing.T) {
		e := newWalletStatusEnv(t, listStatus{})
		call(t, e.handler, http.MethodPut, "/demo/wallet-status/overrides", `{"session":"s1","attestation":"wia","revoked":true}`)
		restarted := newWalletStatusEnv(t, listStatus{})
		if code, body := call(t, restarted.handler, http.MethodGet, "/demo/wallet-status", ""); code != http.StatusOK || len(body["overrides"].([]any)) != 0 {
			t.Fatalf("%d %v", code, body)
		}
		if restarted.revoked(t, wia) {
			t.Fatal("still marked")
		}
	})
	t.Run("V22 checking now runs a round and returns what it did", func(t *testing.T) {
		e := newWalletStatusEnv(t, listStatus{})
		code, body := call(t, e.handler, http.MethodPost, "/demo/wallet-status/check", "")
		if code != http.StatusOK || e.rounds != 1 || body["checked"] != float64(2) || body["revoked"] != float64(1) {
			t.Fatalf("%d %v, %d rounds", code, body, e.rounds)
		}
	})
}

// A mark is lifted through its session also once the session has left the
// timeline (review of #845).
func TestWalletStatusOverrideOutlivesTheTimeline(t *testing.T) {
	now := time.Now()
	log := democontrol.NewEventLog(&democontrol.MemoryEvents{}, func() time.Time { return now }, slog.Default())
	log.Record(context.Background(), issuance.Event{At: now, Kind: issuance.EventTokenIssued, Session: "s1", WIAStatus: issuance.WalletStatusValid, WIAStatusRef: &wia})
	overrides := democontrol.NewWalletStatusOverrides(listStatus{})
	h := democontrol.WalletStatusHandler(overrides, log, func(context.Context) (issuance.WalletRound, error) { return issuance.WalletRound{}, nil })
	if code, body := call(t, h, http.MethodPut, "/demo/wallet-status/overrides", `{"session":"s1","attestation":"wia","revoked":true}`); code != http.StatusOK {
		t.Fatalf("mark: %d %v", code, body)
	}
	_, body := call(t, h, http.MethodGet, "/demo/wallet-status", "")
	if got := body["overrides"].([]any); len(got) != 1 || got[0].(map[string]any)["sessions"].([]any)[0] != "s1" {
		t.Fatalf("overrides %v", got)
	}
	now = now.Add(democontrol.Retention + time.Minute)
	if code, body := call(t, h, http.MethodPut, "/demo/wallet-status/overrides", `{"session":"s1","attestation":"wia","revoked":false}`); code != http.StatusOK || len(body["overrides"].([]any)) != 0 {
		t.Fatalf("lift after the timeline forgot s1: %d %v", code, body)
	}
	// Lifting is idempotent (review of #846): another session that shared
	// the mark lifts nothing, and that is fine.
	if code, body := call(t, h, http.MethodPut, "/demo/wallet-status/overrides", `{"session":"s1","attestation":"wia","revoked":false}`); code != http.StatusOK || len(body["overrides"].([]any)) != 0 {
		t.Fatalf("lift again: %d %v, want 200 with no marks", code, body)
	}
	if code, _ := call(t, h, http.MethodPut, "/demo/wallet-status/overrides", `{"session":"s1","attestation":"wia","revoked":true}`); code != http.StatusBadRequest {
		t.Fatalf("mark without an entry in the timeline: %d, want 400", code)
	}
}

// An entry shared by the WIA and a key attestation is one mark: lifting it
// for either lifts it (review of #846).
func TestWalletStatusOverrideOfASharedEntry(t *testing.T) {
	now := time.Now()
	log := democontrol.NewEventLog(&democontrol.MemoryEvents{}, func() time.Time { return now }, slog.Default())
	log.Record(context.Background(), issuance.Event{At: now, Kind: issuance.EventTokenIssued, Session: "s1", WIAStatus: issuance.WalletStatusValid, WIAStatusRef: &wia})
	log.Record(context.Background(), issuance.Event{At: now, Kind: issuance.EventCredentialIssued, Session: "s1", KAStatus: issuance.WalletStatusValid, KAStatusRefs: []issuance.StatusRef{wia}})
	overrides := democontrol.NewWalletStatusOverrides(listStatus{})
	h := democontrol.WalletStatusHandler(overrides, log, func(context.Context) (issuance.WalletRound, error) { return issuance.WalletRound{}, nil })
	if code, body := call(t, h, http.MethodPut, "/demo/wallet-status/overrides", `{"session":"s1","attestation":"wia","revoked":true}`); code != http.StatusOK {
		t.Fatalf("mark: %d %v", code, body)
	}
	if code, body := call(t, h, http.MethodPut, "/demo/wallet-status/overrides", `{"session":"s1","attestation":"ka","revoked":false}`); code != http.StatusOK || len(body["overrides"].([]any)) != 0 {
		t.Fatalf("lift through the key attestation: %d %v", code, body)
	}
}

// A mark is lifted by its entry, without the other marks of its sessions
// (review of #846, fourth round).
func TestWalletStatusOverrideLiftOneEntry(t *testing.T) {
	now := time.Now()
	log := democontrol.NewEventLog(&democontrol.MemoryEvents{}, func() time.Time { return now }, slog.Default())
	log.Record(context.Background(), issuance.Event{At: now, Kind: issuance.EventTokenIssued, Session: "s1", WIAStatus: issuance.WalletStatusValid, WIAStatusRef: &wia})
	log.Record(context.Background(), issuance.Event{At: now, Kind: issuance.EventCredentialIssued, Session: "s1", KAStatus: issuance.WalletStatusValid, KAStatusRefs: []issuance.StatusRef{ka1}})
	overrides := democontrol.NewWalletStatusOverrides(listStatus{})
	h := democontrol.WalletStatusHandler(overrides, log, func(context.Context) (issuance.WalletRound, error) { return issuance.WalletRound{}, nil })
	for _, a := range []string{"wia", "ka"} {
		if code, body := call(t, h, http.MethodPut, "/demo/wallet-status/overrides", `{"session":"s1","attestation":"`+a+`","revoked":true}`); code != http.StatusOK {
			t.Fatalf("mark %s: %d %v", a, code, body)
		}
	}
	lift := `{"uri":"` + ka1.URI + `","idx":` + strconv.Itoa(ka1.Index) + `,"revoked":false}`
	code, body := call(t, h, http.MethodPut, "/demo/wallet-status/overrides", lift)
	if got := body["overrides"].([]any); code != http.StatusOK || len(got) != 1 || got[0].(map[string]any)["uri"] != wia.URI {
		t.Fatalf("lift the key attestation's entry: %d %v; want only the WIA's mark left", code, body)
	}
	if code, _ := call(t, h, http.MethodPut, "/demo/wallet-status/overrides", lift); code != http.StatusOK {
		t.Fatalf("lift it again: %d, want 200", code)
	}
	for _, bad := range []string{
		`{"uri":"` + ka1.URI + `","idx":` + strconv.Itoa(ka1.Index) + `,"revoked":true}`,
		`{"uri":"` + ka1.URI + `","idx":` + strconv.Itoa(ka1.Index) + `,"revoked":false,"session":"s1"}`,
		`{"uri":"` + ka1.URI + `","revoked":false}`,
	} {
		if code, _ := call(t, h, http.MethodPut, "/demo/wallet-status/overrides", bad); code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", bad, code)
		}
	}
}
