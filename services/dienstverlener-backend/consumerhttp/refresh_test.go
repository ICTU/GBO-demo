package consumerhttp

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"gbo-demo/dienstverlener-backend/consentrequest"
	"gbo-demo/dienstverlener-backend/consumer"
)

// captureLogs sends the default logger to a buffer for the test.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &buf
}

// refreshSetup is a browser whose session holds a consent with a refresh
// token, its first token expiring five minutes after the grant, and a clock.
func refreshSetup(t *testing.T, portal *fakePortal) (*browser, *fakeSource, *time.Time) {
	t.Helper()
	portal.refreshToken = "refresh-secret-1"
	portal.expiresIn = 5 * time.Minute
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	flow := consentFlow(portal, false)
	flow.Requester.Now = func() time.Time { return now }
	source := &fakeSource{answer: consumer.Answer{Allowed: true, Data: json.RawMessage(`{"data":{}}`)}}
	b := newBrowser(t, NewHandler(&consumer.Consumer{Kind: consumer.Kinds["bd"], Source: source}, flow, "test"))
	b.start()
	if resp, raw, _ := b.post("/api/consent/complete", map[string]any{"code": "code-1", "state": portal.pushed[0].State}); resp.StatusCode != http.StatusOK {
		t.Fatalf("complete: %d %s", resp.StatusCode, raw)
	}
	return b, source, &now
}

// Near its expiry the session's token is refreshed before the question. No
// answer to the browser and no log line carries a consent token or the
// refresh token.
func TestTheSessionTokenIsRefreshedBeforeTheQuestion(t *testing.T) {
	logs := captureLogs(t)
	first, second := testToken("c-1", "bd:ib:2025"), testToken("c-1", "bd:ib:2025")+"x"
	portal := &fakePortal{token: first, refreshedToken: second}
	b, source, now := refreshSetup(t, portal)

	*now = now.Add(time.Minute)
	resp, raw1, _ := b.post("/api/dvtp/query", map[string]any{"belastingjaren": []int{2025}})
	if resp.StatusCode != http.StatusOK || source.asked[0].ConsentToken != first || len(portal.refreshes) != 0 {
		t.Fatalf("well before the expiry: %d %s, %d refreshes", resp.StatusCode, raw1, len(portal.refreshes))
	}

	*now = now.Add(3*time.Minute + 30*time.Second)
	resp, raw2, out := b.post("/api/dvtp/query", map[string]any{"belastingjaren": []int{2025}})
	if resp.StatusCode != http.StatusOK || out["allowed"] != true {
		t.Fatalf("within the margin: %d %s", resp.StatusCode, raw2)
	}
	if source.asked[1].ConsentToken != second || len(portal.refreshes) != 1 || portal.refreshes[0].RefreshToken != "refresh-secret-1" {
		t.Fatalf("asked with %q after %d refreshes", source.asked[1].ConsentToken, len(portal.refreshes))
	}
	if !strings.Contains(logs.String(), `"msg":"consent token refreshed"`) || !strings.Contains(logs.String(), `"consent_id":"c-1"`) {
		t.Errorf("no refresh in the log:\n%s", logs)
	}
	for _, secret := range []string{first, second, "refresh-secret-1"} {
		if strings.Contains(raw1+raw2, secret) || strings.Contains(logs.String(), secret) {
			t.Errorf("a token reached an answer or the log: %q", secret)
		}
	}
}

// invalid_grant on the refresh: the consent was revoked or has ended. The
// question is not asked and the answer says consent_ended, also for the
// next question.
func TestARefusedRefreshAnswersConsentEnded(t *testing.T) {
	logs := captureLogs(t)
	token := testToken("c-1", "bd:ib:2025")
	portal := &fakePortal{token: token, refreshErr: &consentrequest.Refusal{Code: "invalid_grant", Description: "the register refused the refresh token"}}
	b, source, now := refreshSetup(t, portal)
	*now = now.Add(4*time.Minute + 30*time.Second)

	for i := range 2 {
		resp, raw, out := b.post("/api/dvtp/query", map[string]any{"belastingjaren": []int{2025}})
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("query %d: %d %s, want 403", i, resp.StatusCode, raw)
		}
		want := map[string]any{"allowed": false, "error": "consent_ended", "error_description": "the consent was revoked or has ended; ask for consent again"}
		if len(out) != len(want) || out["allowed"] != false || out["error"] != "consent_ended" || out["error_description"] != want["error_description"] {
			t.Errorf("query %d: answer %s", i, raw)
		}
		if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Content-Type") != "application/json" {
			t.Errorf("headers %v", resp.Header)
		}
	}
	if len(source.asked) != 0 || len(portal.refreshes) != 1 {
		t.Errorf("asked %d, refreshed %d", len(source.asked), len(portal.refreshes))
	}
	if !strings.Contains(logs.String(), "consent ended") || strings.Contains(logs.String(), token) || strings.Contains(logs.String(), "refresh-secret-1") {
		t.Errorf("log:\n%s", logs)
	}
}

// An unreachable portal: the current token is used until it expires, then
// the question fails with consent_portal_unavailable.
func TestAnUnreachablePortalKeepsTheTokenUntilItExpires(t *testing.T) {
	logs := captureLogs(t)
	token := testToken("c-1", "bd:ib:2025")
	portal := &fakePortal{token: token, refreshErr: errors.New("consent portal: dial tcp: connection refused")}
	b, source, now := refreshSetup(t, portal)

	*now = now.Add(4*time.Minute + 30*time.Second)
	if resp, raw, _ := b.post("/api/dvtp/query", map[string]any{"belastingjaren": []int{2025}}); resp.StatusCode != http.StatusOK || source.asked[0].ConsentToken != token {
		t.Fatalf("before the expiry: %d %s", resp.StatusCode, raw)
	}
	if !strings.Contains(logs.String(), "consent token refresh failed") {
		t.Errorf("log:\n%s", logs)
	}

	*now = now.Add(time.Minute)
	resp, raw, out := b.post("/api/dvtp/query", map[string]any{"belastingjaren": []int{2025}})
	if resp.StatusCode != http.StatusBadGateway || out["error"] != "consent_portal_unavailable" || out["allowed"] != false {
		t.Fatalf("after the expiry: %d %s", resp.StatusCode, raw)
	}
	if len(source.asked) != 1 {
		t.Errorf("asked %d times", len(source.asked))
	}
}
