package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gbo-demo/ldv-client/ldvtest"
)

// What the source or FSC writes in a failed answer can hold personal data of
// the holder or of someone else. These two stand for all of it.
const (
	leakedBSN  = "999990019"
	leakedName = "Jansen-Testpersoon"
)

// captureLog collects what the service logs during the test, one JSON object
// per line.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logged bytes.Buffer
	previous, writer, flags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logged, nil)))
	t.Cleanup(func() { // SetDefault also points the log package at the buffer
		slog.SetDefault(previous)
		log.SetOutput(writer)
		log.SetFlags(flags)
	})
	return &logged
}

// failureLogged returns the single line about the failed request, and fails
// when anything in the log comes from the answer.
func failureLogged(t *testing.T, logged *bytes.Buffer) map[string]any {
	t.Helper()
	for _, value := range []string{leakedBSN, leakedName} {
		if strings.Contains(logged.String(), value) {
			t.Errorf("the log holds %q from the answer: %s", value, logged)
		}
	}
	lines := strings.Split(strings.TrimSpace(logged.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("%d lines in the log, want 1: %s", len(lines), logged)
	}
	var line map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &line); err != nil {
		t.Fatalf("read log line %q: %v", lines[0], err)
	}
	if line["stage"] != "source_request" || line["source_id"] != "belastingdienst" || line["type_id"] != "inkomensverklaring" {
		t.Errorf("the log line does not name the stage, source and type: %v", line)
	}
	return line
}

func TestAFailedAnswerIsLoggedWithoutItsText(t *testing.T) {
	personal := leakedName + " " + leakedBSN
	for name, tc := range map[string]struct {
		status     int
		body       string
		wantStatus int
		wantReason string
	}{
		"personal data in the message of a GraphQL error": {
			200, `{"data": null, "errors": [{"message": "no record for ` + personal + `"}, {"message": "stopped"}]}`,
			502, "graphql errors: 2",
		},
		"personal data in the path and extensions of a GraphQL error": {
			200, `{"errors": [{"message": "failed", "path": ["person", "` + leakedBSN + `"], "extensions": {"name": "` + leakedName + `"}}]}`,
			502, "graphql errors: 1",
		},
		"personal data in a number the decoder refuses": {
			200, `{"errors": [{"message": "failed", "extensions": {"value": ` + leakedBSN + `e999}}]}`,
			502, "the answer is not a readable GraphQL response",
		},
		"personal data in a server error": {
			500, `panic: person ` + personal,
			502, "fsc proxy status 500",
		},
		"personal data in the reason of a denial": {
			401, `{"message":"authorization server denied request: reasonUser-en: ` + personal + `; ","source":"inway","code":"UNAUTHORIZED"}`,
			403, "refused by the policy of the source: fsc proxy status 401, code UNAUTHORIZED",
		},
		"a known FSC code": {
			401, `{"message":"expired token for ` + personal + `","source":"inway","code":"ERROR_CODE_ACCESS_TOKEN_EXPIRED"}`,
			502, "fsc proxy status 401, code ERROR_CODE_ACCESS_TOKEN_EXPIRED",
		},
		"an unknown FSC code": {
			500, `{"message":"failed","source":"inway","code":"` + personal + `"}`,
			502, "fsc proxy status 500",
		},
	} {
		t.Run(name, func(t *testing.T) {
			var transactionID string
			url := issuanceUnderTestWithOutway(t, ldvtest.New(t, allGBOActivities()...), func(w http.ResponseWriter, r *http.Request) {
				transactionID = r.Header.Get("Fsc-Transaction-Id")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			})
			logged := captureLog(t)
			if response := issue(t, url); response.StatusCode != tc.wantStatus {
				t.Errorf("status = %d, want %d", response.StatusCode, tc.wantStatus)
			}
			line := failureLogged(t, logged)
			if line["err"] != tc.wantReason {
				t.Errorf("err = %q, want %q", line["err"], tc.wantReason)
			}
			if transactionID == "" || line["fsc_transaction_id"] != transactionID {
				t.Errorf("fsc_transaction_id = %v, want the one of the call, %q", line["fsc_transaction_id"], transactionID)
			}
		})
	}
}

func TestAFailedAnswerWithoutFSCIsLoggedWithoutItsText(t *testing.T) {
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"errors": [{"message": "no record for ` + leakedName + ` ` + leakedBSN + `"}]}`))
	}))
	defer source.Close()
	payload, err := os.ReadFile("../graphql-server/config/gbo-source-metadata.json")
	if err != nil {
		t.Fatal(err)
	}
	document, err := decodeSourceMetadataDocument(payload)
	if err != nil {
		t.Fatal(err)
	}
	var metadata *activeSourceMetadata
	for _, definition := range document.eudiAttestations() {
		if definition.TypeID == "inkomensverklaring" {
			definition.GraphQL.ServiceReference, definition.GraphQL.Endpoint = "", source.URL+"/graphql"
			metadata = &activeSourceMetadata{SourceID: "belastingdienst", SourceOIN: document.SourceOIN, TypeID: definition.TypeID, Definition: definition}
		}
	}
	if metadata == nil {
		t.Fatal("the shipped metadata has no income statement")
	}
	adapter := httptest.NewServer(withFscTraceContext(testMux(config{SourceDataTransport: sourceTransportUnsecured},
		&http.Client{Timeout: 5 * time.Second}, metadata)))
	defer adapter.Close()

	logged := captureLog(t)
	if response := issue(t, adapter.URL); response.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", response.StatusCode)
	}
	line := failureLogged(t, logged)
	if line["err"] != "graphql errors: 1" {
		t.Errorf("err = %q, want %q", line["err"], "graphql errors: 1")
	}
	if id, _ := line["fsc_transaction_id"].(string); id == "" {
		t.Error("the log line has no fsc_transaction_id")
	}
}

// A redirect takes the query, with the BSN, past FSC to an address the source
// names.
func TestARedirectOverFSCIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		suffix string
		length string
	}{
		{"302", http.StatusFound, "", "0"},
		{"307", http.StatusTemporaryRedirect, "", "0"},
		{"307 to an address that is no URL", http.StatusTemporaryRedirect, "/%zz", "0"},
		{"307 that breaks off", http.StatusTemporaryRedirect, "", "100"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reached atomic.Bool
			elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Store(true) }))
			defer elsewhere.Close()
			url := issuanceUnderTestWithOutway(t, ldvtest.New(t, allGBOActivities()...), func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Location", elsewhere.URL+"/"+leakedName+tc.suffix)
				w.Header().Set("Content-Length", tc.length) // the body is always empty
				w.WriteHeader(tc.status)
			})
			logged := captureLog(t)
			if response := issue(t, url); response.StatusCode != http.StatusBadGateway {
				t.Errorf("status = %d, want 502", response.StatusCode)
			}
			if reached.Load() {
				t.Error("the adapter followed the redirect")
			}
			line := failureLogged(t, logged)
			if want := fmt.Sprintf("fsc proxy status %d", tc.status); line["err"] != want {
				t.Errorf("err = %q, want %q", line["err"], want)
			}
			if strings.Contains(logged.String(), elsewhere.URL) {
				t.Errorf("the log holds the address of the redirect: %s", logged)
			}
		})
	}
}
