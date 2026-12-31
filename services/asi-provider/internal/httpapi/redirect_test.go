package httpapi

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	asimapping "gbo-demo/asi-mapping"
	"gbo-demo/asi-provider/internal/accesstoken"
	"gbo-demo/asi-provider/internal/graphqlsource"
)

// A redirect could take the query, with the BSN, past FSC. It is no answer of
// the source: 503, as when the source is down. The log names the status, never
// the address, also when that is no URL.
func TestARedirectFromTheSourceIsNotFollowed(t *testing.T) {
	const marker = "address-of-the-redirect"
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
		for path, body := range map[string]string{
			"/verify":   verifyBody(idFamilyName, `{"family_name":"Jansen"}`),
			"/retrieve": `{"attributeIdentifiers":[{"attributeIdentifier":"` + idFamilyName + `"}]}`,
		} {
			t.Run(tc.name+" on "+path, func(t *testing.T) {
				var reached atomic.Bool
				var transactionID atomic.Value
				elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					reached.Store(true)
					_, _ = io.WriteString(w, `{"data":{"ingeschrevenPersoon":`+testPersons.persons[bsnFrouke]+`}}`)
				}))
				defer elsewhere.Close()
				outway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					transactionID.Store(r.Header.Get("Fsc-Transaction-Id"))
					w.Header().Set("Location", elsewhere.URL+"/"+marker+tc.suffix)
					w.Header().Set("Content-Length", tc.length) // the body is always empty
					w.WriteHeader(tc.status)
				}))
				defer outway.Close()
				source := graphqlsource.New("rvig", outway.URL, "/brp/graphql", func(string) (*asimapping.Capability, bool) { return brpASI, true })
				authz, qtsp := newTestAuthorizationServer(t), newTestQTSP(t)
				env := newTestServerWithSource(t, authz, qtsp, accesstoken.StaticKeys(authz.jwks), source)

				var logged bytes.Buffer
				previous, writer, flags := slog.Default(), log.Writer(), log.Flags()
				slog.SetDefault(slog.New(slog.NewJSONHandler(&logged, nil)))
				defer func() { // SetDefault also points the log package at the buffer
					slog.SetDefault(previous)
					log.SetOutput(writer)
					log.SetFlags(flags)
				}()
				assertProblem(t, post(t, env, path, env.person(bsnFrouke), body), http.StatusServiceUnavailable)

				if reached.Load() {
					t.Error("the ASIP followed the redirect")
				}
				if want := fmt.Sprintf("status %d (Fsc-Transaction-Id %s)", tc.status, transactionID.Load()); !strings.Contains(logged.String(), want) {
					t.Errorf("the log does not name %q: %s", want, &logged)
				}
				if strings.Contains(logged.String(), marker) || strings.Contains(logged.String(), elsewhere.URL) {
					t.Errorf("the log holds the address of the redirect: %s", &logged)
				}
			})
		}
	}
}
