package domibus_test

import (
	"context"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gbo-demo/qerds-demo/internal/delivery"
	"gbo-demo/qerds-demo/internal/domibus"
)

// envelope wraps an answer the way Domibus 5.2.2 writes it.
func envelope(header, body string) string {
	return `<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"><soap:Header>` + header + `</soap:Header><soap:Body>` + body + `</soap:Body></soap:Envelope>`
}

func answering(t *testing.T, code int, answer string) (domibus.AccessPoint, *string) {
	t.Helper()
	request := new(string)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		*request = string(raw)
		w.WriteHeader(code)
		_, _ = io.WriteString(w, answer)
	}))
	t.Cleanup(srv.Close)
	return domibus.AccessPoint{Base: srv.URL, HTTP: srv.Client()}, request
}

func TestSubmitSendsTheAddressesAndTheDocument(t *testing.T) {
	a, request := answering(t, http.StatusOK, envelope("", `<ns2:submitResponse xmlns:ns2="http://eu.domibus.wsplugin/"><messageID>m1@domibus.eu</messageID></ns2:submitResponse>`))
	message := delivery.Message{ID: "m1@gbo-demo", Sender: "demo-authority", Recipient: "NL<&>1", Document: []byte("%PDF\x00\xff")}
	if notTaken, err := a.Submit(t.Context(), message); err != nil || notTaken {
		t.Fatalf("%v %v", notTaken, err)
	}
	var sent struct {
		ID         string `xml:"Header>Messaging>UserMessage>MessageInfo>MessageId"`
		Properties []struct {
			Name  string `xml:"name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Header>Messaging>UserMessage>MessageProperties>Property"`
		Document string `xml:"Body>submitRequest>payload>value"`
	}
	if err := xml.Unmarshal([]byte(*request), &sent); err != nil {
		t.Fatal(err)
	}
	if sent.ID != message.ID {
		t.Errorf("id %s", sent.ID)
	}
	if got := fmt.Sprint(sent.Properties); got != "[{originalSender demo-authority} {finalRecipient NL<&>1}]" {
		t.Errorf("addresses %s", got)
	}
	if raw, err := base64.StdEncoding.DecodeString(sent.Document); err != nil || string(raw) != string(message.Document) {
		t.Errorf("document %q %v", raw, err)
	}
}

// Only then may the page say that the message was not sent.
func TestSubmitTellsWhetherTheMessageWasCertainlyNotTaken(t *testing.T) {
	fault, _ := answering(t, http.StatusInternalServerError, envelope("", `<soap:Fault><soap:Reason><soap:Text>no agreement</soap:Text></soap:Reason></soap:Fault>`))
	starting, _ := answering(t, http.StatusNotFound, "<html>not deployed")
	garbled, _ := answering(t, http.StatusOK, "<soap")
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }))
	defer srv.Close()
	closed := httptest.NewServer(nil)
	closed.Close()
	for name, tc := range map[string]struct {
		at   domibus.AccessPoint
		want bool
	}{
		"a fault": {fault, false}, "still starting": {starting, true}, "not running": {domibus.AccessPoint{Base: closed.URL, HTTP: http.DefaultClient}, true},
		"an answer that is cut off": {garbled, false}, "a lost connection": {domibus.AccessPoint{Base: srv.URL, HTTP: srv.Client()}, false},
	} {
		if notTaken, err := tc.at.Submit(t.Context(), delivery.Message{ID: "m1"}); err == nil || notTaken != tc.want {
			t.Errorf("%s: not taken %v, %v", name, notTaken, err)
		}
	}
}

func TestReadLeavesTheMessageAtTheAccessPoint(t *testing.T) {
	const header = `<ns5:Messaging xmlns:ns5="http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704/"><ns5:UserMessage><ns5:MessageProperties>` +
		`<ns5:Property name="finalRecipient">NLNHR.00000001</ns5:Property><ns5:Property name="originalSender">demo-authority</ns5:Property>` +
		`</ns5:MessageProperties></ns5:UserMessage></ns5:Messaging>`
	body := `<ns2:retrieveMessageResponse xmlns:ns2="http://eu.domibus.wsplugin/"><payload payloadId="cid:message" contentType="application/pdf"><value>` +
		base64.StdEncoding.EncodeToString([]byte("%PDF")) + `</value></payload></ns2:retrieveMessageResponse>`
	a, request := answering(t, http.StatusOK, envelope(header, body))
	m, err := a.Read(t.Context(), "m1")
	if err != nil || m.Sender != "demo-authority" || m.Recipient != "NLNHR.00000001" || string(m.Document) != "%PDF" || m.ID != "m1" {
		t.Errorf("%+v %v", m, err)
	}
	// Domibus deletes a message it handed out, unless told not to.
	if !strings.Contains(*request, `markAsDownloaded="false"`) {
		t.Error("the message is deleted before it is kept")
	}
}

func TestProgressTellsAReceiptFromAFailure(t *testing.T) {
	for status, want := range map[string]delivery.Progress{
		"SEND_ENQUEUED": delivery.UnderWay, "WAITING_FOR_RETRY": delivery.Retrying, "ACKNOWLEDGED": delivery.Received,
		"SEND_FAILURE": delivery.Failed, "NOT_FOUND": delivery.Lost,
	} {
		a, _ := answering(t, http.StatusOK, envelope("", `<ns2:getStatusResponse xmlns:ns2="http://eu.domibus.wsplugin/">`+status+`</ns2:getStatusResponse>`))
		if got, err := a.Progress(t.Context(), "m1"); err != nil || got != want {
			t.Errorf("%s: %q %v", status, got, err)
		}
	}
	for name, answer := range map[string]string{"a new status": envelope("", "<getStatusResponse>SOMETHING</getStatusResponse>"), "no status": envelope("", "")} {
		a, _ := answering(t, http.StatusOK, answer)
		if got, err := a.Progress(t.Context(), "m1"); err == nil {
			t.Errorf("%s: %q without an error", name, got)
		}
	}
}

func TestAFaultIsAnError(t *testing.T) {
	a, _ := answering(t, http.StatusInternalServerError, envelope("", `<soap:Fault><soap:Reason><soap:Text xml:lang="en">Message not found</soap:Text></soap:Reason>`+
		`<soap:Detail><ns2:FaultDetail xmlns:ns2="http://eu.domibus.wsplugin/"><code>WS_PLUGIN:0009</code><message>No message</message></ns2:FaultDetail></soap:Detail></soap:Fault>`))
	if err := a.Take(t.Context(), "m1"); err == nil || !strings.Contains(err.Error(), "WS_PLUGIN:0009") {
		t.Errorf("error %v", err)
	}
}

// administration is the part of Domibus that Setup uses.
type administration struct {
	mu    sync.Mutex
	steps []string
	down  atomic.Bool
}

func (a *administration) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if a.down.Load() {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	raw, _ := io.ReadAll(r.Body)
	path := strings.TrimPrefix(r.URL.Path, "/domibus/rest/")
	if path == "public/security/authentication" {
		http.SetCookie(w, &http.Cookie{Name: "XSRF-TOKEN", Value: "token", Path: "/domibus"})
		return
	}
	if strings.HasPrefix(path, "internal/") && r.Header.Get("X-XSRF-TOKEN") != "token" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	switch r.Method + " " + path {
	case "GET internal/admin/messagefilters":
		_, _ = io.WriteString(w, ")]}',\n"+`{"messageFilterEntries":[{"index":1,"backendName":"domibusRestPlugin"},{"index":2,"backendName":"backendWSPlugin"},{"index":3,"backendName":"Jms"}]}`)
	case "PUT internal/admin/messagefilters":
		a.steps = append(a.steps, string(raw))
	case "POST internal/admin/pmode":
		if !strings.Contains(string(raw), "Content-Type: text/xml") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, rest, _ := strings.Cut(string(raw), `configuration" party="`)
		party, _, _ := strings.Cut(rest, `"`)
		a.steps = append(a.steps, "agreement of "+party)
	}
}

func (a *administration) done() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.steps)
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 200 {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("not in time: %s", what)
}

// Messages may come in as soon as the agreement is there, so by then they
// must go to the plugin the mailbox reads. A new container has neither.
func TestAnAccessPointIsConfiguredEachTimeItComesUp(t *testing.T) {
	a := &administration{}
	srv := httptest.NewServer(a)
	defer srv.Close()
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	s := &domibus.Setup{AccessPoint: domibus.AccessPoint{Base: srv.URL, HTTP: srv.Client()}, Party: "company"}
	go s.Keep(ctx, 5*time.Millisecond, slog.New(slog.DiscardHandler))
	want := []string{`[{"backendName":"backendWSPlugin","index":1},{"backendName":"domibusRestPlugin","index":2},{"backendName":"Jms","index":3}]`, "agreement of company"}
	eventually(t, "configured", s.Ready)
	if got := a.done(); !slices.Equal(got, want) {
		t.Fatalf("steps %v", got)
	}
	a.down.Store(true)
	eventually(t, "seen as down", func() bool { return !s.Ready() })
	a.down.Store(false)
	eventually(t, "configured again", s.Ready)
	if got := a.done(); !slices.Equal(got, slices.Concat(want, want)) {
		t.Errorf("steps %v", got)
	}
}
