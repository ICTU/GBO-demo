package web_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"gbo-demo/qerds-demo/internal/delivery"
	"gbo-demo/qerds-demo/internal/filestore"
	"gbo-demo/qerds-demo/internal/mailbox"
	"gbo-demo/qerds-demo/internal/sender"
	"gbo-demo/qerds-demo/internal/web"
)

type fake struct {
	all  []sender.Sent
	err  error
	sent []string
}

func (f *fake) All(context.Context) ([]sender.Sent, error) { return f.all, f.err }
func (f *fake) Send(_ context.Context, to string, impostor bool) error {
	if impostor {
		to += " as impostor"
	}
	f.sent = append(f.sent, to)
	return f.err
}

func ready() bool { return true }

func get(h http.Handler, path string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	return w
}

func page(f *fake) string {
	return get(web.NewSender(f, ready, slog.New(slog.DiscardHandler)), "/").Body.String()
}

func TestThePageTellsHowFarEachMessageIs(t *testing.T) {
	const reload = `http-equiv="refresh"`
	for text, tc := range map[string]struct {
		sent    sender.Sent
		reloads bool
	}{
		"<strong>Onderweg</strong>":                       {sender.Sent{Progress: delivery.UnderWay}, true},
		"<strong>Wordt opnieuw geprobeerd</strong>":       {sender.Sent{Progress: delivery.Retrying}, true},
		"<strong>Ontvangen</strong>":                      {sender.Sent{Progress: delivery.Received}, false},
		"<strong>Niet bezorgd</strong>":                   {sender.Sent{Progress: delivery.Failed}, false},
		"<strong>Niet bezorgd: onbekend bedrijf</strong>": {sender.Sent{Progress: delivery.NotSent, UnknownRecipient: true}, false},
		"<strong>Niet verstuurd":                          {sender.Sent{Progress: delivery.NotSent}, false},
		"kent dit bericht niet":                           {sender.Sent{Progress: delivery.Lost}, false},
	} {
		got := page(&fake{all: []sender.Sent{tc.sent}})
		if !strings.Contains(got, text) || strings.Contains(got, reload) != tc.reloads {
			t.Errorf("%s: shown %v, reloads %v", text, strings.Contains(got, text), strings.Contains(got, reload))
		}
	}
}

func TestAnOldProgressIsShownAsSuch(t *testing.T) {
	const note = "De laatste stand is nu niet op te vragen"
	for _, err := range []error{nil, errors.New("unreachable")} {
		got := page(&fake{all: []sender.Sent{{Progress: delivery.UnderWay}}, err: err})
		if strings.Contains(got, note) != (err != nil) || !strings.Contains(got, "Onderweg") {
			t.Errorf("error %v: the page does not say what it knows", err)
		}
	}
}

func post(f *fake, form url.Values, site string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/messages", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Sec-Fetch-Site", site)
	w := httptest.NewRecorder()
	web.NewSender(f, ready, slog.New(slog.DiscardHandler)).ServeHTTP(w, r)
	return w
}

func TestOnlyThePageItselfSends(t *testing.T) {
	f := &fake{}
	if w := post(f, url.Values{"recipient": {"NLNHR.00000001"}}, "cross-site"); w.Code != http.StatusForbidden || len(f.sent) != 0 {
		t.Errorf("another site: %d %v", w.Code, f.sent)
	}
	for _, as := range []string{"authority", "impostor"} {
		post(f, url.Values{"recipient": {"NLNHR.00000001"}, "sender": {as}}, "same-origin")
	}
	if got := strings.Join(f.sent, ", "); got != "NLNHR.00000001, NLNHR.00000001 as impostor" {
		t.Errorf("sent to %s", got)
	}
}

func TestAMessageThatIsNotKeptIsNotOnlyMissingFromThePage(t *testing.T) {
	form := url.Values{"recipient": {"NLNHR.00000001"}}
	if w := post(&fake{err: fmt.Errorf("x: %w", sender.ErrNotKept)}, form, "same-origin"); w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "niet verstuurd") {
		t.Errorf("not kept: %d %q", w.Code, w.Body)
	}
	if w := post(&fake{err: errors.New("timeout")}, form, "same-origin"); w.Code != http.StatusSeeOther {
		t.Errorf("kept: %d", w.Code)
	}
}

func TestAMailboxGivesACompanyItsOwnMessages(t *testing.T) {
	store, err := filestore.Open[mailbox.Item](t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const id = "m1@domibus.eu"
	at := time.Date(2026, 12, 28, 14, 0, 0, 0, time.UTC)
	item := mailbox.Item{At: at, Message: delivery.Message{ID: id, Sender: "demo-authority", Recipient: "NLNHR.00000001", Document: []byte("%PDF")}}
	if err := store.Save(id, item); err != nil {
		t.Fatal(err)
	}
	h := web.NewMailbox(mailbox.Mailbox{Store: store}, ready, slog.New(slog.DiscardHandler))
	var list []struct {
		ID, Sender string
		Received   time.Time
	}
	if err := json.Unmarshal(get(h, "/mailboxes/NLNHR.00000001/messages").Body.Bytes(), &list); err != nil || len(list) != 1 ||
		list[0].ID != id || list[0].Sender != "demo-authority" || !list[0].Received.Equal(at) {
		t.Errorf("%+v %v", list, err)
	}
	if got := get(h, "/mailboxes/NLNHR.00000002/messages").Body.String(); strings.TrimSpace(got) != "[]" {
		t.Errorf("another company has %s", got)
	}
	if w := get(h, "/mailboxes/NLNHR.99999999/messages"); w.Code != http.StatusNotFound {
		t.Errorf("a company without a mailbox: %d", w.Code)
	}
	if w := get(h, "/mailboxes/NLNHR.00000001/messages/"+id+"/document"); w.Code != http.StatusOK || w.Body.String() != "%PDF" {
		t.Errorf("document: %d %q", w.Code, w.Body)
	}
	if w := get(h, "/mailboxes/NLNHR.00000002/messages/"+id+"/document"); w.Code != http.StatusNotFound {
		t.Errorf("document for another company: %d", w.Code)
	}
}

func TestItIsHealthyOnlyWithAnAccessPoint(t *testing.T) {
	for up, want := range map[bool]int{true: http.StatusOK, false: http.StatusServiceUnavailable} {
		if w := get(web.NewSender(&fake{}, func() bool { return up }, slog.New(slog.DiscardHandler)), "/healthz"); w.Code != want {
			t.Errorf("access point up %v: %d", up, w.Code)
		}
	}
}
