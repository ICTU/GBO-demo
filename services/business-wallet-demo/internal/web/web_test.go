package web_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"gbo-demo/business-wallet-demo/internal/demo"
	"gbo-demo/business-wallet-demo/internal/mailbox"
	"gbo-demo/business-wallet-demo/internal/web"
)

type fake struct {
	state demo.State
	err   error
	steps []string
}

func (f *fake) State(_ context.Context, company string) (demo.State, error) {
	c, ok := demo.Find(company)
	if !ok {
		return demo.State{}, demo.ErrUnknown
	}
	f.state.Company = c
	return f.state, f.err
}
func (f *fake) do(step string) error { f.steps = append(f.steps, step); return f.err }
func (f *fake) Open(_ context.Context, company, wallet string) error {
	return f.do("open " + company + " " + wallet)
}
func (f *fake) Get(_ context.Context, company, wallet, offer string) error {
	return f.do("get " + company + " " + wallet + " " + offer)
}
func (f *fake) Decline(_ context.Context, company, wallet, offer string) error {
	return f.do("decline " + company + " " + wallet + " " + offer)
}
func (f *fake) RevokeEBWOID(company, wallet string) error {
	return f.do("revoke " + company + " " + wallet)
}

func request(t *testing.T, f *fake, method, path string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	return requestWith(t, f, nil, method, path, headers)
}

func requestWith(t *testing.T, f *fake, box web.Mailbox, method, path string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	h := web.New(f, box, func() (string, error) { return "list", nil }, slog.New(slog.DiscardHandler))
	r := httptest.NewRequest(method, path, nil)
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestEachOutcomeHasItsOwnMessage(t *testing.T) {
	const share = "/companies/installatie/offers/vat/share"
	texts := map[string]bool{}
	for name, tc := range map[string]struct {
		path string
		err  error
		text string
	}{
		"received":      {share, nil, "staat in de business wallet"},
		"no data":       {share, fmt.Errorf("x: %w", demo.ErrNoData), "geen gegevens"},
		"refused":       {share, fmt.Errorf("x: %w", demo.ErrRefused), "geweigerd. Er is niets bij de bron opgevraagd"},
		"replaced":      {share, demo.ErrReplaced, "intussen een andere wallet"},
		"source is out": {share, errors.New("bad gateway"), "Probeer het later opnieuw"},
		"declined":      {"/companies/installatie/offers/vat/decline", nil, "heeft geweigerd de EBWOID te delen"},
	} {
		f := &fake{err: tc.err}
		w := request(t, f, http.MethodPost, tc.path, nil)
		if w.Code != http.StatusSeeOther || len(f.steps) != 1 {
			t.Fatalf("%s: %d %v", name, w.Code, f.steps)
		}
		f.err = nil
		cookie := w.Result().Cookies()[0]
		shown := request(t, f, http.MethodGet, w.Header().Get("Location"), map[string]string{"Cookie": cookie.Name + "=" + cookie.Value})
		if left := shown.Result().Cookies(); len(left) != 1 || left[0].Name != cookie.Name || left[0].Path != cookie.Path || left[0].MaxAge >= 0 {
			t.Errorf("%s: the message is not shown once: %v", name, left)
		}
		page := shown.Body.String()
		if !strings.Contains(page, tc.text) || texts[tc.text] {
			t.Errorf("%s: the page does not say %q", name, tc.text)
		}
		texts[tc.text] = true
	}
}

func TestTheOutcomeCookieIsSecureOverHTTPS(t *testing.T) {
	proxied := map[string]string{"X-Forwarded-Proto": "https"}
	for name, tc := range map[string]struct {
		origin  string
		headers map[string]string
		want    bool
	}{
		"http": {"http://demo.test", nil, false}, "https": {"https://demo.test", nil, true}, "https at a proxy": {"http://demo.test", proxied, true},
	} {
		set := request(t, &fake{}, http.MethodPost, tc.origin+"/companies/installatie/offers/vat/share", tc.headers).Result().Cookies()
		headers := map[string]string{"Cookie": set[0].Name + "=" + set[0].Value}
		maps.Copy(headers, tc.headers)
		cleared := request(t, &fake{}, http.MethodGet, tc.origin+"/companies/installatie", headers).Result().Cookies()
		if set[0].Secure != tc.want || cleared[0].Secure != tc.want {
			t.Errorf("%s: set %v, cleared %v, want Secure %v", name, set[0], cleared[0], tc.want)
		}
	}
}

// Nothing is shared before the company says so: the first button only asks.
func TestSharingIsAskedFirst(t *testing.T) {
	f := &fake{state: demo.State{Open: true, Offers: []demo.Offer{{Key: "vat", Label: "Btw-nummer"}}}}
	before := request(t, f, http.MethodGet, "/companies/installatie", nil).Body.String()
	if strings.Contains(before, "/share") || !strings.Contains(before, "?ask=vat") {
		t.Error("the page offers to share before it says what")
	}
	asked := request(t, f, http.MethodGet, "/companies/installatie?ask=vat", nil).Body.String()
	if !strings.Contains(asked, "EUID") || !strings.Contains(asked, "/offers/vat/share") || !strings.Contains(asked, "/offers/vat/decline") {
		t.Error("the page does not ask to share the EBWOID")
	}
	if len(f.steps) != 0 {
		t.Errorf("steps %v", f.steps)
	}
}

// Each form names the wallet of its page, so that a step in an old tab is told
// from one in the current page.
func TestEachFormActsOnTheWalletItShows(t *testing.T) {
	f := &fake{state: demo.State{Open: true, Wallet: "w1", Offers: []demo.Offer{{Key: "vat"}}}}
	page := request(t, f, http.MethodGet, "/companies/installatie?ask=vat", nil).Body.String()
	form := regexp.MustCompile(`action="([^"]+)"><input type="hidden" name="wallet" value="([^"]+)">`)
	for _, m := range form.FindAllStringSubmatch(page, -1) {
		r := httptest.NewRequest(http.MethodPost, m[1], strings.NewReader("wallet="+m[2]))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		web.New(f, nil, nil, slog.New(slog.DiscardHandler)).ServeHTTP(httptest.NewRecorder(), r)
	}
	slices.Sort(f.steps)
	if want := []string{"decline installatie w1 vat", "get installatie w1 vat", "open installatie w1", "revoke installatie w1"}; !slices.Equal(f.steps, want) {
		t.Errorf("steps %v, want %v", f.steps, want)
	}
}

func TestAnUnboundAttestationIsShownAsSuch(t *testing.T) {
	const note = "Niet gebonden aan een sleutel"
	for bound, want := range map[bool]bool{true: false, false: true} {
		f := &fake{state: demo.State{Open: true, Cards: []demo.Card{{Type: "x", Bound: bound, Claims: []demo.Claim{{Name: "vat_id", Value: "NL<1"}}}}}}
		page := request(t, f, http.MethodGet, "/companies/installatie", nil).Body.String()
		if strings.Contains(page, note) != want || !strings.Contains(page, "NL&lt;1") {
			t.Errorf("bound %v: note %v", bound, !want)
		}
	}
}

func TestAnotherSiteCannotActForACompany(t *testing.T) {
	f := &fake{}
	w := request(t, f, http.MethodPost, "/companies/installatie/offers/vat/share", map[string]string{"Sec-Fetch-Site": "cross-site"})
	if w.Code != http.StatusForbidden || len(f.steps) != 0 {
		t.Errorf("%d %v", w.Code, f.steps)
	}
}

func TestUnknownCompaniesAreNotFound(t *testing.T) {
	if w := request(t, &fake{}, http.MethodGet, "/companies/x", nil); w.Code != http.StatusNotFound {
		t.Errorf("page: %d", w.Code)
	}
	if w := request(t, &fake{err: demo.ErrUnknown}, http.MethodPost, "/companies/x/wallet", nil); w.Code != http.StatusNotFound {
		t.Errorf("step: %d", w.Code)
	}
}

func TestTheStatusListIsServedAsAStatusListToken(t *testing.T) {
	w := request(t, &fake{}, http.MethodGet, web.StatusPath, nil)
	if w.Code != http.StatusOK || w.Body.String() != "list" || w.Header().Get("Content-Type") != "application/statuslist+jwt" {
		t.Errorf("%d %q %q", w.Code, w.Body, w.Header().Get("Content-Type"))
	}
}

func TestAnOutageIsNotAnEmptyWallet(t *testing.T) {
	const wallet, offers = "De wallet is leeg", "geen aanbod voor bedrijven"
	for _, down := range []bool{false, true} {
		f := &fake{state: demo.State{Open: true}}
		if down {
			f.err = errors.New("unreachable")
		}
		page := request(t, f, http.MethodGet, "/companies/installatie", nil).Body.String()
		if strings.Contains(page, wallet) == down || strings.Contains(page, offers) == down || strings.Contains(page, "niet bereikbaar") != down {
			t.Errorf("down %v: the page mixes up an outage and an empty wallet", down)
		}
	}
}

// box has one message, for the first company.
type box struct{ err error }

func (b box) Messages(_ context.Context, euid string) ([]mailbox.Message, error) {
	if b.err != nil || euid != demo.Companies[0].EUID {
		return nil, b.err
	}
	return []mailbox.Message{{ID: "m1@domibus.eu", Sender: "demo-authority", Received: time.Date(2026, 12, 28, 14, 0, 0, 0, time.UTC)}}, nil
}

func (b box) Document(_ context.Context, euid, id string) ([]byte, error) {
	if euid != demo.Companies[0].EUID || id != "m1@domibus.eu" {
		return nil, mailbox.ErrUnknown
	}
	return []byte("%PDF"), b.err
}

func TestTheMailboxIsShownNextToTheWallet(t *testing.T) {
	const title, link = "Postbus voor aangetekende berichten", "/companies/installatie/messages/m1@domibus.eu"
	show := func(b web.Mailbox, path string) *httptest.ResponseRecorder {
		return requestWith(t, &fake{state: demo.State{Open: true}}, b, http.MethodGet, path, nil)
	}
	if page := show(nil, "/companies/installatie").Body.String(); strings.Contains(page, title) {
		t.Error("a mailbox without a mailbox service")
	}
	if page := show(box{}, "/companies/installatie").Body.String(); !strings.Contains(page, "Testoverheid") || !strings.Contains(page, "28-12-2026 15:00") || !strings.Contains(page, link) {
		t.Error("the message is not on the page")
	}
	if page := show(box{}, "/companies/beheer").Body.String(); !strings.Contains(page, "nog geen berichten") {
		t.Error("another company does not have an empty mailbox")
	}
	down := show(box{err: errors.New("unreachable")}, "/companies/installatie")
	if page := down.Body.String(); down.Code != http.StatusOK || !strings.Contains(page, "De postbus is nu niet bereikbaar") || strings.Contains(page, "nog geen berichten") || !strings.Contains(page, "De wallet is leeg") {
		t.Errorf("%d: an outage of the mailbox looks like an empty one, or takes the wallet along", down.Code)
	}
	if w := show(box{}, link); w.Code != http.StatusOK || w.Body.String() != "%PDF" || !strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment") {
		t.Errorf("document: %d %q %q", w.Code, w.Body, w.Header().Get("Content-Disposition"))
	}
	if w := show(box{}, "/companies/beheer/messages/m1@domibus.eu"); w.Code != http.StatusNotFound {
		t.Errorf("the document of another company: %d", w.Code)
	}
}
