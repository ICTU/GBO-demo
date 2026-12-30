package demo_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"

	"gbo-demo/business-wallet-demo/internal/demo"
)

const euidPrefix = "NLNHR."

// The page offers the companies the source knows, with the names it has, and
// one of another register.
func TestTheCompaniesAreThoseOfTheSource(t *testing.T) {
	raw, err := os.ReadFile("../../../graphql-server/mockdata/companies.json")
	if err != nil {
		t.Fatal(err)
	}
	var source []struct {
		Number string `json:"kvkNummer"`
		Name   string `json:"statutaireNaam"`
	}
	if err := json.Unmarshal(raw, &source); err != nil {
		t.Fatal(err)
	}
	var want, got []string
	for _, c := range source {
		want = append(want, euidPrefix+c.Number+" "+c.Name)
	}
	foreign := 0
	for _, c := range demo.Companies {
		if strings.HasPrefix(c.EUID, euidPrefix) {
			got = append(got, c.EUID+" "+c.Name)
		} else {
			foreign++
		}
	}
	if !slices.Equal(got, want) || foreign != 1 {
		t.Errorf("companies %v and %d foreign, want %v and 1", got, foreign, want)
	}
}

// fake is the wallet, the register and GBO in one; steps holds what was
// asked of them.
type fake struct {
	steps      []string
	presentErr error
	cardErr    error
	wallets    int
	receiving  func()
}

func (f *fake) step(s string) { f.steps = append(f.steps, s) }

func (f *fake) Create(context.Context) (string, jose.JSONWebKey, error) {
	f.step("create")
	f.wallets++
	return fmt.Sprintf("w%d", f.wallets), jose.JSONWebKey{}, nil
}
func (f *fake) Import(_ context.Context, id, credential string) error {
	f.step("import " + id + " " + credential)
	return nil
}
func (f *fake) Present(_ context.Context, id, link string) (string, error) {
	f.step("present " + id + " " + link)
	return "page", f.presentErr
}
func (f *fake) Decline(_ context.Context, id, link string) error {
	f.step("decline " + id + " " + link)
	return nil
}
func (f *fake) Receive(_ context.Context, id, offer string) error {
	f.step("receive " + id + " " + offer)
	if f.receiving != nil {
		f.receiving()
	}
	return nil
}
func (f *fake) Cards(context.Context, string) ([]demo.Card, error) { return nil, nil }
func (f *fake) Issue(euid, name string, _ jose.JSONWebKey) (string, int, error) {
	f.step("issue " + euid + " " + name)
	return "ebwoid", 7, nil
}
func (f *fake) Revoke(int) { f.step("revoke") }
func (f *fake) Offers(context.Context) ([]demo.Offer, error) {
	return []demo.Offer{{Key: "vat", Link: "link"}}, nil
}
func (f *fake) CardOffer(_ context.Context, page string) (string, error) {
	f.step("follow " + page)
	return "offer", f.cardErr
}

func opened(t *testing.T, f *fake) *demo.Demo {
	t.Helper()
	d := demo.New(f, f, f)
	if err := d.Open(t.Context(), "installatie", ""); err != nil {
		t.Fatal(err)
	}
	if want := []string{"create", "issue NLNHR.00000001 Voorbeeld Installatietechniek B.V.", "import w1 ebwoid"}; !slices.Equal(f.steps, want) {
		t.Fatalf("steps %v, want %v", f.steps, want)
	}
	f.steps = nil
	return d
}

func TestACompanyGetsTheAttestationWithItsEBWOID(t *testing.T) {
	f := &fake{}
	if err := opened(t, f).Get(t.Context(), "installatie", "w1", "vat"); err != nil {
		t.Fatal(err)
	}
	if want := []string{"present w1 link", "follow page", "receive w1 offer"}; !slices.Equal(f.steps, want) {
		t.Errorf("steps %v, want %v", f.steps, want)
	}
}

func TestNothingIsReceivedWhenTheIssuerGivesNothing(t *testing.T) {
	for name, f := range map[string]*fake{
		"refused": {presentErr: demo.ErrRefused}, "no data": {cardErr: demo.ErrNoData},
	} {
		want := errors.Join(f.presentErr, f.cardErr)
		err := opened(t, f).Get(t.Context(), "installatie", "w1", "vat")
		if err == nil || !errors.Is(want, errors.Unwrap(err)) && !errors.Is(want, err) {
			t.Errorf("%s: %v", name, err)
		}
		if slices.ContainsFunc(f.steps, func(s string) bool { return strings.HasPrefix(s, "receive") }) {
			t.Errorf("%s: %v", name, f.steps)
		}
	}
}

// The attestation then is in the wallet that the page no longer shows.
func TestAWalletReplacedWhileReceivingIsNotASuccess(t *testing.T) {
	f := &fake{}
	d := opened(t, f)
	f.receiving = func() { _ = d.Open(t.Context(), "installatie", "w1") }
	if err := d.Get(t.Context(), "installatie", "w1", "vat"); err == nil {
		t.Error("the page would say that the new wallet has the attestation")
	}
}

// A page left open in another tab shows a wallet the company no longer has, and
// must not act on the new one.
func TestAPageOfAReplacedWalletCannotAct(t *testing.T) {
	f := &fake{}
	d := opened(t, f)
	if err := d.Open(t.Context(), "installatie", "w1"); err != nil {
		t.Fatal(err)
	}
	f.steps = nil
	for _, wallet := range []string{"w1", ""} {
		for name, err := range map[string]error{
			"get": d.Get(t.Context(), "installatie", wallet, "vat"), "decline": d.Decline(t.Context(), "installatie", wallet, "vat"),
			"revoke": d.RevokeEBWOID("installatie", wallet), "open": d.Open(t.Context(), "installatie", wallet),
		} {
			if !errors.Is(err, demo.ErrReplaced) {
				t.Errorf("%s with wallet %q: %v", name, wallet, err)
			}
		}
	}
	state, err := d.State(t.Context(), "installatie")
	if err != nil || state.Wallet != "w2" || state.Revoked || len(f.steps) != 0 {
		t.Errorf("%+v %v, steps %v", state, err, f.steps)
	}
}

// After a restart of the demo there is nothing an old page could replace.
func TestAnOldPageCanOpenAWalletWhenThereIsNone(t *testing.T) {
	f := &fake{}
	if err := demo.New(f, f, f).Open(t.Context(), "installatie", "gone"); err != nil {
		t.Error(err)
	}
}

func TestDecliningSharesNothing(t *testing.T) {
	f := &fake{}
	if err := opened(t, f).Decline(t.Context(), "installatie", "w1", "vat"); err != nil {
		t.Fatal(err)
	}
	if want := []string{"decline w1 link"}; !slices.Equal(f.steps, want) {
		t.Errorf("steps %v, want %v", f.steps, want)
	}
}

func TestACompanyWithoutAWalletGetsNothing(t *testing.T) {
	f := &fake{}
	d := demo.New(f, f, f)
	for name, err := range map[string]error{
		"get": d.Get(t.Context(), "beheer", "", "vat"), "decline": d.Decline(t.Context(), "beheer", "", "vat"),
		"revoke": d.RevokeEBWOID("beheer", ""), "another company": d.Open(t.Context(), "x", ""),
	} {
		if !errors.Is(err, demo.ErrUnknown) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(f.steps) != 0 {
		t.Errorf("steps %v", f.steps)
	}
}
