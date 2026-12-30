// Package demo is the walk through the demo: a company with its business
// wallet, and the attestation it gets with its EBWOID. The wallet, the
// register and GBO are behind interfaces.
package demo

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/go-jose/go-jose/v4"
)

// Company is a made-up company of the test register.
type Company struct {
	Key, Name, EUID string
	// Shows says what the demo shows with this company.
	Shows string
}

// Companies are those of the mock Belastingdienst
// (services/graphql-server/mockdata/companies.json), and one of another
// business register.
var Companies = []Company{
	{"installatie", "Voorbeeld Installatietechniek B.V.", "NLNHR.00000001", "heeft een btw-nummer"},
	{"handelshuis", "Voorbeeld Handelshuis B.V.", "NLNHR.00000002", "btw-registratie is beëindigd"},
	{"beheer", "Voorbeeld Beheer B.V.", "NLNHR.00000003", "nooit een btw-nummer gehad"},
	{"buitenland", "Beispiel Handel GmbH", "DEK1101R.HRB000001", "ingeschreven in een ander land"},
}

// Card is an attestation in the wallet.
type Card struct {
	Type string
	// Bound is whether the attestation is bound to a key of the wallet.
	Bound  bool
	Claims []Claim
}

type Claim struct{ Name, Value string }

// Offer is an attestation GBO offers to companies. Link starts the
// disclosure of the EBWOID in a business wallet, Type is the vct of the
// attestation.
type Offer struct{ Key, Type, Label, Description, Source, Link string }

// Wallet is the business wallet.
type Wallet interface {
	// Create makes an empty wallet and returns its id and public key.
	Create(ctx context.Context) (id string, key jose.JSONWebKey, err error)
	Import(ctx context.Context, id, credential string) error
	// Present answers a presentation request with what it asks for, and
	// returns the page the verifier sends the user to.
	Present(ctx context.Context, id, link string) (redirect string, err error)
	Decline(ctx context.Context, id, link string) error
	Receive(ctx context.Context, id, offer string) error
	Cards(ctx context.Context, id string) ([]Card, error)
}

// Register issues EBWOIDs.
type Register interface {
	Issue(euid, name string, holder jose.JSONWebKey) (credential string, number int, err error)
	Revoke(number int)
}

// GBO is the public side of the credential issuer.
type GBO interface {
	Offers(ctx context.Context) ([]Offer, error)
	// CardOffer reads the page after a disclosure: the offer behind its
	// button, or ErrNoData when it says that the source has nothing.
	CardOffer(ctx context.Context, page string) (string, error)
}

var (
	ErrNoData  = errors.New("the source has no data for this company")
	ErrRefused = errors.New("the issuer refused the EBWOID")
	ErrUnknown = errors.New("no such company, wallet or offer")
	// ErrReplaced means that the company got another wallet since the page
	// that asks for the step was made. That page showed what is in the old one.
	ErrReplaced = errors.New("the company has another wallet by now")
)

type holding struct {
	wallet  string
	ebwoid  int
	revoked bool
}

// Demo keeps one wallet per company, in memory.
type Demo struct {
	wallet   Wallet
	register Register
	gbo      GBO

	mu   sync.Mutex
	held map[string]holding
}

func New(w Wallet, r Register, g GBO) *Demo {
	return &Demo{wallet: w, register: r, gbo: g, held: map[string]holding{}}
}

// Find returns the company with the given key.
func Find(key string) (Company, bool) {
	for _, c := range Companies {
		if c.Key == key {
			return c, true
		}
	}
	return Company{}, false
}

// Open gives the company a new wallet with its EBWOID, in place of the one the
// page showed, if any.
func (d *Demo) Open(ctx context.Context, company, wallet string) error {
	c, ok := Find(company)
	if !ok {
		return ErrUnknown
	}
	if _, err := d.shown(company, wallet); errors.Is(err, ErrReplaced) {
		return err
	}
	id, key, err := d.wallet.Create(ctx)
	if err != nil {
		return fmt.Errorf("create the wallet: %w", err)
	}
	credential, number, err := d.register.Issue(c.EUID, c.Name, key)
	if err != nil {
		return fmt.Errorf("issue the EBWOID: %w", err)
	}
	if err := d.wallet.Import(ctx, id, credential); err != nil {
		return fmt.Errorf("put the EBWOID in the wallet: %w", err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if h, ok := d.held[company]; ok && h.wallet != wallet {
		return ErrReplaced
	}
	d.held[company] = holding{wallet: id, ebwoid: number}
	return nil
}

func (d *Demo) holding(company string) (holding, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	h, ok := d.held[company]
	return h, ok
}

// shown returns the holding of company if it is of the wallet the page showed.
func (d *Demo) shown(company, wallet string) (holding, error) {
	h, ok := d.holding(company)
	return h, check(h, ok, wallet)
}

func check(h holding, ok bool, wallet string) error {
	switch {
	case !ok:
		return ErrUnknown
	case h.wallet != wallet:
		return ErrReplaced
	}
	return nil
}

// State is what the page of a company shows.
type State struct {
	Company Company
	// Wallet names the wallet shown; a step has to name the same one.
	Wallet string
	// Open is whether the company has a wallet yet.
	Open, Revoked bool
	Cards         []Card
	Offers        []Offer
}

func (d *Demo) State(ctx context.Context, company string) (State, error) {
	c, ok := Find(company)
	if !ok {
		return State{}, ErrUnknown
	}
	h, open := d.holding(company)
	if !open {
		return State{Company: c}, nil
	}
	out := State{Company: c, Wallet: h.wallet, Open: true, Revoked: h.revoked}
	var err error
	if out.Cards, err = d.wallet.Cards(ctx, h.wallet); err != nil {
		return out, fmt.Errorf("read the wallet: %w", err)
	}
	if out.Offers, err = d.gbo.Offers(ctx); err != nil {
		return out, fmt.Errorf("read the offers: %w", err)
	}
	return out, nil
}

// RevokeEBWOID has the register revoke the company's EBWOID; the wallet
// keeps it.
func (d *Demo) RevokeEBWOID(company, wallet string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	h, ok := d.held[company]
	if err := check(h, ok, wallet); err != nil {
		return err
	}
	d.register.Revoke(h.ebwoid)
	h.revoked = true
	d.held[company] = h
	return nil
}

func (d *Demo) offer(ctx context.Context, key string) (Offer, error) {
	offers, err := d.gbo.Offers(ctx)
	if err != nil {
		return Offer{}, fmt.Errorf("read the offers: %w", err)
	}
	for _, o := range offers {
		if o.Key == key {
			return o, nil
		}
	}
	return Offer{}, ErrUnknown
}

// Get shows the EBWOID to GBO and puts the attestation in the wallet. Where
// a person would press the button on the issuer's page, the demo follows it.
func (d *Demo) Get(ctx context.Context, company, wallet, offer string) error {
	h, err := d.shown(company, wallet)
	if err != nil {
		return err
	}
	o, err := d.offer(ctx, offer)
	if err != nil {
		return err
	}
	page, err := d.wallet.Present(ctx, h.wallet, o.Link)
	if err != nil {
		return fmt.Errorf("show the EBWOID: %w", err)
	}
	link, err := d.gbo.CardOffer(ctx, page)
	if err != nil {
		return err
	}
	if err := d.wallet.Receive(ctx, h.wallet, link); err != nil {
		return fmt.Errorf("receive the attestation: %w", err)
	}
	// The attestation is in the old wallet, so ErrReplaced would say too
	// little: that nothing was shared.
	if _, err := d.shown(company, wallet); err != nil {
		return errors.New("the company got a new wallet in the meantime")
	}
	return nil
}

// Decline refuses to show the EBWOID.
func (d *Demo) Decline(ctx context.Context, company, wallet, offer string) error {
	h, err := d.shown(company, wallet)
	if err != nil {
		return err
	}
	o, err := d.offer(ctx, offer)
	if err != nil {
		return err
	}
	return d.wallet.Decline(ctx, h.wallet, o.Link)
}
