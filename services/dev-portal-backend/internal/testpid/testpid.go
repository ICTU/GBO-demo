// Package testpid lets a tester put a test PID in an EUDI wallet: it offers
// the BRP mock persons and asks the own credential issuer for a
// pre-authorized offer of the test PID for one of them.
//
// Demo shortcut: anyone who reaches the portal gets a test PID for any of
// these persons. The service is only wired when the deployment sets the
// issuer's offer URL, which the local demo does and a shared environment
// does not. A real deployment issues no PID on request at all.
package testpid

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// The test PID provider of the own credential issuer, on the profile the
// EUDI wallets use. The NL Wallet takes its PID from its own issuer.
const (
	Profile         = "eudi"
	Provider        = "test-pid"
	ConfigurationID = "test-pid-pid"
	// MDocConfigurationID is the test PID as an ISO mdoc. The issuer has
	// it only with a Document Signer and an https public URL; it goes in
	// the same offer when the issuer has it.
	MDocConfigurationID = "test-pid-pid-mdoc"
	offerLinkKind       = "openid-credential-offer"
)

// statusLists names the status list of each test PID configuration, as the
// issuer configuration gives it (eudi-adapter provision-test-pid).
var statusLists = map[string]string{ConfigurationID: "pid", MDocConfigurationID: "pid-mdoc"}

// StatusList is the status list of a test PID configuration.
func StatusList(configurationID string) string { return statusLists[configurationID] }

// Person is a test person a PID can be offered for.
type Person struct {
	BSN  string `json:"bsn"`
	Name string `json:"name"`
}

// ParsePersons reads the BRP mock persons, the same file the issuer's
// test-pid-source maps to PIDs, so the list cannot drift from what the
// issuer can issue.
func ParsePersons(data []byte) ([]Person, error) {
	var raw []struct {
		BSN           string `json:"bsn"`
		Voornamen     string `json:"voornamen"`
		Voorvoegsel   string `json:"voorvoegsel"`
		Geslachtsnaam string `json:"geslachtsnaam"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("persons: %w", err)
	}
	seen := map[string]bool{}
	persons := make([]Person, 0, len(raw))
	for i, p := range raw {
		if p.BSN == "" {
			return nil, fmt.Errorf("persons: entry %d has no bsn", i)
		}
		if seen[p.BSN] {
			return nil, fmt.Errorf("persons: bsn %s appears twice", p.BSN)
		}
		seen[p.BSN] = true
		name := strings.Join(strings.Fields(p.Voornamen+" "+p.Voorvoegsel+" "+p.Geslachtsnaam), " ")
		persons = append(persons, Person{BSN: p.BSN, Name: name})
	}
	return persons, nil
}

// OfferRequest is what the issuer needs for a pre-authorized offer.
type OfferRequest struct {
	Profile          string
	ConfigurationIDs []string
	BSN              string
	// Parameters go to the source as they are; the test PID has none.
	Parameters map[string]string
	// Reference is the caller's reference, by which the issuer revokes the
	// credentials of the offer; empty, the offer has none.
	Reference string
}

// Issuer makes pre-authorized offers at the own credential issuer. It
// returns the offer's links by kind, ErrUnreachable when the issuer does
// not answer, and a *Refusal when it answers with an error.
type Issuer interface {
	Offer(ctx context.Context, req OfferRequest) (links map[string]string, err error)
}

// Configurations lists the credential configurations of the test PID
// provider at the issuer. It returns ErrUnreachable and *Refusal as Issuer
// does.
type Configurations interface {
	ConfigurationIDs(ctx context.Context) ([]string, error)
}

// ErrUnreachable is the issuer not answering.
var ErrUnreachable = errors.New("issuer unreachable")

// Refusal is the issuer's error answer, to an offer or a revocation. Code
// is its error code, empty when the answer carried none.
type Refusal struct {
	Status int
	Code   string
}

func (r *Refusal) Error() string {
	return fmt.Sprintf("issuer refused: %d %s", r.Status, r.Code)
}

// Error is why no offer was made. Its value is the code the portal shows a
// message for.
type Error string

func (e Error) Error() string { return string(e) }

const (
	ErrUnknownPerson Error = "unknown_person"
	// ErrUnknownConfiguration is a configuration that is not the test
	// PID's.
	ErrUnknownConfiguration Error = "unknown_configuration"
	ErrNotConfigured        Error = "test_pid_not_configured"
	ErrNoData               Error = "no_data"
	ErrSourceUnavailable    Error = "source_unavailable"
	ErrBadSourceData        Error = "bad_source_data"
	ErrIssuerUnavailable    Error = "issuer_unavailable"
	ErrIssuer               Error = "issuer_error"
)

// Service offers test PIDs for the test persons.
type Service struct {
	persons []Person
	known   map[string]bool
	issuer  Issuer
	configs Configurations
}

// WithConfigurations has the offer take the mdoc too when the issuer has
// it. Without it an offer is the SD-JWT VC only.
func (s *Service) WithConfigurations(c Configurations) *Service {
	s.configs = c
	return s
}

func New(persons []Person, issuer Issuer) *Service {
	known := make(map[string]bool, len(persons))
	for _, p := range persons {
		known[p.BSN] = true
	}
	return &Service{persons: persons, known: known, issuer: issuer}
}

// Persons are the test persons, in the order of the mock.
func (s *Service) Persons() []Person { return s.persons }

// Offered is an offer the issuer made: the link a wallet scans and the
// configurations it offers.
type Offered struct {
	Link             string
	ConfigurationIDs []string
}

// Offer makes a pre-authorized offer of the test PID for the person with
// this BSN. Only test persons get one: any other BSN is refused before the
// issuer is asked. A reference, when given, lets the credentials of the
// offer be revoked. With a configuration the offer has only that one, as a
// test card that follows one type asks; without, it has the SD-JWT VC and,
// when the issuer has it, the mdoc.
func (s *Service) Offer(ctx context.Context, bsn, reference, configuration string) (Offered, error) {
	if !s.known[bsn] {
		return Offered{}, ErrUnknownPerson
	}
	if configuration != "" {
		if _, ok := statusLists[configuration]; !ok {
			return Offered{}, ErrUnknownConfiguration
		}
		return s.offer(ctx, bsn, reference, []string{configuration})
	}
	ids := []string{ConfigurationID}
	if s.configs != nil {
		// Asked per offer: the issuer has the mdoc after a restart with
		// another configuration, or no longer.
		configured, err := s.configs.ConfigurationIDs(ctx)
		if err != nil {
			return Offered{}, Reason(err)
		}
		if slices.Contains(configured, MDocConfigurationID) {
			ids = append(ids, MDocConfigurationID)
		}
	}
	return s.offer(ctx, bsn, reference, ids)
}

func (s *Service) offer(ctx context.Context, bsn, reference string, ids []string) (Offered, error) {
	links, err := s.issuer.Offer(ctx, OfferRequest{Profile: Profile, ConfigurationIDs: ids, BSN: bsn, Reference: reference})
	if err != nil {
		return Offered{}, Reason(err)
	}
	link, err := OfferLink(links)
	if err != nil {
		return Offered{}, err
	}
	return Offered{Link: link, ConfigurationIDs: ids}, nil
}

// OfferLink is the link of an offer the issuer made, by which a wallet
// takes it.
func OfferLink(links map[string]string) (string, error) {
	link := links[offerLinkKind]
	if link == "" {
		return "", fmt.Errorf("%w: the offer has no %s link", ErrIssuer, offerLinkKind)
	}
	return link, nil
}

// Reason translates the issuer's failure into why no offer was made, and
// keeps the issuer's own error for the log.
func Reason(err error) error {
	if errors.Is(err, ErrUnreachable) {
		return fmt.Errorf("%w: %w", ErrIssuerUnavailable, err)
	}
	var refusal *Refusal
	if !errors.As(err, &refusal) {
		return fmt.Errorf("%w: %w", ErrIssuer, err)
	}
	var why Error
	switch refusal.Code {
	case "unknown_configuration", "unknown_profile":
		why = ErrNotConfigured
	case "no_data":
		why = ErrNoData
	case "source_unavailable":
		why = ErrSourceUnavailable
	case "bad_source_data":
		why = ErrBadSourceData
	default:
		why = ErrIssuer
	}
	return fmt.Errorf("%w: %w", why, err)
}
