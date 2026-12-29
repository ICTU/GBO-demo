// Package lifecycle is the credential lifecycle block of the developer
// portal: the batch, validity and refresh settings of the own credential
// issuer, its test clock, the timeline of the wallet sessions and the
// wallet provider status of their WIA and key attestations. The
// portal changes nothing itself: it hands each call to the issuer's demo
// API, which decides what is valid and answers with its own codes.
package lifecycle

import (
	"context"
	"errors"
	"net/http"
	"net/url"
)

// Issuer is the issuer's demo API (/demo/ on its internal port). It answers
// with the issuer's own status and JSON body, refusals included.
type Issuer interface {
	Call(ctx context.Context, method, path string, body []byte) (Answer, error)
}

// Answer is the issuer's answer, passed back as it is.
type Answer struct {
	Status int
	Body   []byte
}

var (
	// ErrIssuerUnavailable is an issuer that cannot be reached or answered
	// in part.
	ErrIssuerUnavailable = errors.New("issuer_unavailable")
	// ErrUnknownChange is a change the demo API does not have: a method
	// other than PUT or DELETE, or a setting other than validity or refresh.
	ErrUnknownChange = errors.New("unknown_change")
)

// Settings of a configuration that have a path of their own.
var settings = map[string]bool{"validity": true, "refresh": true}

// Service passes the block's calls on to the issuer.
type Service struct {
	issuer Issuer
	// round has the issuer check every PID copy: it reads a status list
	// per wallet provider, each with its own time-out, so it may take
	// longer than the other calls.
	round Issuer
}

// New returns the block for issuer.
func New(issuer Issuer) *Service {
	return &Service{issuer: issuer, round: issuer}
}

// WithRound has the round of checks go through round, a client with a
// longer time-out.
func (s *Service) WithRound(round Issuer) *Service {
	s.round = round
	return s
}

// Settings are the settings in force, with the test clock.
func (s *Service) Settings(ctx context.Context) (Answer, error) {
	return s.issuer.Call(ctx, http.MethodGet, "/demo/settings", nil)
}

// Events are the events of the wallet sessions the issuer still keeps.
func (s *Service) Events(ctx context.Context) (Answer, error) {
	return s.issuer.Call(ctx, http.MethodGet, "/demo/events", nil)
}

// Provider sets (PUT) or resets (DELETE) the batch size of a provider.
func (s *Service) Provider(ctx context.Context, method, provider string, body []byte) (Answer, error) {
	return s.change(ctx, method, "/demo/settings/providers/"+url.PathEscape(provider), body)
}

// Configuration sets or resets a setting of an attestation type: its reuse
// policy when setting is empty, else validity or refresh.
func (s *Service) Configuration(ctx context.Context, method, configuration, setting string, body []byte) (Answer, error) {
	path := "/demo/settings/configurations/" + url.PathEscape(configuration)
	if setting != "" {
		if !settings[setting] {
			return Answer{}, ErrUnknownChange
		}
		path += "/" + setting
	}
	return s.change(ctx, method, path, body)
}

// Clock moves the test clock ahead (PUT) or back to the real time (DELETE).
func (s *Service) Clock(ctx context.Context, method string, body []byte) (Answer, error) {
	return s.change(ctx, method, "/demo/clock", body)
}

// WalletStatus lists the wallet provider status entries the issuer treats
// as revoked for the demo.
func (s *Service) WalletStatus(ctx context.Context) (Answer, error) {
	return s.issuer.Call(ctx, http.MethodGet, "/demo/wallet-status", nil)
}

// WalletStatusOverride marks the WIA or key attestation entries of a
// wallet session as revoked, or lifts the mark.
func (s *Service) WalletStatusOverride(ctx context.Context, body []byte) (Answer, error) {
	return s.issuer.Call(ctx, http.MethodPut, "/demo/wallet-status/overrides", body)
}

// CheckWallets has the issuer check every PID copy against the wallet
// provider status lists now.
func (s *Service) CheckWallets(ctx context.Context) (Answer, error) {
	return s.round.Call(ctx, http.MethodPost, "/demo/wallet-status/check", nil)
}

// change passes a PUT with its body, or a DELETE, on.
func (s *Service) change(ctx context.Context, method, path string, body []byte) (Answer, error) {
	switch method {
	case http.MethodPut:
		return s.issuer.Call(ctx, method, path, body)
	case http.MethodDelete:
		return s.issuer.Call(ctx, method, path, nil)
	}
	return Answer{}, ErrUnknownChange
}
