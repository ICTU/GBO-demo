// Package register talks to the consent register, which stores a portal-scoped
// subject reference and sees the encrypted values per party only transiently
// while issuing a signed token.
// There is no method here that accepts a BSN, and there must never be one.
//
// The adapter translates representations; it does not decide outcomes. No
// time.Now(), no comparison against "REVOKED", no notion of who is calling.
// If that logic appears in this file, it is a bug — it belongs in the consent
// package.
package register

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"gbo-demo/consent-portal-backend/consent"
	"gbo-demo/consent-portal-backend/upstream"
)

// Client implements consent.Store over HTTP.
type Client struct {
	Base   string
	Caller upstream.Caller
}

func (c Client) Create(ctx context.Context, d consent.Draft) (consent.Record, error) {
	var out struct {
		ConsentID    string    `json:"consent_id"`
		ConsentToken string    `json:"consent_token"`
		ExpiresAt    time.Time `json:"expires_at"`
		RefreshToken string    `json:"refresh_token"`
	}
	// The encrypted values are transient token material. subject_ref is the
	// only subject value the consent register persists and returns.
	encrypted := encryptedSubjects(d.Subjects)
	body := map[string]any{
		"encrypted_subject":  encrypted,
		"subject_ref":        string(d.SubjectRef),
		"dienstverlener_oin": d.DienstverlenerOIN,
		"scopes":             d.Scopes,
		"scope_entries":      d.ScopeEntries,
		"use_case":           d.UseCase,
		"validity_seconds":   d.ValiditySeconds,
	}
	if d.ClientPeer != "" {
		body["client_peer"] = string(d.ClientPeer)
	}
	_, err := c.Caller.DoPrivate(ctx, "Create Consent", http.MethodPost, c.Base+"/consents", body, &out)
	if err != nil {
		return consent.Record{}, err
	}
	if out.ExpiresAt.IsZero() {
		return consent.Record{}, errors.New("the register sent no expires_at for the consent token")
	}
	return consent.Record{
		ID:             out.ConsentID,
		SubjectRef:     d.SubjectRef,
		Token:          out.ConsentToken,
		TokenExpiresAt: out.ExpiresAt,
		RefreshToken:   out.RefreshToken,
	}, nil
}

// encryptedSubjects is the register's form of the values per party: an
// object keyed by the OIN of the party each value is for.
func encryptedSubjects(subjects []consent.EncryptedSubject) map[string]any {
	encrypted := make(map[string]any, len(subjects))
	for _, subject := range subjects {
		values := map[string]any{
			"pseudonym": map[string]any{"key_set_version": subject.Party.KeySetVersion, "value": subject.Pseudonym},
		}
		if subject.Identity != "" {
			values["identity"] = map[string]any{"key_set_version": subject.Party.KeySetVersion, "value": subject.Identity}
		}
		encrypted[subject.Party.OIN] = values
	}
	return encrypted
}

// CheckRefresh asks the register whether refreshToken may be used by client,
// and for the consent it stands for, without any encrypted value. The
// register's refusals become consent.ErrInvalidGrant and
// consent.ErrInvalidScope (refusedRefresh).
func (c Client) CheckRefresh(ctx context.Context, refreshToken string, client consent.PeerID, scopes []string) (consent.RefreshGrant, error) {
	var out struct {
		ConsentID         string               `json:"consent_id"`
		SubjectRef        string               `json:"subject_ref"`
		DienstverlenerOIN string               `json:"dienstverlener_oin"`
		Scopes            []string             `json:"scopes"`
		ScopeEntries      []consent.ScopeEntry `json:"scope_entries"`
	}
	_, err := c.Caller.DoPrivate(ctx, "Check Refresh Token", http.MethodPost, c.Base+"/proofs/refresh/check",
		refreshBody(refreshToken, client, scopes), &out)
	if err != nil {
		return consent.RefreshGrant{}, refusedRefresh(err)
	}
	if out.ConsentID == "" || out.SubjectRef == "" {
		return consent.RefreshGrant{}, errors.New("the register sent no consent_id or subject_ref for the refresh token")
	}
	return consent.RefreshGrant{
		ConsentID:         out.ConsentID,
		SubjectRef:        consent.SubjectRef(out.SubjectRef),
		DienstverlenerOIN: out.DienstverlenerOIN,
		Scopes:            out.Scopes,
		ScopeEntries:      out.ScopeEntries,
	}, nil
}

// SignRefresh asks the register to sign a new token of the consent
// refreshToken belongs to, over subjects, the values BSNk made for this
// refresh. The register checks the token again; its refusals become
// consent.ErrInvalidGrant and consent.ErrInvalidScope (refusedRefresh).
func (c Client) SignRefresh(ctx context.Context, refreshToken string, client consent.PeerID, scopes []string, subjects []consent.EncryptedSubject) (consent.Proof, error) {
	body := refreshBody(refreshToken, client, scopes)
	// Transient token material, as in Create.
	body["encrypted_subject"] = encryptedSubjects(subjects)
	var out struct {
		ConsentID    string    `json:"consent_id"`
		ConsentToken string    `json:"consent_token"`
		ExpiresAt    time.Time `json:"expires_at"`
		Scopes       []string  `json:"scopes"`
	}
	_, err := c.Caller.DoPrivate(ctx, "Refresh Consent Token", http.MethodPost, c.Base+"/proofs/refresh", body, &out)
	if err != nil {
		return consent.Proof{}, refusedRefresh(err)
	}
	if out.ConsentToken == "" || out.ExpiresAt.IsZero() {
		return consent.Proof{}, errors.New("the register sent no consent token or no expires_at on a refresh")
	}
	return consent.Proof{ConsentID: out.ConsentID, ConsentToken: out.ConsentToken, ExpiresAt: out.ExpiresAt, Scopes: out.Scopes}, nil
}

func refreshBody(refreshToken string, client consent.PeerID, scopes []string) map[string]any {
	body := map[string]any{"refresh_token": refreshToken, "client_peer": string(client)}
	if len(scopes) > 0 {
		body["scope"] = strings.Join(scopes, " ")
	}
	return body
}

// refusedRefresh translates the register's refusals of a refresh:
// invalid_grant and invalid_scope become consent.ErrInvalidGrant and
// consent.ErrInvalidScope. Anything else, invalid_request included (the
// portal checks what that code stands for before it calls), is the
// register's failure and stays as it is.
func refusedRefresh(err error) error {
	var refused *upstream.StatusError
	if errors.As(err, &refused) && refused.Status == http.StatusBadRequest {
		var answer struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(refused.Body, &answer)
		switch answer.Error {
		case "invalid_grant":
			return fmt.Errorf("%w: the register refused the refresh token", consent.ErrInvalidGrant)
		case "invalid_scope":
			return fmt.Errorf("%w: the scope is not the whole consent", consent.ErrInvalidScope)
		}
	}
	return err
}

func (c Client) ListBySubject(ctx context.Context, subject consent.SubjectRef) ([]consent.Record, error) {
	var raw []map[string]any
	_, err := c.Caller.Do(ctx, "List Consents", http.MethodGet,
		c.Base+"/consents?subject_ref="+url.QueryEscape(string(subject)), nil, &raw)
	if err != nil {
		return nil, err
	}
	recs := make([]consent.Record, 0, len(raw))
	for _, m := range raw {
		recs = append(recs, recordFromRaw(m))
	}
	return recs, nil
}

func (c Client) Get(ctx context.Context, consentID string) (consent.Record, error) {
	var raw map[string]any
	status, err := c.Caller.Do(ctx, "Get Consent", http.MethodGet, c.Base+"/consents/"+consentID, nil, &raw)
	if err != nil {
		if status == http.StatusNotFound {
			return consent.Record{}, consent.ErrNotFound
		}
		return consent.Record{}, err
	}
	return recordFromRaw(raw), nil
}

// PolymorphicFor reads the polymorphic values kept for a citizen. They are
// the portal's alone, so the call card shows no bodies.
func (c Client) PolymorphicFor(ctx context.Context, subject consent.SubjectRef) (consent.Polymorphic, error) {
	var out struct {
		PI string `json:"pi"`
		PP string `json:"pp"`
	}
	status, err := c.Caller.DoPrivate(ctx, "Find polymorphic values", http.MethodGet, c.polymorphicURL(subject), nil, &out)
	if err != nil {
		if status == http.StatusNotFound {
			return consent.Polymorphic{}, consent.ErrNotFound
		}
		return consent.Polymorphic{}, err
	}
	return consent.Polymorphic{PI: out.PI, PP: out.PP}, nil
}

// KeepPolymorphic keeps the polymorphic values of a citizen's first
// activation.
func (c Client) KeepPolymorphic(ctx context.Context, subject consent.SubjectRef, values consent.Polymorphic) error {
	_, err := c.Caller.DoPrivate(ctx, "Keep polymorphic values", http.MethodPut, c.polymorphicURL(subject),
		map[string]string{"pi": values.PI, "pp": values.PP}, nil)
	return err
}

// Uses reads when the consent was used. The register looks the uses up in
// the data usage index; this only translates its answer.
func (c Client) Uses(ctx context.Context, consentID string) (consent.Usage, error) {
	var out struct {
		Uses []struct {
			UsedAt             string `json:"used_at"`
			ServiceProviderOIN string `json:"service_provider_oin"`
			ServiceProvider    string `json:"service_provider"`
			Source             string `json:"source"`
			Activities         []struct {
				Role                        string   `json:"role"`
				Organisation                string   `json:"organisation"`
				URI                         string   `json:"uri"`
				ID                          string   `json:"id"`
				Version                     string   `json:"version"`
				Name                        string   `json:"name"`
				Verantwoordelijke           string   `json:"verantwoordelijke"`
				Doel                        string   `json:"doel"`
				Grondslag                   string   `json:"grondslag"`
				GrondslagSoort              string   `json:"grondslag_soort"`
				CategorieenBetrokkenen      []string `json:"categorieen_betrokkenen"`
				CategorieenPersoonsgegevens []string `json:"categorieen_persoonsgegevens"`
				Ontvangers                  []string `json:"ontvangers"`
			} `json:"activities"`
			Notices []string `json:"notices"`
		} `json:"uses"`
		Notices []struct {
			Kind   string `json:"kind"`
			Source string `json:"source"`
		} `json:"notices"`
	}
	status, err := c.Caller.Do(ctx, "Get Consent Uses", http.MethodGet, c.Base+"/consents/"+url.PathEscape(consentID)+"/uses", nil, &out)
	if err != nil {
		if status == http.StatusNotFound {
			return consent.Usage{}, consent.ErrNotFound
		}
		return consent.Usage{}, err
	}
	usage := consent.Usage{Uses: []consent.Use{}, Notices: []consent.Notice{}}
	for _, u := range out.Uses {
		at, err := time.Parse(time.RFC3339Nano, u.UsedAt)
		if err != nil {
			return consent.Usage{}, fmt.Errorf("the register sent used_at %q: %w", u.UsedAt, err)
		}
		use := consent.Use{UsedAt: at, ServiceProviderOIN: u.ServiceProviderOIN, ServiceProvider: u.ServiceProvider, Source: u.Source,
			Activities: []consent.Activity{}, Notices: []string{}}
		for _, a := range u.Activities {
			use.Activities = append(use.Activities, consent.Activity(a))
		}
		use.Notices = append(use.Notices, u.Notices...)
		usage.Uses = append(usage.Uses, use)
	}
	for _, n := range out.Notices {
		usage.Notices = append(usage.Notices, consent.Notice{Kind: n.Kind, Source: n.Source})
	}
	return usage, nil
}

func (c Client) polymorphicURL(subject consent.SubjectRef) string {
	return c.Base + "/subjects/" + url.PathEscape(string(subject)) + "/polymorphic"
}

func (c Client) Revoke(ctx context.Context, consentID string) error {
	status, err := c.Caller.Do(ctx, "Revoke Consent", http.MethodDelete, c.Base+"/consents/"+consentID, nil, nil)
	if err != nil {
		switch status {
		case http.StatusNotFound:
			return consent.ErrNotFound
		case http.StatusConflict:
			// The register refuses a consent that is no longer active; the
			// status can change between the portal's Get and this call.
			return consent.ErrNotRevocable
		}
		return err
	}
	return nil
}

// recordFromRaw decodes a register record, keeping the original payload so
// the UI still sees fields this service does not model. Parsing a timestamp
// is representation translation, which is why it belongs here; deciding what
// the timestamp means is EffectiveStatus's job, in the core.
func recordFromRaw(raw map[string]any) consent.Record {
	rec := consent.Record{Raw: raw}
	if v, ok := raw["consent_id"].(string); ok {
		rec.ID = v
	}
	if v, ok := raw["status"].(string); ok {
		rec.Status = v
	}
	if v, ok := raw["subject_ref"].(string); ok {
		rec.SubjectRef = consent.SubjectRef(v)
	}
	if v, ok := raw["valid_until"].(string); ok {
		// The register has emitted both layouts; try the stricter one first.
		if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
			rec.ValidUntil = t
		} else if t, err := time.Parse(time.RFC3339, v); err == nil {
			rec.ValidUntil = t
		}
	}
	return rec
}
