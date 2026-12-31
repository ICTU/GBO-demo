package issuance

import (
	"context"
	"encoding/json"
	"fmt"

	"gbo-demo/oid4vc-kit/mdoc"
	"gbo-demo/oid4vc-kit/oid4vci"
)

// Preview is the response of the NL credential preview endpoint. It is not
// part of OpenID4VCI: the NL Wallet shows these values to the user before
// it asks for the credentials, and refuses a credential that differs.
type Preview struct {
	CredentialPreviews []CredentialPreview `json:"credential_previews"`
}

// CredentialPreview previews one credential identifier.
type CredentialPreview struct {
	CredentialID string         `json:"credential_id"`
	ConfigID     string         `json:"config_id"`
	Format       string         `json:"format"`
	Payload      map[string]any `json:"credential_payload"`
}

// CredentialPreview returns the previews for a Bearer access token. Only
// KindNL profiles have this endpoint; the NL Wallet calls it without DPoP.
func (s *Service) CredentialPreview(ctx context.Context, t Target, authorization string) (Preview, error) {
	prov, p, err := s.resolve(t)
	if err != nil {
		return Preview{}, err
	}
	if p.Kind != KindNL {
		return Preview{}, ErrUnknownProfile
	}
	token, session, err := s.authorize(ctx, t, authorization, "Bearer")
	if err != nil {
		return Preview{}, err
	}
	// The preview accepts the DPoP-bound token without DPoP, because the NL
	// Wallet calls it so; that makes the token a bearer token here (RFC
	// 9449 section 7.2 forbids this). It answers once per token, to limit
	// what a leaked token discloses.
	if first, err := s.onetime.FirstUse(ctx, kindPreview, token.Hash, token.ExpiresAt, s.now()); err != nil {
		return Preview{}, err
	} else if !first {
		return Preview{}, refuse(oid4vci.ErrInvalidRequest, "the preview has been fetched already with this access token")
	}
	out := Preview{CredentialPreviews: []CredentialPreview{}}
	for _, d := range session.Documents {
		if d.Claims == nil {
			continue // issued already
		}
		c, err := s.documentConfiguration(prov, p, d)
		if err != nil {
			return Preview{}, err
		}
		// The validity as the credential request will set it: the NL
		// Wallet refuses a credential that differs from its preview. Only
		// the WIA can shorten a PID here: the key attestation comes with the
		// credential request. A PID (the test PID) that a key attestation
		// shortens further is refused by the wallet, and so is an mdoc that
		// is issued after a midnight (UTC) that its preview came before.
		if d.NotBefore, d.Expires, _, err = s.copyValidity(prov, c, d.NotBefore, d.Expires, token.WIAStatus, nil, s.now()); err != nil {
			return Preview{}, err
		}
		payload := map[string]any{
			"vct": c.attestationType(),
			"nbf": d.NotBefore.Unix(),
			"exp": d.Expires.Unix(),
		}
		claims, err := previewClaims(prov, s.Identifier(t), c, d)
		if err != nil {
			return Preview{}, err
		}
		for k, v := range claims {
			tagged, err := tagAttribute(v)
			if err != nil {
				return Preview{}, refuse(oid4vci.ErrServerError, err.Error())
			}
			payload[k] = tagged
		}
		out.CredentialPreviews = append(out.CredentialPreviews, CredentialPreview{
			CredentialID: d.CredentialID, ConfigID: d.ConfigurationID, Format: c.format(), Payload: payload,
		})
	}
	return out, nil
}

// previewClaims are the attributes of d's preview: those of the SD-JWT VC,
// or the data elements of the mdoc in an object per namespace.
func previewClaims(prov *provider, id string, c CredentialConfiguration, d Document) (map[string]any, error) {
	if !c.isMDoc() {
		// Only the NL Wallet gets here, so iss is always empty.
		_, claims := credentialContent(prov, id, c, d, true)
		return claims, nil
	}
	items, err := mdocItems(c, d.Claims, d.Expires)
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	for _, item := range items {
		elements, ok := out[item.NameSpace].(map[string]any)
		if !ok {
			elements = map[string]any{}
			out[item.NameSpace] = elements
		}
		elements[item.ID] = item.Value
	}
	return out, nil
}

// tagAttribute writes a JSON or mdoc value as the NL Wallet's tagged Attribute
// ({"type": ..., "value": ...}), recursively.
func tagAttribute(v any) (map[string]any, error) {
	switch t := v.(type) {
	case nil:
		return map[string]any{"type": "null"}, nil
	case string:
		return map[string]any{"type": "text", "value": t}, nil
	case mdoc.FullDate:
		return map[string]any{"type": "date", "value": t.String()}, nil
	case bool:
		return map[string]any{"type": "bool", "value": t}, nil
	case float64, int, int64, json.Number:
		return map[string]any{"type": "number", "value": t}, nil
	case []any:
		items := make([]any, len(t))
		for i, e := range t {
			tagged, err := tagAttribute(e)
			if err != nil {
				return nil, err
			}
			items[i] = tagged
		}
		return map[string]any{"type": "array", "value": items}, nil
	case map[string]any:
		obj := map[string]any{}
		for k, e := range t {
			tagged, err := tagAttribute(e)
			if err != nil {
				return nil, err
			}
			obj[k] = tagged
		}
		return map[string]any{"type": "object", "value": obj}, nil
	default:
		return nil, fmt.Errorf("attribute of type %T cannot be previewed", v)
	}
}
