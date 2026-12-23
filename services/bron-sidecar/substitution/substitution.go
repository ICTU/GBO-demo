// Package substitution resolves the subject of a source request. Under a
// consent it puts the citizen of that consent in the placeholder's place.
//
// A consent-based request carries no identifier of the citizen. The consent
// token carries encrypted values per party, and the query names its subject
// with a placeholder for the form the source's API takes: IdentityPlaceholder
// for the BSN, PseudonymPlaceholder for the source's own pseudonym. The PDP
// decides on the request as it was sent. Only after its allow does the request
// reach this code, which takes the value of that form made for this source out
// of the token, has the source's own decryption component read it, and
// replaces the placeholder with what it reads.
//
// The package imports no transport library. The decryption component is a
// port, Decrypter, so that the substitution can move to wherever "after the
// allow" is enforced without taking an HTTP client along.
package substitution

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// The placeholders a consent-based query names its subject with.
const (
	// IdentityPlaceholder asks for the BSN of the citizen of the consent.
	IdentityPlaceholder = "consent:identity"
	// PseudonymPlaceholder asks for this source's own pseudonym of the
	// citizen of the consent.
	PseudonymPlaceholder = "consent:pseudonym"
)

// Identity is what the source reads from the identity made for it.
type Identity struct {
	BSN string
	// Recipient is the OIN of the party the value was made for, as the value
	// itself says and BSNk signed.
	Recipient string
}

// Pseudonym is what the source reads from the pseudonym made for it.
type Pseudonym struct {
	// Value is the source's own pseudonym of the citizen, in the form the
	// source stores it.
	Value string
	// Recipient is the OIN of the party the value was made for, as the value
	// itself says and BSNk signed.
	Recipient string
}

// Decrypter is the source's own decryption component seen from the core. It
// reads a value with the source's keys and without calling BSNk.
type Decrypter interface {
	Identity(ctx context.Context, value string) (Identity, error)
	Pseudonym(ctx context.Context, value string) (Pseudonym, error)
}

// Substituter resolves the one configured subject variable of a request.
type Substituter struct {
	// OwnOIN is the OIN of this source: the party whose value is taken from
	// the token, and the only recipient a value is accepted for.
	OwnOIN string
	// Variable is the GraphQL variable that names the subject.
	Variable  string
	Decrypter Decrypter
}

// Result is a request ready to be forwarded.
type Result struct {
	// Body is the request body, with the placeholder replaced where the
	// request named its subject with it.
	Body []byte
	// Subject is the BSN or source pseudonym sent to the source, empty when
	// the request names no subject. Only its logbook-local pseudonym may
	// appear in a record.
	Subject string
	// ConsentID is the consent the token is for. It is filled as soon as the
	// token could be read, also when Apply fails after that.
	ConsentID string
}

// The ways a request is refused. Each leaves the request unforwarded.
var (
	// ErrSubjectList applies with and without a consent token.
	ErrSubjectList = errors.New("the configured variable must name a single subject")
	// ErrToken means the consent token could not be read.
	ErrToken = errors.New("the consent token cannot be read")
	// ErrNoValue means the token carries no value for this source in the
	// form the request asks for.
	ErrNoValue = errors.New("the consent token carries no encrypted value for this source in the requested form")
	// ErrLiteralSubject means the request names its subject with a value of
	// its own. Under a consent the subject comes from the token alone.
	ErrLiteralSubject = errors.New("under a consent token the subject must be a placeholder")
	// ErrRecipient means the value turned out to be made for another party.
	ErrRecipient = errors.New("the encrypted value was made for another party")
	// ErrBody means the request body is not a GraphQL request.
	ErrBody = errors.New("the request body is not a GraphQL request")
)

// claims is what the substitution reads from the consent token. The token is
// not verified here: the PDP verified it on this same request, and this code
// runs only after its allow.
type claims struct {
	ConsentID        string `json:"consent_id"`
	EncryptedSubject map[string]struct {
		Identity  *encryptedValue `json:"identity"`
		Pseudonym *encryptedValue `json:"pseudonym"`
	} `json:"encrypted_subject"`
}

// encryptedValue is one value BSNk made for a party and a version of its keys.
type encryptedValue struct {
	KeySetVersion int    `json:"key_set_version"`
	Value         string `json:"value"`
}

func readToken(token string) (claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return claims{}, fmt.Errorf("%w: not a compact JWT", ErrToken)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return claims{}, fmt.Errorf("%w: %v", ErrToken, err)
	}
	var c claims
	if err := json.Unmarshal(payload, &c); err != nil {
		return claims{}, fmt.Errorf("%w: %v", ErrToken, err)
	}
	return c, nil
}

// Apply reads only the configured variable. Without a token its value is
// already the subject and the body passes through unchanged. Under a
// consent the subject must come from the token, in the form the placeholder
// asks for. An absent variable needs no decryption in either case.
func (s Substituter) Apply(ctx context.Context, body []byte, consentToken string) (Result, error) {
	result := Result{Body: body}
	request, variables, bodyErr := readRequest(body)
	raw, present := variables[s.Variable]
	if len(raw) > 0 && raw[0] == '[' {
		return result, ErrSubjectList
	}

	if consentToken == "" {
		// As before, only a string identifies a subject on the pass-through
		// path. The source handles other invalid inputs.
		if present {
			_ = json.Unmarshal(raw, &result.Subject)
		}
		return result, nil
	}

	token, err := readToken(consentToken)
	if err != nil {
		return result, err
	}
	result.ConsentID = token.ConsentID
	if bodyErr != nil || !present {
		return result, bodyErr
	}

	own := token.EncryptedSubject[s.OwnOIN]
	var placeholder, subject string
	if err := json.Unmarshal(raw, &placeholder); err != nil {
		return result, fmt.Errorf("%w: variable %q", ErrLiteralSubject, s.Variable)
	}
	switch placeholder {
	case IdentityPlaceholder:
		subject, err = s.identity(ctx, own.Identity)
	case PseudonymPlaceholder:
		subject, err = s.pseudonym(ctx, own.Pseudonym)
	default:
		return result, fmt.Errorf("%w: variable %q", ErrLiteralSubject, s.Variable)
	}
	if err != nil {
		return result, err
	}

	variables[s.Variable], _ = json.Marshal(subject)
	request["variables"], _ = json.Marshal(variables)
	substituted, err := json.Marshal(request)
	if err != nil {
		return result, fmt.Errorf("%w: %v", ErrBody, err)
	}
	result.Body, result.Subject = substituted, subject
	return result, nil
}

// Keep the other variables and request members as raw JSON so that replacing
// the subject does not change their values.
func readRequest(body []byte) (request, variables map[string]json.RawMessage, err error) {
	if err := json.Unmarshal(body, &request); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrBody, err)
	}
	if raw, present := request["variables"]; present {
		if err := json.Unmarshal(raw, &variables); err != nil {
			return nil, nil, fmt.Errorf("%w: variables: %v", ErrBody, err)
		}
	}
	return request, variables, nil
}

// identity reads the BSN from the identity the token carries for this
// source.
func (s Substituter) identity(ctx context.Context, encrypted *encryptedValue) (string, error) {
	if encrypted == nil || encrypted.Value == "" {
		return "", fmt.Errorf("%w: no encrypted identity", ErrNoValue)
	}
	identity, err := s.Decrypter.Identity(ctx, encrypted.Value)
	if err != nil {
		return "", fmt.Errorf("decrypt the identity: %w", err)
	}
	// The token's key says whom a value is for, but only the value itself,
	// which BSNk signed, is evidence of it.
	if identity.Recipient != s.OwnOIN {
		return "", fmt.Errorf("%w: %s", ErrRecipient, identity.Recipient)
	}
	if identity.BSN == "" {
		return "", errors.New("decrypt the identity: the decryption component returned no BSN")
	}
	return identity.BSN, nil
}

// pseudonym reads this source's pseudonym of the citizen from the pseudonym
// the token carries for this source.
func (s Substituter) pseudonym(ctx context.Context, encrypted *encryptedValue) (string, error) {
	if encrypted == nil || encrypted.Value == "" {
		return "", fmt.Errorf("%w: no encrypted pseudonym", ErrNoValue)
	}
	pseudonym, err := s.Decrypter.Pseudonym(ctx, encrypted.Value)
	if err != nil {
		return "", fmt.Errorf("decrypt the pseudonym: %w", err)
	}
	if pseudonym.Recipient != s.OwnOIN {
		return "", fmt.Errorf("%w: %s", ErrRecipient, pseudonym.Recipient)
	}
	if pseudonym.Value == "" {
		return "", errors.New("decrypt the pseudonym: the decryption component returned no pseudonym")
	}
	return pseudonym.Value, nil
}
