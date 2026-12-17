// Package oid4vp holds the verifier side of OpenID for Verifiable
// Presentations 1.0 as HAIP 1.0 profiles it: the signed request object a
// wallet fetches by reference, and the verification of the encrypted
// response (direct_post.jwt) with one SD-JWT VC and its key binding, or one
// ISO mdoc and its device signature (appendix B.2). HTTP routes and sessions
// belong to the caller.
package oid4vp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"regexp"
	"time"

	"github.com/go-jose/go-jose/v4"

	"gbo-demo/oid4vc-kit/mdoc"
	"gbo-demo/oid4vc-kit/sdjwtvc"
)

// Values of the request object (sections 5 and 8.3).
const (
	RequestObjectType  = "oauth-authz-req+jwt"
	SelfIssuedAudience = "https://self-issued.me/v2"
	ResponseTypeVP     = "vp_token"
	ResponseModeJWT    = "direct_post.jwt"
	ClientIDPrefixHash = "x509_hash:"
	// FormatRegistrationCert is the verifier_info format of a WRPRC (ETSI
	// TS 119 475).
	FormatRegistrationCert = "registration_cert"
	KeyBindingType         = "kb+jwt"
)

// EncryptionAlgorithm and EncryptionMethods are the response encryption the
// verifier asks for: ECDH-ES on P-256 with A128GCM or A256GCM (HAIP 1.0).
const EncryptionAlgorithm = jose.ECDH_ES

var EncryptionMethods = []jose.ContentEncryption{jose.A128GCM, jose.A256GCM}

// CredentialSignerEKU is the extended key usage the NL Wallet requires of
// an attestation signer (the mDL document signer of ISO/IEC 18013-5); the
// verifier requires it too.
var CredentialSignerEKU = asn1.ObjectIdentifier{1, 0, 18013, 5, 1, 2}

// ClockSkew is allowed on the key binding's iat and on the credential's
// nbf and exp; KeyBindingMaxAge bounds how old a key binding may be.
const (
	ClockSkew        = time.Minute
	KeyBindingMaxAge = 5 * time.Minute
)

// RegistrationEncoding is how verifier_info carries the WRPRC. The wallets
// differ: the NL Wallet base64url-decodes the data, the EUDI wallets read
// the compact JWT as is.
type RegistrationEncoding int

const (
	RegistrationBase64URL RegistrationEncoding = iota
	RegistrationJWT
)

// Query is a DCQL query (section 6) with exactly one credential query.
type Query struct {
	Credentials []CredentialQuery `json:"credentials"`
}

// CredentialQuery asks for one credential with the claims at the given
// paths: an SD-JWT VC (dc+sd-jwt) of one of Meta.VCTValues, or an ISO mdoc
// (mso_mdoc) of Meta.DocTypeValue, whose claim paths are a namespace and a
// data element identifier (appendix B.2.3).
type CredentialQuery struct {
	ID     string       `json:"id"`
	Format string       `json:"format"`
	Meta   Meta         `json:"meta"`
	Claims []ClaimQuery `json:"claims"`
	// TrustedAuthorities restricts the issuers of the credential
	// (OpenID4VP 1.0 section 6.1.1; HAIP 1.0 section 5 asks for aki).
	TrustedAuthorities []TrustedAuthority `json:"trusted_authorities,omitempty"`
}

// TrustedAuthority is a trusted authorities query: of type "aki", Values
// are base64url KeyIdentifiers that must occur as an AuthorityKeyIdentifier
// in the credential's certificate chain (OpenID4VP 1.0 section 6.1.1.1).
type TrustedAuthority struct {
	Type   string   `json:"type"`
	Values []string `json:"values"`
}

// TrustedAuthorityAKI is the aki type of trusted authorities query.
const TrustedAuthorityAKI = "aki"

// Meta holds the type constraint of a credential query: vct_values for an
// SD-JWT VC, doctype_value for an mdoc.
type Meta struct {
	VCTValues    []string `json:"vct_values,omitempty"`
	DocTypeValue string   `json:"doctype_value,omitempty"`
}

// ClaimQuery names a claim by its path of property names.
type ClaimQuery struct {
	Path []string `json:"path"`
}

var queryID = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// validate requires what the request and the response checks rely on.
func (s Session) validate() error {
	if s.ClientID == "" || s.Nonce == "" || s.State == "" || s.Key.Key == nil || s.Key.KeyID == "" {
		return errors.New("oid4vp: the session needs a client_id, nonce, state and response key")
	}
	if err := s.Query.validate(); err != nil {
		return err
	}
	if s.Query.Credentials[0].Format == mdoc.Format && s.ResponseURI == "" {
		return errors.New("oid4vp: a session for an mdoc needs its response_uri, for the session transcript")
	}
	return nil
}

func (q Query) validate() error {
	if len(q.Credentials) != 1 {
		return errors.New("oid4vp: the query must hold exactly one credential query")
	}
	c := q.Credentials[0]
	if !queryID.MatchString(c.ID) || len(c.Claims) == 0 {
		return errors.New("oid4vp: the credential query needs an id and claims")
	}
	switch c.Format {
	case sdjwtvc.Type:
		if len(c.Meta.VCTValues) == 0 || c.Meta.DocTypeValue != "" {
			return errors.New("oid4vp: an SD-JWT VC query needs vct_values and no doctype_value")
		}
	case mdoc.Format:
		if c.Meta.DocTypeValue == "" || len(c.Meta.VCTValues) != 0 {
			return errors.New("oid4vp: an mdoc query needs a doctype_value and no vct_values")
		}
	default:
		return errors.New("oid4vp: the credential query's format must be dc+sd-jwt or mso_mdoc")
	}
	for _, cl := range c.Claims {
		if len(cl.Path) == 0 || (c.Format == mdoc.Format && len(cl.Path) != 2) {
			return errors.New("oid4vp: a claim query needs a path; for an mdoc a namespace and a data element")
		}
	}
	return nil
}

// ResponseKey is the ephemeral key a wallet encrypts its response to,
// one per session.
type ResponseKey struct {
	KeyID string
	Key   *ecdsa.PrivateKey
}

// NewResponseKey returns a fresh P-256 key with a random kid.
func NewResponseKey() (ResponseKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return ResponseKey{}, err
	}
	kid := make([]byte, 16)
	if _, err := rand.Read(kid); err != nil {
		return ResponseKey{}, err
	}
	return ResponseKey{KeyID: base64.RawURLEncoding.EncodeToString(kid), Key: key}, nil
}

// PublicJWK is the published form of the key, with kid, alg and use as the
// wallets require.
func (k ResponseKey) PublicJWK() jose.JSONWebKey {
	return jose.JSONWebKey{Key: k.Key.Public(), KeyID: k.KeyID, Algorithm: string(EncryptionAlgorithm), Use: "enc"}
}

// Session is what the verifier keeps between handing out the request and
// receiving the response.
type Session struct {
	ClientID string
	Nonce    string
	State    string
	Query    Query
	Key      ResponseKey
	// ResponseURI is the request's response_uri. An mdoc's device
	// signature covers it (appendix B.2.6.1), so a session for an mdoc
	// needs it, and the request object must carry the same.
	ResponseURI string
}
