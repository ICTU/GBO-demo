package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"regexp"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const consentTokenType = "gbo-consent+jwt"

// EncryptedValue is one value BSNk made for a party and for one version of
// that party's keys. Only that party can decrypt it.
type EncryptedValue struct {
	KeySetVersion int    `json:"key_set_version"`
	Value         string `json:"value"`
}

// EncryptedSubject is the citizen as one party may read them. Every party
// has a pseudonym: a value that decrypts to the party's own pseudonym of the
// citizen. A party on the BSN authorisation list also has an identity: a
// value that decrypts to the BSN.
type EncryptedSubject struct {
	Identity  *EncryptedValue `json:"identity,omitempty"`
	Pseudonym *EncryptedValue `json:"pseudonym"`
}

var partyOIN = regexp.MustCompile(`^[0-9]{20}$`)

// validateEncryptedSubject checks the shape of what the token is about to
// carry. Whether a value is genuine is not the register's to tell: BSNk
// signed it, and the party it is for checks that when it decrypts. Who may
// have an identity is not the register's to tell either: BSNk makes one only
// for a party on its list.
func validateEncryptedSubject(subject map[string]EncryptedSubject) error {
	if len(subject) == 0 {
		return errors.New("encrypted_subject is required (no plain BSN accepted)")
	}
	for oin, s := range subject {
		if !partyOIN.MatchString(oin) {
			return fmt.Errorf("encrypted_subject: %q is not an OIN of 20 digits", oin)
		}
		if s.Pseudonym == nil {
			return fmt.Errorf("encrypted_subject[%s]: every party has a pseudonym", oin)
		}
		if !s.Pseudonym.complete() {
			return fmt.Errorf("encrypted_subject[%s].pseudonym: key_set_version and value are required", oin)
		}
		if s.Identity != nil && !s.Identity.complete() {
			return fmt.Errorf("encrypted_subject[%s].identity: key_set_version and value are required", oin)
		}
	}
	return nil
}

func (v EncryptedValue) complete() bool {
	return v.KeySetVersion > 0 && v.Value != ""
}

type ConsentClaims struct {
	ConsentID string `json:"consent_id"`
	// EncryptedSubject is keyed by the OIN of the party a value is for. The
	// token names the citizen in no other way.
	EncryptedSubject map[string]EncryptedSubject `json:"encrypted_subject"`
	Scopes           []string                    `json:"scopes"`
	ScopeEntries     []ScopeEntry                `json:"scope_entries,omitempty"`
	DienstverlenrOIN string                      `json:"dienstverlener_oin"`
	ValidUntil       string                      `json:"valid_until"`
	jwt.RegisteredClaims
}

type ConsentIssuer struct {
	key      *ecdsa.PrivateKey
	kid      string
	issuer   string
	audience string
	// lifetime bounds how long one proof is valid. Zero means a proof is
	// valid until the consent ends.
	lifetime time.Duration
	now      func() time.Time
}

func NewConsentIssuer(cfg config) (*ConsentIssuer, error) {
	key, err := loadConsentSigningKey(cfg.SigningKeyPath)
	if err != nil {
		return nil, err
	}
	if cfg.TokenIssuer == "" || cfg.TokenAudience == "" {
		return nil, fmt.Errorf("issuer and audience are required")
	}
	kid := cfg.SigningKeyID
	if kid == "" {
		// A new key gets a new kid, so a verifier that caches keys by kid
		// fetches the JWKS again instead of using the previous key.
		kid = jwkThumbprint(&key.PublicKey)
	}
	return &ConsentIssuer{
		key: key, kid: kid, issuer: cfg.TokenIssuer,
		audience: cfg.TokenAudience, lifetime: cfg.ProofLifetime, now: time.Now,
	}, nil
}

func loadConsentSigningKey(path string) (*ecdsa.PrivateKey, error) {
	if path == "" {
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read consent signing key: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("consent signing key is not PEM")
	}
	if value, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		key, ok := value.(*ecdsa.PrivateKey)
		if !ok || key.Curve != elliptic.P256() {
			return nil, fmt.Errorf("consent signing key must be ECDSA P-256")
		}
		return key, nil
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil || key.Curve != elliptic.P256() {
		return nil, fmt.Errorf("parse consent signing key as ECDSA P-256")
	}
	return key, nil
}

// Sign issues a proof for a consent and returns it with its expiry. The
// expiry is the earlier of now plus the proof lifetime and the end of the
// consent; the claim valid_until is always the end of the consent, so a
// source still sees when the consent itself ends.
func (i *ConsentIssuer) Sign(consent Consent, subject map[string]EncryptedSubject) (string, time.Time, error) {
	now := i.now().UTC()
	expiresAt := consent.ValidUntil.UTC()
	if i.lifetime > 0 && now.Add(i.lifetime).Before(expiresAt) {
		expiresAt = now.Add(i.lifetime)
	}
	// A JWT carries whole seconds; the expiry returned is the one signed.
	expiresAt = expiresAt.Truncate(time.Second)
	jti, err := newTokenID()
	if err != nil {
		return "", time.Time{}, err
	}
	claims := ConsentClaims{
		ConsentID:        consent.ConsentID,
		EncryptedSubject: subject,
		Scopes:           consent.Scopes,
		ScopeEntries:     consent.ScopeEntries,
		DienstverlenrOIN: consent.DienstverlenrOIN,
		ValidUntil:       consent.ValidUntil.UTC().Format(time.RFC3339),
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    i.issuer,
			Audience:  jwt.ClaimStrings{i.audience},
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			NotBefore: jwt.NewNumericDate(now),
			IssuedAt:  jwt.NewNumericDate(now),
			ID:        jti,
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["kid"] = i.kid
	token.Header["typ"] = consentTokenType
	signed, err := token.SignedString(i.key)
	if err != nil {
		return "", time.Time{}, err
	}
	return signed, expiresAt, nil
}

// tokenIDBytes is the number of random bytes in a proof's jti: 128 bits, the
// minimum entropy the NL GOV Assurance profile for OAuth 2.0 asks of a jti.
const tokenIDBytes = 16

// newTokenID returns a fresh jti: tokenIDBytes from crypto/rand, base64url
// without padding (22 characters).
func newTokenID() (string, error) {
	random := make([]byte, tokenIDBytes)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(random), nil
}

func (i *ConsentIssuer) JWKS() map[string]any {
	x, y := jwkCoordinates(&i.key.PublicKey)
	return map[string]any{"keys": []map[string]string{{
		"kty": "EC",
		"crv": "P-256",
		"use": "sig",
		"alg": "ES256",
		"kid": i.kid,
		"x":   x,
		"y":   y,
	}}}
}

// jwkCoordinates splits the uncompressed SEC 1 point (0x04 || X || Y) into
// the base64url JWK coordinates. loadConsentSigningKey only admits P-256
// keys, so Bytes cannot fail here.
func jwkCoordinates(pub *ecdsa.PublicKey) (x, y string) {
	point, err := pub.Bytes()
	if err != nil || len(point) != 65 {
		panic(fmt.Sprintf("consent signing key is not a valid P-256 key: %v", err))
	}
	return base64.RawURLEncoding.EncodeToString(point[1:33]),
		base64.RawURLEncoding.EncodeToString(point[33:])
}

// jwkThumbprint is the RFC 7638 thumbprint of a P-256 public key: SHA-256
// over the required members in lexicographic order, base64url-encoded.
func jwkThumbprint(pub *ecdsa.PublicKey) string {
	x, y := jwkCoordinates(pub)
	canonical := `{"crv":"P-256","kty":"EC","x":"` + x + `","y":"` + y + `"}`
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
