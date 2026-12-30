package statuslist

import (
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/fxamacker/cbor/v2"

	"gbo-demo/oid4vc-kit/x5c"
)

// IdentifierListMediaType is the media type, and the typ header, of an
// identifier list: the second revocation mechanism of an mdoc (CIR 2024/2979
// Annex II as amended by CIR 2026/1731, EAA-6.2.10.1-09).
const IdentifierListMediaType = "application/identifierlist+cwt"

// cborTextString is the CBOR major type of text.
const cborTextString = 3

// IdentifierReference is the identifier_list element of an MSO
// (EAA-6.2.10.1-11): the copy's identifier and the list it is on once
// revoked.
type IdentifierReference struct {
	URI string
	ID  []byte
}

// IdentifierList is a verified identifier list.
type IdentifierList struct {
	// Signer is the certificate that signed the list.
	Signer *x509.Certificate
	// TTL and Expires are its ttl (zero without one) and exp.
	TTL     time.Duration
	Expires time.Time

	identifiers map[cbor.ByteString]struct{}
}

// Revoked reports whether id is on the list (EAA-6.2.10.1-10.1).
func (l IdentifierList) Revoked(id []byte) bool {
	_, ok := l.identifiers[cbor.ByteString(id)]
	return ok
}

// identifierClaims is the claims set of an identifier list.
type identifierClaims struct {
	cwtCommon
	IdentifierList *struct {
		// The keys are read as they are: a typed key would turn null into an
		// empty byte string.
		Identifiers    map[any]identifierInfo `cbor:"identifiers"`
		AggregationURI cbor.RawMessage        `cbor:"aggregation_uri"`
	} `cbor:"65530,keyasint,omitempty"`
	StatusList cbor.RawMessage `cbor:"65533,keyasint,omitempty"`
}

// identifierInfo is what a list says about an identifier: a map with text
// and integer keys, of which none is defined yet (EAA-6.2.10.1-10).
type identifierInfo map[any]cbor.RawMessage

func (i identifierInfo) valid() bool {
	for key := range i {
		switch key.(type) {
		case string, int64, uint64:
		default:
			return false
		}
	}
	return i != nil // null is no map
}

// VerifyIdentifierList checks an identifier list that was fetched from uri,
// by the rules of VerifyCWT with these differences (EAA-6.2.10.1-09): typ is
// IdentifierListMediaType, and the claims hold an identifier list and no
// status list.
func VerifyIdentifierList(token []byte, uri string, anchors []x5c.Anchors, now time.Time) (IdentifierList, error) {
	payload, leaf, err := openCWT(token, IdentifierListMediaType, 0, anchors, now, signerEKUs)
	if err != nil {
		return IdentifierList{}, err
	}
	var c identifierClaims
	if err := cwtDecMode.Unmarshal(payload, &c); err != nil {
		return IdentifierList{}, fmt.Errorf("statuslist: claims: %w", err)
	}
	if err := c.check(uri, now); err != nil {
		return IdentifierList{}, err
	}
	if c.StatusList != nil {
		return IdentifierList{}, errors.New("statuslist: an identifier list must not hold a status list")
	}
	if c.IdentifierList == nil || c.IdentifierList.Identifiers == nil {
		return IdentifierList{}, errors.New("statuslist: the identifier list claim is missing")
	}
	identifiers := make(map[cbor.ByteString]struct{}, len(c.IdentifierList.Identifiers))
	for key, info := range c.IdentifierList.Identifiers {
		id, ok := key.(cbor.ByteString)
		if !ok {
			return IdentifierList{}, errors.New("statuslist: an identifier must be a byte string")
		}
		identifiers[id] = struct{}{}
		if !info.valid() {
			return IdentifierList{}, errors.New("statuslist: the information about an identifier must be a map with text or integer keys")
		}
	}
	if uri := c.IdentifierList.AggregationURI; uri != nil && uri[0]>>5 != cborTextString {
		return IdentifierList{}, errors.New("statuslist: aggregation_uri must be text")
	}
	return IdentifierList{Signer: leaf, TTL: c.ttl(), Expires: c.Exp.Time, identifiers: identifiers}, nil
}
