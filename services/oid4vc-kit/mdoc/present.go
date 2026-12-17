package mdoc

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"

	"github.com/fxamacker/cbor/v2"

	"gbo-demo/oid4vc-kit/x5c"
)

// The fixed values of a device response (ISO/IEC 18013-5 second edition,
// clauses 8.3.2.1.2.3 and 9.1.3).
const (
	// ResponseVersion is the DeviceResponse version.
	ResponseVersion = "1.0"
	// statusOK is the DeviceResponse status of normal processing (table 8).
	statusOK = 0
	// handoverOpenID4VP names the handover of OpenID4VP 1.0 appendix B.2.6.1.
	handoverOpenID4VP = "OpenID4VPHandover"
)

// DeviceSignatureAlgorithms are the COSE algorithms of a device signature
// this package verifies: ES256 (-7) and ESP256 (-9), its fully specified
// name, both ECDSA with SHA-256 on the P-256 device key. A device MAC is
// not verified: its key is agreed with the reader's ephemeral key
// (clause 9.1.3.5), which a request invoked via redirects does not have
// (OpenID4VP 1.0 appendix B.2.6.1).
var DeviceSignatureAlgorithms = []int64{-7, -9}

// OpenID4VPSessionTranscript returns the SessionTranscript of an OpenID4VP
// request invoked via redirects (OpenID4VP 1.0 appendix B.2.6.1): null
// DeviceEngagementBytes and EReaderKeyBytes, and the OpenID4VPHandover of
// the request's client_id, nonce and response_uri. jwkThumbprint is the RFC
// 7638 SHA-256 thumbprint of the verifier's response encryption key, or nil
// for an unencrypted response.
func OpenID4VPSessionTranscript(clientID, nonce string, jwkThumbprint []byte, responseURI string) ([]byte, error) {
	if clientID == "" || nonce == "" || responseURI == "" {
		return nil, errors.New("mdoc: the session transcript needs a client_id, nonce and response_uri")
	}
	var thumbprint any
	if jwkThumbprint != nil {
		thumbprint = jwkThumbprint
	}
	info, err := encMode.Marshal([]any{clientID, nonce, thumbprint, responseURI})
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(info)
	return encMode.Marshal([]any{nil, nil, []any{handoverOpenID4VP, hash[:]}})
}

// DeviceAuthenticationBytes returns the detached content a device signs
// (clause 9.1.3.4): DeviceAuthentication of the session transcript, the
// document's docType and its DeviceNameSpacesBytes as sent, wrapped in
// tag 24.
func DeviceAuthenticationBytes(sessionTranscript []byte, docType string, deviceNameSpacesBytes []byte) ([]byte, error) {
	inner, err := encMode.Marshal([]any{"DeviceAuthentication", cbor.RawMessage(sessionTranscript), docType, cbor.RawMessage(deviceNameSpacesBytes)})
	if err != nil {
		return nil, err
	}
	return encMode.Marshal(cbor.Tag{Number: tagEncodedCBOR, Content: inner})
}

// rawDocument keeps the parts of a Document that are verified as received.
type rawDocument struct {
	DocType      string          `cbor:"docType"`
	IssuerSigned cbor.RawMessage `cbor:"issuerSigned"`
	DeviceSigned cbor.RawMessage `cbor:"deviceSigned"`
	Errors       cbor.RawMessage `cbor:"errors,omitempty"`
}

type rawDeviceSigned struct {
	NameSpaces cbor.RawMessage            `cbor:"nameSpaces"`
	DeviceAuth map[string]cbor.RawMessage `cbor:"deviceAuth"`
}

// VerifyDeviceResponse checks a DeviceResponse with one document of
// docType, presented for sessionTranscript at time now: the response's
// version and status, the document's IssuerSigned as Verify checks it, and
// the device signature over the DeviceAuthenticationBytes with the MSO's
// device key. A copy past its validUntil is returned with Expired set, for
// the caller to refuse or report. A response with document errors, element errors or more than
// one document is refused, as is a document with device-signed data
// elements: only issuer-signed elements count, so the MSO's key
// authorizations are not needed.
func VerifyDeviceResponse(raw []byte, docType string, sessionTranscript []byte, anchors []x5c.Anchors, now time.Time, eku asn1.ObjectIdentifier) (Verified, error) {
	if err := noSelfDescribedTag(raw); err != nil {
		return Verified{}, err
	}
	if majorType(raw) != cborMap {
		return Verified{}, errors.New("mdoc: DeviceResponse must be a map")
	}
	var top map[string]cbor.RawMessage
	if err := decMode.Unmarshal(raw, &top); err != nil {
		return Verified{}, fmt.Errorf("mdoc: DeviceResponse: %w", err)
	}
	var version string
	if err := decMode.Unmarshal(top["version"], &version); err != nil || version != ResponseVersion {
		return Verified{}, fmt.Errorf("mdoc: DeviceResponse version must be %q", ResponseVersion)
	}
	var status uint64
	if err := decMode.Unmarshal(top["status"], &status); err != nil || status != statusOK {
		return Verified{}, errors.New("mdoc: DeviceResponse status is not 0 (OK)")
	}
	if _, present := top["documentErrors"]; present {
		return Verified{}, errors.New("mdoc: DeviceResponse has documentErrors")
	}
	var docs []cbor.RawMessage
	if err := decMode.Unmarshal(top["documents"], &docs); err != nil || len(docs) != 1 {
		return Verified{}, errors.New("mdoc: DeviceResponse must hold exactly one document")
	}
	if majorType(docs[0]) != cborMap {
		return Verified{}, errors.New("mdoc: a document must be a map")
	}
	var doc rawDocument
	if err := decMode.Unmarshal(docs[0], &doc); err != nil {
		return Verified{}, fmt.Errorf("mdoc: document: %w", err)
	}
	if doc.DocType != docType {
		return Verified{}, fmt.Errorf("mdoc: the document's docType is %q, not %q", doc.DocType, docType)
	}
	if doc.Errors != nil {
		return Verified{}, errors.New("mdoc: the document has element errors")
	}
	v, err := verify(doc.IssuerSigned, docType, anchors, now, eku, true)
	if err != nil {
		return Verified{}, err
	}
	if err := verifyDeviceSigned(doc.DeviceSigned, sessionTranscript, docType, v.DeviceKey); err != nil {
		return Verified{}, err
	}
	return v, nil
}

// verifyDeviceSigned checks that DeviceSigned has no data elements and a
// device signature over the DeviceAuthenticationBytes by key.
func verifyDeviceSigned(raw cbor.RawMessage, sessionTranscript []byte, docType string, key *ecdsa.PublicKey) error {
	if majorType(raw) != cborMap {
		return errors.New("mdoc: deviceSigned must be a map")
	}
	var ds rawDeviceSigned
	if err := decMode.Unmarshal(raw, &ds); err != nil {
		return fmt.Errorf("mdoc: deviceSigned: %w", err)
	}
	var wrapped cbor.Tag
	if err := decMode.Unmarshal(ds.NameSpaces, &wrapped); err != nil || wrapped.Number != tagEncodedCBOR {
		return errors.New("mdoc: deviceSigned nameSpaces must be DeviceNameSpacesBytes")
	}
	inner, ok := wrapped.Content.([]byte)
	if !ok || majorType(inner) != cborMap {
		return errors.New("mdoc: deviceSigned nameSpaces must be DeviceNameSpacesBytes")
	}
	var deviceItems map[string]cbor.RawMessage
	if err := decMode.Unmarshal(inner, &deviceItems); err != nil {
		return fmt.Errorf("mdoc: DeviceNameSpaces: %w", err)
	}
	if len(deviceItems) != 0 {
		return errors.New("mdoc: device-signed data elements are not accepted")
	}
	if _, mac := ds.DeviceAuth["deviceMac"]; mac {
		return errors.New("mdoc: a device MAC is not accepted, only a device signature")
	}
	sig, ok := ds.DeviceAuth["deviceSignature"]
	if !ok || len(ds.DeviceAuth) != 1 {
		return errors.New("mdoc: deviceAuth must hold a deviceSignature")
	}
	detached, err := DeviceAuthenticationBytes(sessionTranscript, docType, ds.NameSpaces)
	if err != nil {
		return err
	}
	return verifyDeviceSignature(sig, detached, key)
}

// verifyDeviceSignature checks an untagged COSE_Sign1 with a null payload
// over detached, with an empty external_aad (clause 9.1.3.6).
func verifyDeviceSignature(raw cbor.RawMessage, detached []byte, key *ecdsa.PublicKey) error {
	var parts []cbor.RawMessage
	if err := decMode.Unmarshal(raw, &parts); err != nil || len(parts) != 4 {
		return errors.New("mdoc: deviceSignature must be an untagged COSE_Sign1")
	}
	var protected []byte
	if err := decMode.Unmarshal(parts[0], &protected); err != nil || len(protected) == 0 {
		return errors.New("mdoc: deviceSignature needs a protected header")
	}
	var header map[int64]any
	if err := decMode.Unmarshal(protected, &header); err != nil {
		return fmt.Errorf("mdoc: deviceSignature protected header: %w", err)
	}
	alg, isInt := header[1].(int64)
	if !isInt || !slices.Contains(DeviceSignatureAlgorithms, alg) {
		return errors.New("mdoc: deviceSignature must be signed with ES256 or ESP256")
	}
	if _, crit := header[2]; crit {
		return errors.New("mdoc: deviceSignature has a crit header")
	}
	if !slices.Equal([]byte(parts[2]), []byte{0xf6}) {
		return errors.New("mdoc: deviceSignature must have a null payload")
	}
	var signature []byte
	if err := decMode.Unmarshal(parts[3], &signature); err != nil || len(signature) != 2*p256CoordLen {
		return errors.New("mdoc: deviceSignature must hold an ECDSA P-256 signature")
	}
	toBeSigned, err := encMode.Marshal([]any{"Signature1", protected, []byte{}, detached})
	if err != nil {
		return err
	}
	digest := sha256.Sum256(toBeSigned)
	r, s := new(big.Int).SetBytes(signature[:p256CoordLen]), new(big.Int).SetBytes(signature[p256CoordLen:])
	if !ecdsa.Verify(key, digest[:], r, s) {
		return errors.New("mdoc: deviceSignature does not verify with the device key")
	}
	return nil
}
