package issuance

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/go-jose/go-jose/v4"

	"gbo-demo/oid4vc-kit/mdoc"
	"gbo-demo/oid4vc-kit/oid4vci"
	"gbo-demo/oid4vc-kit/sdjwtvc"
	"gbo-demo/oid4vc-kit/statuslist"
)

// FormatMDoc is the format of an ISO mdoc configuration (OpenID4VCI 1.0
// Appendix A.2).
const FormatMDoc = mdoc.Format

// mdocSigningAlgorithms are the COSE algorithms of
// credential_signing_alg_values_supported for an mdoc (Appendix A.2.2):
// ES256 (-7), and ESP256 (-9), its fully specified name for P-256.
var mdocSigningAlgorithms = []int{-7, -9}

func (c CredentialConfiguration) isMDoc() bool { return c.Format == FormatMDoc }

// format is the format of c's credentials.
func (c CredentialConfiguration) format() string {
	if c.isMDoc() {
		return FormatMDoc
	}
	return sdjwtvc.Type
}

// format is the format d was checked in: that of an SD-JWT VC for a document
// from before formats were kept.
func (d Document) format() string { return cmp.Or(d.Format, sdjwtvc.Type) }

// attestationType is the type a source document of c names: the doctype
// of an mdoc, the vct of an SD-JWT VC.
func (c CredentialConfiguration) attestationType() string {
	if c.isMDoc() {
		return c.DocType
	}
	return c.VCT
}

// offeredOn reports whether profile p offers c: everything, but the PID as
// an mdoc only on KindEUDI, since the NL Wallet has a PID of its own.
func (c CredentialConfiguration) offeredOn(p Profile) bool {
	return !c.isMDoc() || c.PIDMetadata == nil || p.Kind == KindEUDI
}

// pidMetadataPaths are the claim paths of the PID metadata the issuer
// adds to c (CIR 2024/2977 annex as amended): top-level claims of an
// SD-JWT VC, data elements in the doctype's namespace of an mdoc.
func (c CredentialConfiguration) pidMetadataPaths() [][]string {
	if !c.isMDoc() {
		out := make([][]string, len(pidMetadataClaims))
		for i, name := range pidMetadataClaims {
			out[i] = []string{name}
		}
		return out
	}
	out := make([][]string, len(mdocPIDMetadata))
	for i, name := range mdocPIDMetadata {
		out[i] = []string{c.DocType, name}
	}
	return out
}

// mdocPIDMetadata are the PID metadata data elements the issuer adds to
// an mdoc.
var mdocPIDMetadata = []string{"issuing_authority", "issuing_country", "expiry_date"}

// pidFullDates are the PID data elements from the source that are encoded
// as full-date (tag 1004) rather than as text; the source sends them as
// YYYY-MM-DD.
var pidFullDates = []string{"birth_date", "issuance_date"}

// PIDDocType is the doctype of the PID (CIR 2024/2977 annex as amended by
// CIR 2026/1731): an mdoc configuration of it is a PID, with pid_metadata.
const PIDDocType = "eu.europa.ec.eudi.pid.1"

// pidText are the PID data elements encoded as tstr (Table 6), of at most
// 150 characters; pidCountries are those that hold an ISO 3166-1 alpha-2
// country code.
var (
	pidText = []string{"family_name", "given_name", "resident_address", "resident_country", "resident_state",
		"resident_city", "resident_postal_code", "resident_street", "personal_administrative_number",
		"family_name_birth", "given_name_birth", "email_address", "mobile_phone_number", "issuing_authority",
		"issuing_country", "document_number", "issuing_jurisdiction"}
	pidCountries = []string{"resident_country", "issuing_country"}
	// subdivision is the form of an ISO 3166-2 subdivision code: an alpha-2
	// country code, a hyphen and up to three letters or digits.
	subdivision = regexp.MustCompile(`^[A-Z]{2}-[A-Z0-9]{1,3}$`)
)

// pidAnnexElements are the data identifiers of the PID annex (Table 6),
// the only ones in the PID namespace; pidMandatory are those of Table 1,
// which every PID holds.
var (
	pidAnnexElements = []string{"family_name", "given_name", "birth_date", "place_of_birth", "nationality",
		"resident_address", "resident_country", "resident_state", "resident_city", "resident_postal_code",
		"resident_street", "personal_administrative_number", "portrait", "family_name_birth", "given_name_birth",
		"sex", "email_address", "mobile_phone_number", "expiry_date", "issuing_authority", "issuing_country",
		"document_number", "issuing_jurisdiction", "issuance_date"}
	pidMandatory = []string{"family_name", "given_name", "birth_date", "place_of_birth", "nationality"}
	// domesticPIDNameSpace is a domestic PID namespace: the PID's followed
	// by an alpha-2 country code or ISO 3166-2 region code and an optional
	// version.
	domesticPIDNameSpace = regexp.MustCompile(`^eu\.europa\.ec\.eudi\.pid\.[A-Z]{2}(-[A-Z0-9]{1,3})?(\.[0-9]+)?$`)
)

// validatePIDClaims holds the claims of an mdoc configuration of the PID
// to section 4.1 of the PID annex: the PID namespace holds only the data
// identifiers of the annex, other data go in a domestic PID namespace, and
// the data of Table 1 are mandatory.
func validatePIDClaims(c CredentialConfiguration) error {
	mandatory := map[string]bool{}
	for _, cl := range c.Claims {
		ns, id := cl.Path[0], cl.Path[1]
		switch {
		case ns == PIDDocType && !slices.Contains(pidAnnexElements, id):
			return fmt.Errorf("claim %v: the PID namespace holds only the data identifiers of the PID annex; others go in a domestic namespace", cl.Path)
		case ns == PIDDocType && id == "portrait":
			return fmt.Errorf("claim %v: a portrait is binary data, which the source cannot send", cl.Path)
		case ns != PIDDocType && !domesticPIDNameSpace.MatchString(ns):
			return fmt.Errorf("claim %v: %q is not a domestic PID namespace", cl.Path, ns)
		case ns == PIDDocType && cl.Mandatory:
			mandatory[id] = true
		}
	}
	for _, id := range pidMandatory {
		if !mandatory[id] {
			return fmt.Errorf("the PID needs a mandatory claim for %s", id)
		}
	}
	return nil
}

// checkPIDElement holds a PID data element to its encoding in Table 6 of
// the PID annex (CIR 2024/2977 as amended by CIR 2026/1731) and the rules
// under it, where the generic conversion would accept another shape: text
// of at most 150 characters, sex as a code of Table 2, nationality as a
// non-empty array of alpha-2 country codes, place_of_birth as a map with
// at least one of country (an alpha-2 code), region and locality, and
// issuing_jurisdiction as a subdivision code of the issuing country
// (Table 5). A portrait, a bstr, has no claim: validatePIDClaims refuses
// it, as the source's JSON cannot carry it.
func checkPIDElement(id string, v any, issuingCountry string) error {
	switch {
	case id == "issuing_jurisdiction":
		s, ok := v.(string)
		if !ok || !subdivision.MatchString(s) || s[:2] != issuingCountry {
			return fmt.Errorf("issuing_jurisdiction must be an ISO 3166-2 subdivision code of the issuing country %s", issuingCountry)
		}
	case slices.Contains(pidText, id):
		if !pidTextValue(v) {
			return fmt.Errorf("%s must be text of at most 150 characters", id)
		}
		if slices.Contains(pidCountries, id) && !isAlpha2(v) {
			return fmt.Errorf("%s must be an alpha-2 country code", id)
		}
	case id == "sex":
		n, err := mdocValue(CredentialConfiguration{}, "", id, v, 0)
		if i, whole := n.(int64); err != nil || !whole || i < 0 || (i > 6 && i != 9) {
			return errors.New("sex must be one of the codes 0 to 6 and 9")
		}
	case id == "nationality":
		return checkNationality(v)
	case id == "place_of_birth":
		return checkPlaceOfBirth(v)
	}
	return nil
}

// checkNationality holds nationality to a non-empty array of alpha-2
// country codes.
func checkNationality(v any) error {
	codes, ok := v.([]any)
	if !ok || len(codes) == 0 {
		return errors.New("nationality must be an array of alpha-2 country codes")
	}
	for _, code := range codes {
		if !isAlpha2(code) {
			return errors.New("nationality must be an array of alpha-2 country codes")
		}
	}
	return nil
}

// checkPlaceOfBirth holds place_of_birth to a map with at least one of
// country (an alpha-2 code), region and locality, as text.
func checkPlaceOfBirth(v any) error {
	place, ok := v.(map[string]any)
	if !ok || len(place) == 0 {
		return errors.New("place_of_birth must hold country, region or locality")
	}
	for k, part := range place {
		if !pidTextValue(part) || (k != "country" && k != "region" && k != "locality") || (k == "country" && !isAlpha2(part)) {
			return errors.New("place_of_birth holds only country (an alpha-2 code), region and locality, as text")
		}
	}
	return nil
}

// pidTextValue reports whether v is text of at most 150 characters.
func pidTextValue(v any) bool {
	s, ok := v.(string)
	return ok && utf8.RuneCountInString(s) <= 150
}

// isAlpha2 reports whether v has the form of an ISO 3166-1 alpha-2 code.
func isAlpha2(v any) bool {
	s, ok := v.(string)
	return ok && alpha2.MatchString(s)
}

// checkMDocDocument holds the attributes of an mdoc document against c:
// an object per namespace, each data element described by a claim, every
// mandatory one present, and no PID metadata, which the issuer sets. A
// data element's value may itself be an object (place_of_birth); its
// inside has no claims of its own.
func checkMDocDocument(c CredentialConfiguration, attrs map[string]any, signer *x509.Certificate) error {
	described := map[string]bool{}
	for _, cl := range c.Claims {
		described[pathKey(cl.Path)] = true
	}
	count := 0
	for ns, v := range attrs {
		elements, ok := v.(map[string]any)
		if !ok {
			return fmt.Errorf("%w: namespace %q is not an object of data elements", ErrBadSourceData, ns)
		}
		count += len(elements)
		for id, value := range elements {
			path := []string{ns, id}
			if !described[pathKey(path)] {
				return fmt.Errorf("%w: data element %v has no claim metadata", ErrBadSourceData, path)
			}
			if c.PIDMetadata != nil && slices.ContainsFunc(c.pidMetadataPaths(), func(p []string) bool { return slices.Equal(p, path) }) {
				return fmt.Errorf("%w: data element %v is PID metadata, which the issuer sets", ErrBadSourceData, path)
			}
			if _, err := mdocValue(c, ns, id, value, 0); err != nil {
				return fmt.Errorf("%w: data element %v: %v", ErrBadSourceData, path, err)
			}
			if c.PIDMetadata != nil && ns == c.DocType {
				if err := checkPIDElement(id, value, c.PIDMetadata.IssuingCountry); err != nil {
					return fmt.Errorf("%w: %v", ErrBadSourceData, err)
				}
			}
		}
	}
	if count == 0 {
		return fmt.Errorf("%w: no data elements", ErrBadSourceData)
	}
	byNameSpace := map[string]map[string]any{}
	for ns, v := range attrs {
		byNameSpace[ns] = v.(map[string]any)
	}
	if err := mdoc.CheckIssuingAuthority(byNameSpace, signer); err != nil {
		return fmt.Errorf("%w: %v", ErrBadSourceData, err)
	}
	for _, cl := range c.Claims {
		if c.PIDMetadata != nil && slices.ContainsFunc(c.pidMetadataPaths(), func(p []string) bool { return slices.Equal(p, cl.Path) }) {
			continue
		}
		if cl.Mandatory && !hasPath(attrs, cl.Path) {
			return fmt.Errorf("%w: mandatory data element %v is missing", ErrBadSourceData, cl.Path)
		}
	}
	return nil
}

// mdocItems are the data elements of an mdoc copy of c: the document's,
// with the PID metadata in the doctype's namespace for a copy that
// expires at expires.
func mdocItems(c CredentialConfiguration, attrs map[string]any, expires time.Time) ([]mdoc.Item, error) {
	var items []mdoc.Item
	for ns, v := range attrs {
		elements, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("namespace %q is not an object", ns)
		}
		for id, value := range elements {
			converted, err := mdocValue(c, ns, id, value, 0)
			if err != nil {
				return nil, fmt.Errorf("data element %s/%s: %w", ns, id, err)
			}
			items = append(items, mdoc.Item{NameSpace: ns, ID: id, Value: converted})
		}
	}
	if m := c.PIDMetadata; m != nil {
		y, mo, d := expires.UTC().Date()
		items = append(items,
			mdoc.Item{NameSpace: c.DocType, ID: "issuing_authority", Value: m.IssuingAuthority},
			mdoc.Item{NameSpace: c.DocType, ID: "issuing_country", Value: m.IssuingCountry},
			mdoc.Item{NameSpace: c.DocType, ID: "expiry_date", Value: mdoc.FullDate{Year: y, Month: mo, Day: d}})
	}
	return items, nil
}

// mdocValue converts a JSON value from the source to an mdoc value: text,
// booleans and whole numbers as they are, arrays and objects element by
// element, and the dates of the PID and of c.FullDates as full-date.
func mdocValue(c CredentialConfiguration, ns, id string, v any, depth int) (any, error) {
	if depth == 0 && ns == c.DocType && (slices.Contains(c.FullDates, id) || c.PIDMetadata != nil && slices.Contains(pidFullDates, id)) {
		s, ok := v.(string)
		if !ok {
			return nil, errors.New("a date must be text YYYY-MM-DD")
		}
		t, err := time.Parse(time.DateOnly, s)
		if err != nil || t.Year() < 1 {
			return nil, errors.New("a date must be text YYYY-MM-DD")
		}
		return mdoc.FullDate{Year: t.Year(), Month: t.Month(), Day: t.Day()}, nil
	}
	if depth > 8 {
		return nil, errors.New("a value is nested too deep")
	}
	switch x := v.(type) {
	case string, bool:
		return x, nil
	case json.Number:
		n, err := strconv.ParseInt(x.String(), 10, 64)
		if err != nil {
			return nil, errors.New("a number is not a whole number")
		}
		return n, nil
	case float64:
		if x != math.Trunc(x) || math.Abs(x) > 1<<53 {
			return nil, errors.New("a number is not a whole number")
		}
		return int64(x), nil
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			conv, err := mdocValue(c, ns, id, e, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = conv
		}
		return out, nil
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			conv, err := mdocValue(c, ns, id, e, depth+1)
			if err != nil {
				return nil, err
			}
			out[k] = conv
		}
		return out, nil
	default:
		return nil, fmt.Errorf("a value of type %T has no mdoc encoding", v)
	}
}

// checkMDocKeys requires every holder key to be a P-256 key: the deviceKey
// of an mdoc is signed for with ES256.
func checkMDocKeys(keys []jose.JSONWebKey) error {
	for _, k := range keys {
		if _, ok := deviceKey(k); !ok {
			return refuse(oid4vci.ErrInvalidProof, "an mso_mdoc is bound to a P-256 key")
		}
	}
	return nil
}

func deviceKey(k jose.JSONWebKey) (*ecdsa.PublicKey, bool) {
	pub, ok := k.Key.(*ecdsa.PublicKey)
	return pub, ok && pub.Curve == elliptic.P256()
}

// signerBounds is the time in which every certificate of the Document
// Signer chain is valid: an mdoc copy must be signed and expire within it.
func signerBounds(prov *provider) (time.Time, time.Time) {
	start, end := prov.DocumentSignerChain[0].NotBefore, prov.DocumentSignerChain[0].NotAfter
	for _, cert := range prov.DocumentSignerChain[1:] {
		if cert.NotBefore.After(start) {
			start = cert.NotBefore
		}
		if cert.NotAfter.Before(end) {
			end = cert.NotAfter
		}
	}
	return start, end
}

// mdocSigned is the MSO's signed time of a copy issued now: the start of
// the UTC day, so the copies of a batch cannot be linked by it, but not
// before the Document Signer chain is valid.
func mdocSigned(prov *provider, now time.Time) time.Time {
	signed := now.UTC().Truncate(24 * time.Hour)
	if start, _ := signerBounds(prov); signed.Before(start) {
		signed = start
	}
	return signed
}

// signerValidity fits an mdoc copy into its Document Signer chain: valid
// from no earlier than mdocSigned, and ending no later than a certificate
// of the chain, so no copy outlives a certificate that signs it. It
// returns the validity and what capped the expiry: by, or
// "document_signer". Before the chain is valid, or when it leaves no
// validity, the copy is refused.
func signerValidity(prov *provider, notBefore, expires time.Time, by string, now time.Time) (time.Time, time.Time, string, error) {
	chainStart, chainEnd := signerBounds(prov)
	if now.Before(chainStart) {
		return time.Time{}, time.Time{}, "", refuse(oid4vci.ErrCredentialRequestDenied, "the document signer certificate is not valid yet")
	}
	if signed := mdocSigned(prov, now); notBefore.Before(signed) {
		notBefore = signed
	}
	if !chainEnd.Before(expires) {
		return notBefore, expires, by, nil
	}
	start := notBefore
	if start.Before(now) {
		start = now
	}
	if !chainEnd.After(start) {
		return time.Time{}, time.Time{}, "", refuse(oid4vci.ErrCredentialRequestDenied, "the document signer certificate ends too soon to issue")
	}
	return notBefore, chainEnd, ExpiresCappedByDocumentSigner, nil
}

// ExpiresCappedByDocumentSigner is Event.ExpiresCappedBy for a copy that
// ends with its Document Signer certificate.
const ExpiresCappedByDocumentSigner = "document_signer"

// issueMDoc signs one mdoc per holder key, each with its own status list
// entry unless the document goes without, valid as signerValidity made
// doc.
func (s *Service) issueMDoc(ctx context.Context, prov *provider, c CredentialConfiguration, doc Document, reference string, keys []jose.JSONWebKey, now time.Time) (oid4vci.CredentialResponse, []int, error) {
	items, err := mdocItems(c, doc.Claims, doc.Expires)
	if err != nil {
		return oid4vci.CredentialResponse{}, nil, err
	}
	signed := mdocSigned(prov, now)
	out := oid4vci.CredentialResponse{}
	var indices []int
	for _, k := range keys {
		// checkMDocKeys refused other keys before anything was allocated.
		key, ok := deviceKey(k)
		if !ok {
			return oid4vci.CredentialResponse{}, nil, errors.New("an mdoc holder key is not a P-256 key")
		}
		var status *statuslist.Reference
		if !doc.WithoutStatus {
			idx, err := s.status.Allocate(ctx, statusKey(prov.Name, c.StatusList), s.cfg.StatusListSize, reference)
			if err != nil {
				return oid4vci.CredentialResponse{}, nil, err
			}
			indices = append(indices, idx)
			status = &statuslist.Reference{URI: s.StatusListURI(prov.Name, c.StatusList), Index: idx}
		}
		raw, err := mdoc.Issue(mdoc.Document{
			DocType: c.DocType, Items: items,
			Signed: signed, ValidFrom: doc.NotBefore, ValidUntil: doc.Expires,
			DeviceKey: key, Status: status, X5U: s.X5UURI(prov.Name, c.ID),
		}, prov.DocumentSignerKey, prov.DocumentSignerChain)
		if err != nil {
			return oid4vci.CredentialResponse{}, nil, err
		}
		out.Credentials = append(out.Credentials, oid4vci.IssuedCredential{Credential: base64.RawURLEncoding.EncodeToString(raw)})
	}
	return out, indices, nil
}

// X5UURI is where a provider's Document Signer certificate is served for
// configuration: the x5u of its mdocs (RFC 9360 section 2).
func (s *Service) X5UURI(provider, configuration string) string {
	return s.cfg.PublicURL + "/x5u/" + provider + "/" + url.PathEscape(configuration)
}

// DocumentSignerCertificate returns the DER Document Signer certificate
// of a provider's mdoc configuration, served as application/pkix-cert.
func (s *Service) DocumentSignerCertificate(provider, configuration string) ([]byte, error) {
	c, ok := s.configs[configuration]
	prov, okp := s.providers[provider]
	if !ok || !okp || c.Provider != provider || !c.isMDoc() {
		return nil, ErrUnknownConfiguration
	}
	return prov.DocumentSignerChain[0].Raw, nil
}
