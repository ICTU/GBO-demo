// Package x5c verifies the certificate chain that a JOSE header carries in
// x5c (RFC 7515 section 4.1.6) against a set of trust anchors, and builds
// that header for signing.
package x5c

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// Anchors is a named set of root certificates. The name says which anchor
// accepted a chain, so a caller can tell trust domains apart (for example
// the wallet providers of different wallet profiles).
type Anchors struct {
	Name  string
	Roots *x509.CertPool
	// certs are the certificates of Roots, which a CertPool does not list.
	certs []*x509.Certificate
	// excluded are the public keys that may not issue on a path to Roots.
	excluded map[string]bool
}

// NewAnchors returns anchors with the given root certificates.
func NewAnchors(name string, roots ...*x509.Certificate) Anchors {
	pool := x509.NewCertPool()
	for _, r := range roots {
		pool.AddCert(r)
	}
	return Anchors{Name: name, Roots: pool, certs: roots}
}

// SharedRoot returns a root of a whose key a root of b has too, or nil. Two
// trust domains that must stay apart share none.
func SharedRoot(a, b []Anchors) *x509.Certificate {
	keys := rootKeys(b)
	for _, set := range a {
		for _, c := range set.certs {
			if keys[string(c.RawSubjectPublicKeyInfo)] {
				return c
			}
		}
	}
	return nil
}

// Without returns a without trust in the keys of the roots of b: they are no
// root of a any more, and a chain with one of them as an intermediate is not
// accepted either. A set that keeps no root stays, and accepts nothing.
func Without(a, b []Anchors) []Anchors {
	keys := rootKeys(b)
	kept := make([]Anchors, 0, len(a))
	for _, set := range a {
		excluded := maps.Clone(keys)
		maps.Copy(excluded, set.excluded)
		if roots := slices.DeleteFunc(slices.Clone(set.certs), func(c *x509.Certificate) bool {
			return keys[string(c.RawSubjectPublicKeyInfo)]
		}); len(roots) < len(set.certs) {
			set = NewAnchors(set.Name, roots...)
		}
		set.excluded = excluded
		kept = append(kept, set)
	}
	return kept
}

// rootKeys returns the public keys of the roots in sets.
func rootKeys(sets []Anchors) map[string]bool {
	keys := map[string]bool{}
	for _, set := range sets {
		for _, c := range set.certs {
			keys[string(c.RawSubjectPublicKeyInfo)] = true
		}
	}
	return keys
}

// allowed are the paths, leaf first, on which no excluded key issues.
func (a Anchors) allowed(paths [][]*x509.Certificate) [][]*x509.Certificate {
	return slices.DeleteFunc(paths, func(path []*x509.Certificate) bool {
		return slices.ContainsFunc(path[1:], func(c *x509.Certificate) bool {
			return a.excluded[string(c.RawSubjectPublicKeyInfo)]
		})
	})
}

// Verify checks the x5c chain in h against the anchors at time now and
// returns the leaf certificate and the name of the anchor set that accepted
// it. When eku is non-empty the leaf must carry that extended key usage,
// whether crypto/x509 knows the OID or not. Anchors without a root pool
// accept nothing.
func Verify(h jose.Header, anchors []Anchors, now time.Time, eku asn1.ObjectIdentifier) (*x509.Certificate, string, error) {
	for _, a := range anchors {
		if a.Roots == nil {
			// A nil pool would mean the system roots: fail closed.
			continue
		}
		// The EKU is checked below for every certificate of the path.
		chains, err := h.Certificates(x509.VerifyOptions{
			Roots:       a.Roots,
			CurrentTime: now,
			KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		})
		if err != nil {
			continue
		}
		if chains = a.allowed(chains); len(chains) == 0 {
			continue
		}
		if len(eku) > 0 && len(allowedChains(chains, eku)) == 0 {
			// Another anchor set may allow it.
			continue
		}
		leaf := chains[0][0]
		if SelfSigned(leaf) {
			return nil, "", errors.New("x5c: the signing certificate must not be self-signed")
		}
		// crypto/x509 does not check the leaf's key usage. A key usage
		// extension without digitalSignature rules out signing; without the
		// extension any usage is allowed (RFC 5280 section 4.2.1.3).
		if _, ok := extension(leaf, oidKeyUsage); ok && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
			return nil, "", errors.New("x5c: the signing certificate's key usage leaves out digitalSignature")
		}
		if len(eku) > 0 && !hasEKU(leaf, eku) {
			return nil, "", errors.New("x5c: leaf certificate lacks the required extended key usage")
		}
		return leaf, a.Name, nil
	}
	return nil, "", errors.New("x5c: chain does not verify against any trust anchor")
}

// VerifyChain is Verify for a chain that does not come from a JOSE header,
// such as the x5chain of a COSE message (RFC 9360): chain holds the leaf
// first, then any intermediates.
func VerifyChain(chain []*x509.Certificate, anchors []Anchors, now time.Time, eku asn1.ObjectIdentifier) (*x509.Certificate, string, error) {
	return VerifyChainWith(chain, anchors, now, eku, nil)
}

// VerifyChainWith is VerifyChain with a check of its own on the verified
// path, leaf first and trust anchor last: a path it refuses counts as not
// verified, and its error is returned when no other path verifies.
func VerifyChainWith(chain []*x509.Certificate, anchors []Anchors, now time.Time, eku asn1.ObjectIdentifier, accept func(path []*x509.Certificate) error) (*x509.Certificate, string, error) {
	if len(chain) == 0 || slices.Contains(chain, nil) {
		return nil, "", errors.New("x5c: no certificate chain, or a nil certificate in it")
	}
	intermediates := x509.NewCertPool()
	for _, c := range chain[1:] {
		intermediates.AddCert(c)
	}
	leaf := chain[0]
	var refused error
	for _, a := range anchors {
		if a.Roots == nil {
			// A nil pool would mean the system roots: fail closed.
			continue
		}
		chains, err := leaf.Verify(x509.VerifyOptions{
			Roots:         a.Roots,
			Intermediates: intermediates,
			CurrentTime:   now,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		})
		if err != nil {
			continue
		}
		// Only the paths that allow the EKU go on to accept, so one path
		// meets every check.
		chains = a.allowed(chains)
		if len(eku) > 0 {
			chains = allowedChains(chains, eku)
		}
		if len(chains) == 0 {
			// Another anchor set may allow it.
			continue
		}
		if SelfSigned(leaf) {
			return nil, "", errors.New("x5c: the signing certificate must not be self-signed")
		}
		if leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
			return nil, "", errors.New("x5c: the signing certificate must be an end entity with the digitalSignature key usage")
		}
		if len(eku) > 0 && !hasEKU(leaf, eku) {
			return nil, "", errors.New("x5c: leaf certificate lacks the required extended key usage")
		}
		if accept != nil {
			if refused = acceptAny(chains, accept); refused != nil {
				continue
			}
		}
		return leaf, a.Name, nil
	}
	if refused != nil {
		return nil, "", refused
	}
	return nil, "", errors.New("x5c: chain does not verify against any trust anchor")
}

// acceptAny returns nil when accept takes one of the paths, else the error
// of the last.
func acceptAny(paths [][]*x509.Certificate, accept func([]*x509.Certificate) error) error {
	var err error
	for _, p := range paths {
		if err = accept(p); err == nil {
			return nil
		}
	}
	return err
}

// SelfSigned reports whether cert is signed by its own key, as a root is.
// HAIP 1.0 forbids self-signed signing certificates and trust anchors in
// x5c.
func SelfSigned(cert *x509.Certificate) bool {
	// CheckSignatureFrom would refuse a non-CA certificate as its own
	// parent; check the signature with the certificate's own key instead.
	return bytes.Equal(cert.RawSubject, cert.RawIssuer) &&
		cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}

// allowedChains are the chains in which every issuing certificate allows
// eku. crypto/x509 checks that only for the EKUs it knows, so it is checked
// here for every EKU.
func allowedChains(chains [][]*x509.Certificate, eku asn1.ObjectIdentifier) [][]*x509.Certificate {
	var out [][]*x509.Certificate
	for _, chain := range chains {
		if !slices.ContainsFunc(chain[1:], func(c *x509.Certificate) bool { return !AllowsEKU(c, eku) }) {
			out = append(out, chain)
		}
	}
	return out
}

// AllowsEKU reports whether cert's extended key usage allows eku: no EKU
// extension, anyExtendedKeyUsage, or eku itself. An EKU extension without
// key purposes allows nothing (RFC 5280 section 4.2.1.12 requires one);
// crypto/x509 parses it like an absent one.
func AllowsEKU(cert *x509.Certificate, eku asn1.ObjectIdentifier) bool {
	oids, present := ekus(cert)
	return !present || slices.ContainsFunc(oids, func(o asn1.ObjectIdentifier) bool { return o.Equal(oidAnyEKU) || o.Equal(eku) })
}

// hasEKU reports whether cert names oid as a key purpose.
func hasEKU(cert *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	oids, _ := ekus(cert)
	return slices.ContainsFunc(oids, oid.Equal)
}

// ekus are the key purposes in cert's EKU extension, read from the
// extension itself so an OID crypto/x509 knows counts like one it does not.
func ekus(cert *x509.Certificate) (oids []asn1.ObjectIdentifier, present bool) {
	e, present := extension(cert, oidExtKeyUsage)
	if present {
		// crypto/x509 parsed the extension already.
		_, _ = asn1.Unmarshal(e.Value, &oids)
	}
	return oids, present
}

// extension returns cert's extension with the given id.
func extension(cert *x509.Certificate, id asn1.ObjectIdentifier) (pkix.Extension, bool) {
	i := slices.IndexFunc(cert.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(id) })
	if i < 0 {
		return pkix.Extension{}, false
	}
	return cert.Extensions[i], true
}

var (
	oidKeyUsage    = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidExtKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidAnyEKU      = asn1.ObjectIdentifier{2, 5, 29, 37, 0}
)

// Header returns the x5c header value for a chain, leaf first, as base64
// (not base64url) DER per RFC 7515 section 4.1.6.
func Header(chain []*x509.Certificate) []string {
	out := make([]string, len(chain))
	for i, c := range chain {
		out[i] = base64.StdEncoding.EncodeToString(c.Raw)
	}
	return out
}
