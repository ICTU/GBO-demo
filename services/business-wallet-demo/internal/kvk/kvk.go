// Package kvk is a test business register that signs EBWOIDs: the owner
// identification data of a European Business Wallet. It stands in for the
// provider of that attestation and is not the KVK. It has a certificate
// chain of its own, apart from those of the credential issuer.
package kvk

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"gbo-demo/oid4vc-kit/oid4vp"
	"gbo-demo/oid4vc-kit/sdjwtvc"
	"gbo-demo/oid4vc-kit/statuslist"
	"gbo-demo/oid4vc-kit/x5c"
)

const (
	// Type is the vct of an EBWOID in the WE BUILD rulebook (rb-ebwoid).
	Type = "uri:eu.ebw.oid.1"

	validity       = 30 * 24 * time.Hour
	statusListSize = 1024
	statusTokenTTL = time.Minute
	// A second run of Provision renews a chain that ends within this time.
	renewBefore = 60 * 24 * time.Hour

	rootFile, signerFile, statusFile = "root", "signer", "status"
)

var subject = pkix.Name{CommonName: "GBO demo test business register", Organization: []string{"GBO demo test business register"}, Country: []string{"NL"}}

// Provision writes the register's root, signer and status signer to dir and
// adds the root to rootsFile, the EBWOID issuers the credential issuer
// trusts. A second run keeps what is there and still valid. The root key is
// not kept: when the chain ends, everything is made again.
func Provision(dir, rootsFile string, now time.Time) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	root, err := readCertificate(filepath.Join(dir, rootFile+".pem"))
	var signers error
	for _, name := range []string{signerFile, statusFile} {
		_, _, err := readPair(dir, name)
		signers = errors.Join(signers, err)
	}
	switch {
	case err == nil && signers == nil && now.Add(renewBefore).Before(root.NotAfter):
	case err == nil || errors.Is(err, fs.ErrNotExist):
		if root, err = create(dir, now); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%s: %w", dir, err)
	}
	return addRoot(rootsFile, root)
}

func create(dir string, now time.Time) (*x509.Certificate, error) {
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	name := subject
	name.CommonName += " root"
	from, to := now.Add(-time.Hour), now.AddDate(1, 0, 0)
	rootTemplate := &x509.Certificate{
		SerialNumber: serial(), Subject: name, NotBefore: from, NotAfter: to,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	root, err := sign(rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		return nil, err
	}
	for file, eku := range map[string]asn1.ObjectIdentifier{signerFile: oid4vp.CredentialSignerEKU, statusFile: statuslist.SignerEKU} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		leaf, err := sign(&x509.Certificate{
			SerialNumber: serial(), Subject: subject, NotBefore: from, NotAfter: to,
			BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, UnknownExtKeyUsage: []asn1.ObjectIdentifier{eku},
		}, root, &key.PublicKey, rootKey)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(dir, file+"-key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(dir, file+".pem"), encode(leaf), 0o644); err != nil {
			return nil, err
		}
	}
	return root, os.WriteFile(filepath.Join(dir, rootFile+".pem"), encode(root), 0o644)
}

func sign(template, parent *x509.Certificate, public *ecdsa.PublicKey, key *ecdsa.PrivateKey) (*x509.Certificate, error) {
	der, err := x509.CreateCertificate(rand.Reader, template, parent, public, key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		panic(err)
	}
	return n
}

func encode(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

// addRoot leaves the other issuers in the file as they are, but takes out an
// earlier root of this register.
func addRoot(file string, root *x509.Certificate) error {
	body, err := os.ReadFile(file)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	var out []byte
	for rest := body; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			if len(strings.TrimSpace(string(rest))) > 0 {
				return fmt.Errorf("%s holds something that is not PEM", file)
			}
			break
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		if cert.Subject.String() != root.Subject.String() {
			out = append(out, encode(cert)...)
		}
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return err
	}
	return os.WriteFile(file, append(out, encode(root)...), 0o644)
}

func readCertificate(file string) (*x509.Certificate, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("%s is not PEM", file)
	}
	return x509.ParseCertificate(block.Bytes)
}

func readPair(dir, name string) (crypto.Signer, []string, error) {
	cert, err := readCertificate(filepath.Join(dir, name+".pem"))
	if err != nil {
		return nil, nil, err
	}
	raw, err := os.ReadFile(filepath.Join(dir, name+"-key.pem"))
	if err != nil {
		return nil, nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, nil, fmt.Errorf("%s-key.pem is not PEM", name)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, nil, err
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || !key.PublicKey.Equal(cert.PublicKey) {
		return nil, nil, fmt.Errorf("%s-key.pem is not the key of %s.pem", name, name)
	}
	return key, x5c.Header([]*x509.Certificate{cert}), nil
}

// Register signs EBWOIDs and keeps their status. The status is in memory: a
// restart forgets which were revoked.
type Register struct {
	signer    *sdjwtvc.Signer
	statusKey crypto.Signer
	statusX5C []string
	statusURI string
	now       func() time.Time

	mu      sync.Mutex
	next    int
	revoked []int
}

// Load reads what Provision wrote. statusURI is where a verifier finds the
// status list.
func Load(dir, statusURI string, now func() time.Time) (*Register, error) {
	key, chain, err := readPair(dir, signerFile)
	if err != nil {
		return nil, err
	}
	signer, err := sdjwtvc.NewSigner(key, chain)
	if err != nil {
		return nil, err
	}
	statusKey, statusChain, err := readPair(dir, statusFile)
	if err != nil {
		return nil, err
	}
	return &Register{signer: signer, statusKey: statusKey, statusX5C: statusChain, statusURI: statusURI, now: now}, nil
}

// Issue returns the EBWOID of a company, bound to the key of its wallet, and
// the number to revoke it by.
func (r *Register) Issue(euid, name string, holder jose.JSONWebKey) (string, int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.next == statusListSize {
		return "", 0, errors.New("the status list is full: restart the demo")
	}
	now := r.now()
	credential, err := r.signer.Issue(sdjwtvc.Credential{
		VCT: Type, IssuedAt: now, NotBefore: now.Add(-time.Minute), Expires: now.Add(validity), HolderKey: &holder,
		Status: &sdjwtvc.StatusReference{Index: r.next, URI: r.statusURI},
		Claims: map[string]any{"id": euid, "name": name},
	})
	if err != nil {
		return "", 0, err
	}
	r.next++
	return credential, r.next - 1, nil
}

// Revoke marks an EBWOID as revoked.
func (r *Register) Revoke(index int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !slices.Contains(r.revoked, index) {
		r.revoked = append(r.revoked, index)
	}
}

// StatusList is the signed status list as it is now.
func (r *Register) StatusList() (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	return statuslist.Sign(statuslist.Token{URI: r.statusURI, IssuedAt: now, Expires: now.Add(statusTokenTTL), TTL: statusTokenTTL,
		Size: statusListSize, Revoked: r.revoked}, r.statusKey, r.statusX5C)
}
