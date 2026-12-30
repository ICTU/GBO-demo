package oid4vp

import (
	"context"
	"crypto"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"gbo-demo/oid4vc-kit/mdoc"
	"gbo-demo/oid4vc-kit/statuslist"
	"gbo-demo/oid4vc-kit/x5c"
)

// verifyMDoc verifies a base64url DeviceResponse (appendix B.2.5): the
// mdoc against the anchors, its device signature against the session
// transcript of this session, the disclosed elements against the query and
// the copy's status list. A disclosed element the query did not ask for is
// refused, as is a copy without a status the verifier can check.
func (v Verifier) verifyMDoc(ctx context.Context, presentation string, s Session, now time.Time) (Disclosure, error) {
	q := s.Query.Credentials[0]
	raw, err := base64.RawURLEncoding.DecodeString(presentation)
	if err != nil {
		return Disclosure{}, errors.New("oid4vp: the mdoc presentation is not base64url")
	}
	jwk := s.Key.PublicJWK()
	thumbprint, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		return Disclosure{}, err
	}
	transcript, err := mdoc.OpenID4VPSessionTranscript(s.ClientID, s.Nonce, thumbprint, s.ResponseURI)
	if err != nil {
		return Disclosure{}, err
	}
	doc, err := mdoc.VerifyDeviceResponse(raw, q.Meta.DocTypeValue, transcript, v.Anchors, now, CredentialSignerEKU)
	if err != nil {
		return Disclosure{}, err
	}
	if doc.Expired && !v.ReportStatus {
		return Disclosure{}, errors.New("oid4vp: the credential has expired")
	}
	if err := checkElements(doc.Items, q); err != nil {
		return Disclosure{}, err
	}
	d := Disclosure{Items: doc.Items, HolderKey: doc.DeviceKey, Anchor: doc.Anchor, Issuer: doc.Signer, Status: StatusValid}
	if doc.Expired {
		d.Status = StatusExpired
	}
	if doc.Status == nil {
		// An mdoc whose MSO names only another mechanism, such as an
		// identifier list, has a status this verifier cannot check.
		if len(doc.StatusMechanisms) > 0 {
			return Disclosure{}, fmt.Errorf("oid4vp: the credential's status mechanisms %v are not supported", doc.StatusMechanisms)
		}
		if !v.AcceptShortLived || doc.ValidUntil.Sub(doc.ValidFrom) > ShortLivedMax {
			return Disclosure{}, errors.New("oid4vp: the credential has no status list reference and is valid for more than 24 hours")
		}
		if !doc.Expired {
			d.Status = StatusShortLived
		}
		return d, nil
	}
	if err := v.checkMDocStatus(ctx, doc, now); errors.Is(err, ErrRevoked) && v.ReportStatus {
		d.Status = StatusRevoked
	} else if err != nil {
		return Disclosure{}, err
	}
	return d, nil
}

// checkElements requires every element the query asks for, and no other.
func checkElements(items map[string]map[string]any, q CredentialQuery) error {
	asked := map[[2]string]bool{}
	for _, cl := range q.Claims {
		asked[[2]string{cl.Path[0], cl.Path[1]}] = true
		if _, ok := items[cl.Path[0]][cl.Path[1]]; !ok {
			return fmt.Errorf("oid4vp: claim %v is not disclosed", cl.Path)
		}
	}
	for _, ns := range slices.Sorted(maps.Keys(items)) {
		for _, id := range slices.Sorted(maps.Keys(items[ns])) {
			if !asked[[2]string{ns, id}] {
				return fmt.Errorf("oid4vp: claim [%s %s] is disclosed but not asked for", ns, id)
			}
		}
	}
	return nil
}

// checkMDocStatus fetches the copy's status list in CWT form and requires
// its entry to be valid. The list chains to the certificate the MSO names
// in status_list (EAA-6.2.10.1-06.1.1), or else to the CA that issued the
// document signer (EAA-6.2.10.1-06.2.1): the top certificate of the list's
// chain is then signed by that CA, directly or through CAs the chain
// carries.
func (v Verifier) checkMDocStatus(ctx context.Context, doc mdoc.Verified, now time.Time) error {
	anchor := doc.StatusCertificate
	if anchor == nil {
		anchor = doc.SignerIssuer
	}
	anchors := []x5c.Anchors{x5c.NewAnchors("status list anchor", anchor)}
	token, err := v.FetchStatusCWT(ctx, doc.Status.URI)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrStatusUnavailable, err)
	}
	list, err := statuslist.VerifyCWT(token, doc.Status.URI, anchors, now)
	if err != nil {
		return err
	}
	value, err := list.Status(doc.Status.Index)
	if err != nil {
		return err
	}
	if value != 0 {
		return ErrRevoked
	}
	return nil
}
