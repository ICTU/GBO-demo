// Package source calls the bronpoort over HTTP with the IssuableDocument
// contract of nl-wallet's issuance_server towards its attestation server,
// which eudi-adapter and qtsp-reference serve.
package source

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"gbo-demo/eudi-credential-issuer/internal/issuance"
)

// Client is a bronpoort client.
type Client struct {
	HTTP *http.Client
	// Endpoints maps a credential configuration id to the backend URL that
	// serves it.
	Endpoints map[string]string
	// Clients maps a credential configuration id to the HTTP client for a
	// backend with TLS roots of its own; HTTP serves the others.
	Clients map[string]*http.Client
}

// WithRoots returns a client like base that trusts only roots, for a
// backend whose TLS certificate is signed by a CA of its own.
func WithRoots(base *http.Client, roots *x509.CertPool) *http.Client {
	transport, ok := base.Transport.(*http.Transport)
	if !ok {
		transport, _ = http.DefaultTransport.(*http.Transport)
	}
	transport = transport.Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	client := *base
	client.Transport = transport
	return &client
}

// subjectRequest is what a pre-authorized offer sends: the subject the
// offer caller named. It is an object, so a backend cannot mistake it for a
// wallet disclosure, which is an array. Origin is "login" for the BSN from
// the citizen's login at GBO's authorization server.
type subjectRequest struct {
	Subject map[string]any `json:"subject"`
	Origin  string         `json:"origin,omitempty"`
}

type issuableDocument struct {
	ID              string         `json:"id"`
	Format          string         `json:"format"`
	AttestationType string         `json:"attestation_type"`
	Attributes      map[string]any `json:"attributes"`
}

// disclosedAttestations is the request of nl-wallet's issuance_server after
// a disclosure (attestation_data::disclosure::DisclosedAttestations): the
// disclosed attestations per DCQL credential query. Attributes are plain
// JSON values, as v0.5.0 sends them and the backends read them; v0.6.0 tags each value ({"type", "value"}).
type disclosedAttestations struct {
	ID           string                 `json:"id"`
	Attestations []disclosedAttestation `json:"attestations"`
}

type disclosedAttestation struct {
	AttestationType  string           `json:"attestation_type"`
	Format           string           `json:"format"`
	Attributes       map[string]any   `json:"attributes"`
	CA               string           `json:"ca"`
	IssuanceValidity issuanceValidity `json:"issuance_validity"`
	RevocationStatus string           `json:"revocation_status"`
}

type issuanceValidity struct {
	Signed     *time.Time `json:"signed,omitempty"`
	ValidFrom  *time.Time `json:"validFrom,omitempty"`
	ValidUntil *time.Time `json:"validUntil,omitempty"`
}

// requestBody is the request of the bronpoort for req, in one of three
// shapes. A disclosure is an array, in the form of nl-wallet's
// issuance_server v0.5.0, so that a backend sees a wallet disclosure; the
// PID was verified, its status list included: revocation_status is Valid.
// The subject of an offer and of a login are an object, a login marked with
// its origin.
func requestBody(req issuance.SourceRequest) any {
	switch pid := req.PID; {
	case pid != nil:
		var validity issuanceValidity
		if !pid.Signed.IsZero() {
			validity.Signed = &pid.Signed
		}
		if !pid.ValidFrom.IsZero() {
			validity.ValidFrom = &pid.ValidFrom
		}
		if !pid.ValidUntil.IsZero() {
			validity.ValidUntil = &pid.ValidUntil
		}
		return []disclosedAttestations{{ID: pid.QueryID, Attestations: []disclosedAttestation{{
			AttestationType: pid.AttestationType, Format: "dc+sd-jwt", Attributes: pid.Attributes,
			CA: pid.CA, IssuanceValidity: validity, RevocationStatus: "Valid",
		}}}}
	case req.BSN != "":
		return subjectRequest{Subject: map[string]any{"bsn": req.BSN}, Origin: "login"}
	default:
		return subjectRequest{Subject: req.Subject}
	}
}

// reissueRequest wraps the first request when a wallet renews its
// credential, so the backend logs that and tells apart why there is none.
type reissueRequest struct {
	Reissue any `json:"reissue"`
}

// Fetch posts the request to the configuration's endpoint, with the
// parameters in the query, and reads the IssuableDocument list the
// attestation server of nl-wallet's issuance_server returns. The QTSP
// callback serves it for the offers the QTSP makes, with its reference to
// the result as subject ({"qtsp_request": ref}).
func (c *Client) Fetch(ctx context.Context, configurationID string, req issuance.SourceRequest) ([]issuance.SourceDocument, error) {
	body := requestBody(req)
	if req.Reissue {
		body = reissueRequest{Reissue: body}
	}
	return c.post(ctx, configurationID, body, req.Parameters, req.Reissue)
}

// The longest answers that are read: a document list, and the reason why
// there is none.
const (
	maxDocuments = 1 << 20
	maxReason    = 1 << 16
)

// readWhole reads an answer to its end. One that was cut off, or that is
// longer than limit, is an error: what was read of it may say something else
// than the whole.
func readWhole(r io.Reader, limit int64) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("the answer is longer than %d bytes", limit)
	}
	return body, nil
}

// noDocuments is the error of an answer other than 200. For a first
// issuance 404 is no data, and any other status an unavailable source. A
// re-issuance goes by the reason in the body: only an answer that says so
// has consequences for the credentials the wallet has.
func noDocuments(resp *http.Response, reissue bool) error {
	if !reissue {
		if resp.StatusCode == http.StatusNotFound {
			return issuance.ErrNoData
		}
		return fmt.Errorf("%w: status %d", issuance.ErrSourceUnavailable, resp.StatusCode)
	}
	var answer struct {
		Error string `json:"error"`
	}
	// An answer that is not whole, or not JSON as a whole, says nothing.
	body, err := readWhole(resp.Body, maxReason)
	if err != nil || json.Unmarshal(body, &answer) != nil {
		answer.Error = ""
	}
	switch {
	case resp.StatusCode == http.StatusNotFound && answer.Error == "no_data":
		return issuance.ErrNoData
	case resp.StatusCode == http.StatusForbidden && answer.Error == "refused":
		return issuance.ErrRefused
	}
	return fmt.Errorf("%w: status %d", issuance.ErrSourceUnavailable, resp.StatusCode)
}

// post sends request to the configuration's endpoint and reads the
// IssuableDocument list.
func (c *Client) post(ctx context.Context, configurationID string, request any, parameters map[string]string, reissue bool) ([]issuance.SourceDocument, error) {
	endpoint, ok := c.Endpoints[configurationID]
	if !ok {
		return nil, fmt.Errorf("%w: no endpoint for %s", issuance.ErrSourceUnavailable, configurationID)
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("%w: bad endpoint", issuance.ErrSourceUnavailable)
	}
	q := u.Query()
	for k, v := range parameters {
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()
	body, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	client := c.HTTP
	if own, ok := c.Clients[configurationID]; ok {
		client = own
	}
	resp, err := client.Do(req)
	if err != nil {
		// The URL may carry a secret path (the QTSP callback): report the
		// cause only, as it may reach a log or an API answer.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return nil, fmt.Errorf("%w: %v", issuance.ErrSourceUnavailable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, noDocuments(resp, reissue)
	}
	var docs []issuableDocument
	answer, err := readWhole(resp.Body, maxDocuments)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", issuance.ErrBadSourceData, err)
	}
	// Numbers stay json.Number: whole numbers beyond 2^53 keep their value.
	dec := json.NewDecoder(bytes.NewReader(answer))
	dec.UseNumber()
	if err := dec.Decode(&docs); err != nil {
		return nil, fmt.Errorf("%w: %v", issuance.ErrBadSourceData, err)
	}
	// The list is the whole answer: an empty list that more follows is not
	// one without data.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: the answer does not end after the list", issuance.ErrBadSourceData)
	}
	if docs == nil {
		return nil, fmt.Errorf("%w: null instead of a list", issuance.ErrBadSourceData)
	}
	if len(docs) == 0 {
		return nil, issuance.ErrNoData
	}
	out := make([]issuance.SourceDocument, len(docs))
	for i, d := range docs {
		out[i] = issuance.SourceDocument{AttestationType: d.AttestationType, Format: d.Format, Attributes: d.Attributes}
	}
	return out, nil
}
