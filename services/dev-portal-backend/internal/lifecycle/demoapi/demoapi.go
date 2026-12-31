// Package demoapi reaches the demo API of the credential issuer
// (/demo/ on its internal port). That API has no authentication and is only
// reachable on the compose network; the browser never reaches it.
package demoapi

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"gbo-demo/dev-portal-backend/internal/lifecycle"
)

// MaxAnswer bounds what the portal takes back from the issuer.
const MaxAnswer = 1 << 20

// Client implements lifecycle.Issuer.
type Client struct {
	base string
	http *http.Client
}

// New returns a client for the issuer's internal address, for example
// http://eudi-credential-issuer.eudi-internal:8081.
func New(internalURL string, timeout time.Duration) *Client {
	return &Client{base: strings.TrimRight(internalURL, "/"), http: &http.Client{Timeout: timeout}}
}

func (c *Client) Call(ctx context.Context, method, path string, body []byte) (lifecycle.Answer, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return lifecycle.Answer{}, err
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return lifecycle.Answer{}, fmt.Errorf("%w: %w", lifecycle.ErrIssuerUnavailable, err)
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, MaxAnswer))
	if err != nil {
		return lifecycle.Answer{}, fmt.Errorf("%w: %w", lifecycle.ErrIssuerUnavailable, err)
	}
	return lifecycle.Answer{Status: resp.StatusCode, Body: answer}, nil
}
