// Package gbo reads what GBO publishes: the offers of the adapter, their
// links at the credential issuer, and the page after a disclosure.
package gbo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"gbo-demo/business-wallet-demo/internal/demo"
)

const maxBody = 1 << 20

type Client struct {
	// Adapter and Issuer are the base URLs of the eudi-adapter and of the
	// credential issuer. A page after a disclosure is fetched only from the
	// issuer.
	Adapter, Issuer string
	HTTP            *http.Client
}

func (c Client) get(ctx context.Context, address string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return 0, nil, withoutURL(err)
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return 0, nil, withoutURL(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxBody))
	return res.StatusCode, body, err
}

// withoutURL drops the address from an error of net/http or net/url: that of a
// page after a disclosure holds the code that opens it, and errors are logged.
func withoutURL(err error) error {
	var u *url.Error
	if errors.As(err, &u) {
		return fmt.Errorf("the request failed: %w", u.Err)
	}
	return err
}

func (c Client) list(ctx context.Context, address string, out any) error {
	code, body, err := c.get(ctx, address)
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return fmt.Errorf("%s answered %d", address, code)
	}
	return json.Unmarshal(body, out)
}

// Offers are the offers to an organisation that the issuer has a link for on
// its eudi profile.
func (c Client) Offers(ctx context.Context) ([]demo.Offer, error) {
	var published []struct {
		Key         string `json:"key"`
		Type        string `json:"attestation_type"`
		Label       string `json:"label"`
		Description string `json:"description"`
		SourceID    string `json:"source_id"`
		Subject     string `json:"subject"`
	}
	if err := c.list(ctx, strings.TrimRight(c.Adapter, "/")+"/eudi-offers.json", &published); err != nil {
		return nil, err
	}
	var links []struct {
		Provider string `json:"provider"`
		Key      string `json:"key"`
		Profiles map[string]struct {
			Link string `json:"link"`
		} `json:"profiles"`
	}
	if err := c.list(ctx, strings.TrimRight(c.Issuer, "/")+"/disclosure-offers", &links); err != nil {
		return nil, err
	}
	var out []demo.Offer
	for _, p := range published {
		if p.Subject != "organisation" {
			continue
		}
		for _, l := range links {
			if link := l.Profiles["eudi"].Link; l.Provider == p.SourceID && l.Key == p.Key && link != "" {
				out = append(out, demo.Offer{Key: p.Key, Type: p.Type, Label: p.Label, Description: p.Description, Source: p.SourceID, Link: link})
			}
		}
	}
	return out, nil
}

var offerLink = regexp.MustCompile(`href="(openid-credential-offer://[^"]+)"`)

func (c Client) CardOffer(ctx context.Context, page string) (string, error) {
	u, err := url.Parse(page)
	if err != nil {
		return "", withoutURL(err)
	}
	issuer, err := url.Parse(c.Issuer)
	if err != nil {
		return "", err
	}
	if u.Scheme != issuer.Scheme || u.Host != issuer.Host {
		return "", fmt.Errorf("the page %s://%s is not of the issuer", u.Scheme, u.Host)
	}
	if strings.HasSuffix(u.Path, "/no-data") {
		return "", demo.ErrNoData
	}
	code, body, err := c.get(ctx, page)
	if err != nil {
		return "", err
	}
	match := offerLink.FindSubmatch(body)
	if code != http.StatusOK || match == nil {
		return "", fmt.Errorf("the issuer's page answered %d without an offer", code)
	}
	return html.UnescapeString(string(match[1])), nil
}
