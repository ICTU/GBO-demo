// Package waltid drives walt.id's Wallet API 2 as the business wallet. The
// demo decides for the company; a real business wallet asks a person or
// follows a mandate.
package waltid

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"gbo-demo/business-wallet-demo/internal/demo"
)

const maxBody = 1 << 20

// Client is a wallet API without login: only this service may reach it.
type Client struct {
	Base string
	HTTP *http.Client
}

// statusError is an answer of the wallet that is not a success.
type statusError struct {
	code int
	body string
}

func (e statusError) Error() string { return fmt.Sprintf("the wallet answered %d: %s", e.code, e.body) }

func (c Client) call(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.Base, "/")+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxBody))
	if err != nil {
		return err
	}
	if res.StatusCode/100 != 2 {
		return statusError{res.StatusCode, string(raw[:min(len(raw), 400)])}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

// Create makes a wallet with a key that this service generates: the API does
// not return the public half of a key it generates, and the EBWOID is bound
// to it.
func (c Client) Create(ctx context.Context) (string, jose.JSONWebKey, error) {
	var wallet struct {
		ID string `json:"walletId"`
	}
	if err := c.call(ctx, http.MethodPost, "/wallet", struct{}{}, &wallet); err != nil {
		return "", jose.JSONWebKey{}, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", jose.JSONWebKey{}, err
	}
	private := jose.JSONWebKey{Key: key}
	in := map[string]any{"key": map[string]any{"type": "jwk", "jwk": private}}
	if err := c.call(ctx, http.MethodPost, path(wallet.ID, "keys/import"), in, nil); err != nil {
		return "", jose.JSONWebKey{}, err
	}
	return wallet.ID, private.Public(), nil
}

func path(id, rest string) string { return "/wallet/" + url.PathEscape(id) + "/" + rest }

func (c Client) Import(ctx context.Context, id, credential string) error {
	return c.call(ctx, http.MethodPost, path(id, "credentials/import"), map[string]string{"rawCredential": credential}, nil)
}

// presented is the wallet's report of what it sent to the verifier.
type presented struct {
	Success    *bool  `json:"transmission_success"`
	RedirectTo string `json:"redirect_to"`
	// Response is the verifier's own answer. Its error code tells a refusal
	// from an outage: this version of the API does not give the HTTP status.
	Response struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	} `json:"verifier_response"`
}

func (c Client) Present(ctx context.Context, id, link string) (string, error) {
	var out presented
	if err := c.call(ctx, http.MethodPost, path(id, "credentials/present"), map[string]string{"requestUrl": link}, &out); err != nil {
		return "", err
	}
	switch answer := out.Response; {
	case answer.Error == "invalid_request", answer.Error == "access_denied":
		return "", fmt.Errorf("%w: %s", demo.ErrRefused, answer.Description)
	case out.Success == nil || !*out.Success || out.RedirectTo == "":
		return "", fmt.Errorf("the verifier answered %q %q", answer.Error, answer.Description)
	}
	return out.RedirectTo, nil
}

func (c Client) Decline(ctx context.Context, id, link string) error {
	return c.call(ctx, http.MethodPost, path(id, "credentials/present/reject"), map[string]string{"requestUrl": link}, nil)
}

func (c Client) Receive(ctx context.Context, id, offer string) error {
	var out struct {
		IDs []string `json:"credentialIds"`
	}
	if err := c.call(ctx, http.MethodPost, path(id, "credentials/receive"), map[string]string{"offerUrl": offer}, &out); err != nil {
		// The wallet's answer may quote the offer, with the code that
		// redeems it. The wallet logs the reason itself.
		var answer statusError
		if errors.As(err, &answer) {
			return fmt.Errorf("the wallet answered %d", answer.code)
		}
		return err
	}
	if len(out.IDs) == 0 {
		return errors.New("the wallet received nothing")
	}
	return nil
}

// Cards are the attestations in the wallet, in the order they came in.
func (c Client) Cards(ctx context.Context, id string) ([]demo.Card, error) {
	var list []struct {
		ID    string    `json:"id"`
		Added time.Time `json:"addedAt"`
	}
	if err := c.call(ctx, http.MethodGet, path(id, "credentials"), nil, &list); err != nil {
		return nil, err
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].Added.Before(list[j].Added) })
	out := make([]demo.Card, 0, len(list))
	for _, entry := range list {
		var stored struct {
			Credential struct {
				Data        map[string]any `json:"credentialData"`
				Disclosures []struct {
					Name  string `json:"name"`
					Value any    `json:"value"`
				} `json:"disclosures"`
			} `json:"credential"`
		}
		if err := c.call(ctx, http.MethodGet, path(id, "credentials/"+url.PathEscape(entry.ID)), nil, &stored); err != nil {
			return nil, err
		}
		card := demo.Card{}
		card.Type, _ = stored.Credential.Data["vct"].(string)
		_, card.Bound = stored.Credential.Data["cnf"]
		for _, d := range stored.Credential.Disclosures {
			card.Claims = append(card.Claims, demo.Claim{Name: d.Name, Value: fmt.Sprint(d.Value)})
		}
		sort.Slice(card.Claims, func(i, j int) bool { return card.Claims[i].Name < card.Claims[j].Name })
		out = append(out, card)
	}
	return out, nil
}
