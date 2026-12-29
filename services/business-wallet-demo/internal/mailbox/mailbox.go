// Package mailbox reads the mailbox of services/qerds-demo, where registered
// deliveries for a company arrive.
package mailbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// maxAnswer is above the largest document the access points pass on.
const maxAnswer = 6 << 20

var ErrUnknown = errors.New("no such message for this company")

// Message is a message in the mailbox of a company.
type Message struct {
	ID       string    `json:"id"`
	Sender   string    `json:"sender"`
	Received time.Time `json:"received"`
}

type Client struct {
	Base string
	HTTP *http.Client
}

func (c Client) Messages(ctx context.Context, euid string) ([]Message, error) {
	raw, err := c.get(ctx, "/mailboxes/"+url.PathEscape(euid)+"/messages")
	if err != nil {
		return nil, err
	}
	var out []Message
	return out, json.Unmarshal(raw, &out)
}

func (c Client) Document(ctx context.Context, euid, id string) ([]byte, error) {
	return c.get(ctx, "/mailboxes/"+url.PathEscape(euid)+"/messages/"+url.PathEscape(id)+"/document")
}

func (c Client) get(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Base+path, nil)
	if err != nil {
		return nil, err
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	switch res.StatusCode {
	case http.StatusOK:
		return io.ReadAll(io.LimitReader(res.Body, maxAnswer))
	case http.StatusNotFound:
		return nil, ErrUnknown
	}
	return nil, fmt.Errorf("the mailbox answered %s", res.Status)
}
