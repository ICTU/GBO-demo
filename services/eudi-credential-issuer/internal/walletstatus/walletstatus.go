// Package walletstatus reads the status lists of wallet providers: the
// entries of a Wallet Instance (client_status in the WIA) and of a key
// storage (key_storage_status in a key attestation), for the issuer's
// WalletStatus port.
package walletstatus

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"gbo-demo/oid4vc-kit/statuslist"
	"gbo-demo/oid4vc-kit/x5c"
)

// MaxAge bounds how long a fetched list is used, whatever its ttl says.
const MaxAge = 5 * time.Minute

// Fetcher returns the Status List Token at uri.
type Fetcher func(ctx context.Context, uri string) (string, error)

// Checker fetches a list, verifies it against the anchors of the wallet
// providers the profile trusts, and caches it for its ttl, at most MaxAge
// and never past its exp.
// Any status other than valid (0) counts as revoked.
type Checker struct {
	Fetch Fetcher
	Now   func() time.Time

	mu    sync.Mutex
	lists map[string]cached
}

type cached struct {
	list statuslist.List
	// anchors are what the list was verified against.
	anchors []x5c.Anchors
	until   time.Time
}

// sameAnchors reports whether a and b hold the same roots: a name says
// nothing here, as a provider's wallet and key attestations share one.
func sameAnchors(a, b []x5c.Anchors) bool {
	return slices.EqualFunc(a, b, func(x, y x5c.Anchors) bool { return x.Name == y.Name && x.Roots.Equal(y.Roots) })
}

// HTTPFetcher fetches over https only and follows no redirects: the uri
// comes from an attestation, signed by a trusted wallet provider.
func HTTPFetcher(base *http.Client) Fetcher {
	client := *base
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return func(ctx context.Context, uri string) (string, error) {
		if u, err := url.Parse(uri); err != nil || u.Scheme != "https" {
			return "", fmt.Errorf("status list %q is not an https URL", uri)
		}
		return statuslist.Fetch(ctx, &client, uri)
	}
}

// Revoked reports whether entry ref.Index of the list at ref.URI is set.
func (c *Checker) Revoked(ctx context.Context, ref statuslist.Reference, anchors []x5c.Anchors) (bool, error) {
	list, err := c.list(ctx, ref.URI, anchors)
	if err != nil {
		return false, err
	}
	st, err := list.Status(ref.Index)
	if err != nil {
		return false, err
	}
	return st != 0, nil
}

func (c *Checker) list(ctx context.Context, uri string, anchors []x5c.Anchors) (statuslist.List, error) {
	now := c.Now()
	names := make([]string, len(anchors))
	for i, a := range anchors {
		names[i] = a.Name
	}
	// A list verified against one set of anchors says nothing for another.
	key := uri + " " + strings.Join(names, ",")
	c.mu.Lock()
	if hit, ok := c.lists[key]; ok && now.Before(hit.until) && sameAnchors(hit.anchors, anchors) {
		c.mu.Unlock()
		return hit.list, nil
	}
	c.mu.Unlock()
	token, err := c.Fetch(ctx, uri)
	if err != nil {
		return statuslist.List{}, err
	}
	// No status list EKU: the EU reference wallet provider signs its lists
	// with a certificate without it. The anchors decide who may sign.
	list, err := statuslist.VerifySigner(token, uri, anchors, now, nil)
	if err != nil {
		return statuslist.List{}, err
	}
	until := now.Add(MaxAge)
	if list.TTL > 0 && now.Add(list.TTL).Before(until) {
		until = now.Add(list.TTL)
	}
	if !list.Expires.IsZero() && list.Expires.Before(until) {
		until = list.Expires
	}
	c.mu.Lock()
	if c.lists == nil {
		c.lists = map[string]cached{}
	}
	c.lists[key] = cached{list: list, anchors: anchors, until: until}
	c.mu.Unlock()
	return list, nil
}
