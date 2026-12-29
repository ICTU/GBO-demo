package walletstatus_test

import (
	"context"
	"encoding/asn1"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gbo-demo/eudi-credential-issuer/internal/walletstatus"
	"gbo-demo/oid4vc-kit/statuslist"
	"gbo-demo/oid4vc-kit/testpki"
	"gbo-demo/oid4vc-kit/x5c"
)

const uri = "https://wallet-provider.test/status/1"

// lists serves the Status List Tokens of a wallet provider and counts the
// fetches.
type lists struct {
	signer  testpki.Cert
	revoked []int
	ttl     time.Duration
	// valid is how long a list is valid, 24 hours when zero.
	valid   time.Duration
	down    bool
	fetches int
}

func (l *lists) fetch(t *testing.T, now func() time.Time) walletstatus.Fetcher {
	return func(_ context.Context, u string) (string, error) {
		l.fetches++
		if l.down {
			return "", errors.New("unreachable")
		}
		valid := l.valid
		if valid == 0 {
			valid = 24 * time.Hour
		}
		token, err := statuslist.Sign(statuslist.Token{URI: u, IssuedAt: now(), Expires: now().Add(valid), TTL: l.ttl, Size: 16, Revoked: l.revoked},
			l.signer.Key, x5c.Header(l.signer.Chain))
		if err != nil {
			t.Fatal(err)
		}
		return token, nil
	}
}

func setup(t *testing.T) (*lists, *walletstatus.Checker, []x5c.Anchors, *time.Time) {
	t.Helper()
	root := testpki.NewRoot(t, "wallet provider")
	l := &lists{signer: root.Issue(t, testpki.Options{EKU: []asn1.ObjectIdentifier{statuslist.SignerEKU}}), revoked: []int{5}}
	now := time.Now()
	clock := func() time.Time { return now }
	return l, &walletstatus.Checker{Fetch: l.fetch(t, clock), Now: clock}, []x5c.Anchors{x5c.NewAnchors("wp", root.Cert)}, &now
}

func TestRevoked(t *testing.T) {
	ctx := context.Background()
	t.Run("an entry that is set is revoked, another is not", func(t *testing.T) {
		_, c, anchors, _ := setup(t)
		for idx, want := range map[int]bool{5: true, 6: false} {
			got, err := c.Revoked(ctx, statuslist.Reference{URI: uri, Index: idx}, anchors)
			if err != nil || got != want {
				t.Errorf("entry %d: %v %v", idx, got, err)
			}
		}
	})
	t.Run("a list whose signer lacks the status list EKU is read", func(t *testing.T) {
		l, c, anchors, _ := setup(t)
		root := testpki.NewRoot(t, "reference wallet provider")
		l.signer = root.Issue(t, testpki.Options{})
		anchors = append(anchors, x5c.NewAnchors("lists", root.Cert))
		if got, err := c.Revoked(ctx, statuslist.Reference{URI: uri, Index: 5}, anchors); err != nil || !got {
			t.Fatalf("entry 5: %v %v", got, err)
		}
	})
	t.Run("a list signed under another root is an error, not a status", func(t *testing.T) {
		_, c, _, _ := setup(t)
		other := []x5c.Anchors{x5c.NewAnchors("other", testpki.NewRoot(t, "other").Cert)}
		if _, err := c.Revoked(ctx, statuslist.Reference{URI: uri, Index: 5}, other); err == nil {
			t.Fatal("no error")
		}
	})
	t.Run("an unreachable list is an error", func(t *testing.T) {
		l, c, anchors, _ := setup(t)
		l.down = true
		if _, err := c.Revoked(ctx, statuslist.Reference{URI: uri, Index: 5}, anchors); err == nil {
			t.Fatal("no error")
		}
	})
	t.Run("an entry outside the list is an error", func(t *testing.T) {
		_, c, anchors, _ := setup(t)
		if _, err := c.Revoked(ctx, statuslist.Reference{URI: uri, Index: 999}, anchors); err == nil {
			t.Fatal("no error")
		}
	})
}

// revoked reads ref and fails the test on an error.
func revoked(t *testing.T, c *walletstatus.Checker, ref statuslist.Reference, anchors []x5c.Anchors) bool {
	t.Helper()
	got, err := c.Revoked(context.Background(), ref, anchors)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestCache(t *testing.T) {
	ctx := context.Background()
	ref := statuslist.Reference{URI: uri, Index: 6}
	t.Run("a list is cached for its ttl", func(t *testing.T) {
		l, c, anchors, now := setup(t)
		l.ttl = time.Minute
		revoked(t, c, ref, anchors)
		*now = now.Add(30 * time.Second)
		revoked(t, c, ref, anchors)
		if l.fetches != 1 {
			t.Fatalf("%d fetches within the ttl", l.fetches)
		}
		l.revoked = []int{6}
		*now = now.Add(31 * time.Second)
		if got := revoked(t, c, ref, anchors); !got || l.fetches != 2 {
			t.Fatalf("after the ttl: revoked %v, %d fetches", got, l.fetches)
		}
	})
	t.Run("a cached list says nothing for other roots of the same name", func(t *testing.T) {
		_, c, anchors, _ := setup(t)
		revoked(t, c, ref, anchors)
		other := []x5c.Anchors{x5c.NewAnchors(anchors[0].Name, testpki.NewRoot(t, "other root").Cert)}
		if _, err := c.Revoked(ctx, ref, other); err == nil {
			t.Fatal("a list signed under other roots is accepted from the cache")
		}
	})
	t.Run("at most five minutes, whatever the ttl", func(t *testing.T) {
		l, c, anchors, now := setup(t)
		l.ttl = time.Hour
		revoked(t, c, ref, anchors)
		*now = now.Add(walletstatus.MaxAge + time.Second)
		revoked(t, c, ref, anchors)
		if l.fetches != 2 {
			t.Fatalf("%d fetches", l.fetches)
		}
	})
	t.Run("never past the list's exp", func(t *testing.T) {
		l, c, anchors, now := setup(t)
		l.ttl, l.valid = 5*time.Minute, 10*time.Second
		revoked(t, c, ref, anchors)
		*now = now.Add(2 * time.Minute)
		l.valid = 24 * time.Hour
		revoked(t, c, ref, anchors)
		if l.fetches != 2 {
			t.Fatalf("%d fetches: an expired list was used from the cache", l.fetches)
		}
	})
	t.Run("a failure is not cached", func(t *testing.T) {
		l, c, anchors, _ := setup(t)
		l.down = true
		if _, err := c.Revoked(ctx, ref, anchors); err == nil {
			t.Fatal("no error while down")
		}
		l.down = false
		if _, err := c.Revoked(ctx, ref, anchors); err != nil || l.fetches != 2 {
			t.Fatalf("%v, %d fetches", err, l.fetches)
		}
	})
	t.Run("a list verified against other anchors is fetched again", func(t *testing.T) {
		l, c, anchors, _ := setup(t)
		revoked(t, c, ref, anchors)
		other := []x5c.Anchors{x5c.NewAnchors("other", testpki.NewRoot(t, "other").Cert)}
		if _, err := c.Revoked(ctx, ref, other); err == nil || l.fetches != 2 {
			t.Fatalf("%v, %d fetches", err, l.fetches)
		}
	})
}

func TestHTTPFetcher(t *testing.T) {
	t.Run("only https", func(t *testing.T) {
		_, err := walletstatus.HTTPFetcher(http.DefaultClient)(context.Background(), "http://wallet-provider.test/status/1")
		if err == nil || !strings.Contains(err.Error(), "https") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("no redirects", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://elsewhere.test/list", http.StatusFound)
		}))
		defer srv.Close()
		if _, err := walletstatus.HTTPFetcher(srv.Client())(context.Background(), srv.URL); err == nil {
			t.Fatal("a redirect was followed")
		}
	})
}
