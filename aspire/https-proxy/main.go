// Command https-proxy adds https to the frontends of the local demo. They keep
// serving plain http on their own ports; this serves each of them over TLS on
// a second port, with the development certificate Aspire hands over.
//
//	https-proxy [-link http://localhost:15126=https://localhost:19005] \
//	    http://localhost:9000=https://localhost:19000 ...
//
// The pages and backends name each other by their http URLs: links, the
// consent redirects, the registered return locations. A browser that came in
// over https would leave it at the first of those, so the proxy replaces them
// in the pages, scripts and redirects it passes on. In JSON it touches the
// consent flow's redirect_to only: the rest is data, and may hold a URL that a
// person typed. The services themselves know the http URLs only.
//
// Demo shortcut: rewriting responses keeps https out of every service's
// configuration. A real deployment gives each service its own https URL.
package main

import (
	"bytes"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
)

func main() {
	log.SetFlags(0)
	var pairs []string // http origin, https origin, ...
	flag.Func("link", "rewrite http-origin=https-origin without serving it", func(s string) error {
		from, to, err := parsePair(s)
		pairs = append(pairs, from, to)
		return err
	})
	flag.Parse()
	served := map[string]string{} // https origin to http origin
	for _, arg := range flag.Args() {
		from, to, err := parsePair(arg)
		if err != nil {
			log.Fatal(err)
		}
		pairs = append(pairs, from, to)
		served[to] = from
	}

	certFile, keyFile := os.Getenv("TLS_CERT_FILE"), os.Getenv("TLS_KEY_FILE")
	if certFile == "" || keyFile == "" {
		log.Fatal("No trusted development certificate, so no https; the http ports work as usual. " +
			"Run `aspire certs trust` in a terminal and restart the AppHost.")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		log.Fatalf("development certificate: %v", err)
	}

	links := newLinks(pairs...)
	failed := make(chan error)
	for to, from := range served {
		upstream, listen := mustParse(from), mustParse(to)
		server := &http.Server{
			Addr:      listen.Host, // localhost: this machine only
			Handler:   newProxy(upstream, links),
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
		}
		go func() { failed <- server.ListenAndServeTLS("", "") }()
		log.Printf("%s -> %s", to, from)
	}
	log.Fatal(<-failed)
}

// links replaces http origins by their https ones.
type links struct {
	text *strings.Replacer // every occurrence
	json *strings.Replacer // only at the start of a redirect_to value
}

// newLinks takes http origin, https origin, and so on.
func newLinks(pairs ...string) links {
	const field = `"redirect_to":"`
	inJSON := make([]string, len(pairs))
	for i, origin := range pairs {
		inJSON[i] = field + origin
	}
	return links{text: strings.NewReplacer(pairs...), json: strings.NewReplacer(inJSON...)}
}

func mustParse(raw string) *url.URL {
	u, err := url.Parse(raw)
	if err != nil {
		log.Fatal(err)
	}
	return u
}

func parsePair(s string) (from, to string, err error) {
	from, to, ok := strings.Cut(s, "=")
	if !ok || !strings.HasPrefix(from, "http://") || !strings.HasPrefix(to, "https://") {
		return "", "", fmt.Errorf("%q is not http-origin=https-origin", s)
	}
	return from, to, nil
}

// newProxy forwards to upstream and replaces the links in what comes back.
func newProxy(upstream *url.URL, l links) http.Handler {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// The text has to arrive whole and uncompressed to be rewritten.
	transport.DisableCompression = true
	return &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(upstream)
			r.Out.Host = r.In.Host
			r.Out.Header.Del("Accept-Encoding")
			r.Out.Header.Del("Range")
		},
		ModifyResponse: func(res *http.Response) error { return l.rewrite(res) },
	}
}

func (l links) rewrite(res *http.Response) error {
	if location := res.Header.Get("Location"); location != "" {
		res.Header.Set("Location", l.text.Replace(location))
	}
	replacer := l.replacerFor(res.Header)
	if res.Request.Method == http.MethodHead || replacer == nil {
		return nil
	}
	body, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	if err := res.Body.Close(); err != nil {
		return err
	}
	replaced := []byte(replacer.Replace(string(body)))
	res.Body = io.NopCloser(bytes.NewReader(replaced))
	if len(body) > 0 { // a 204 or 304 has no body and keeps its headers
		res.ContentLength = int64(len(replaced))
		res.Header.Set("Content-Length", strconv.Itoa(len(replaced)))
	}
	return nil
}

// replacerFor returns what applies to a response with these headers, or nil.
// Event streams get nil: reading one to its end would hold back its events.
func (l links) replacerFor(h http.Header) *strings.Replacer {
	mediaType, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil || h.Get("Content-Encoding") != "" {
		return nil
	}
	switch mediaType {
	case "text/html", "text/javascript", "application/javascript":
		return l.text
	case "application/json":
		return l.json
	}
	return nil
}
