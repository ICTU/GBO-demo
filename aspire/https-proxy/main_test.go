package main

import (
	"bufio"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

var testLinks = newLinks(
	"http://localhost:9001", "https://localhost:19001",
	"http://localhost:9002", "https://localhost:19002",
)

// through answers a request to the proxy in front of upstream.
func through(t *testing.T, upstream http.HandlerFunc, path string) *http.Response {
	t.Helper()
	up := httptest.NewServer(upstream)
	t.Cleanup(up.Close)
	proxy := httptest.NewServer(newProxy(mustParse(up.URL), testLinks))
	t.Cleanup(proxy.Close)
	client := &http.Client{
		Timeout:       2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	res, err := client.Get(proxy.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = res.Body.Close() })
	return res
}

func TestConsentRedirectsStayOnHTTPS(t *testing.T) {
	res := through(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"redirect_to":"http://localhost:9001/return?code=a\u0026state=b"}`)
	}, "/")
	body, err := io.ReadAll(res.Body) // fails when Content-Length is the upstream's
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"redirect_to":"https://localhost:19001/return?code=a\u0026state=b"}`; string(body) != want {
		t.Errorf("body = %s, want %s", body, want)
	}
}

func TestLocationStaysOnHTTPS(t *testing.T) {
	res := through(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://localhost:9002/auth?flow=start", http.StatusFound)
	}, "/")
	if got, want := res.Header.Get("Location"), "https://localhost:19002/auth?flow=start"; got != want {
		t.Errorf("Location = %s, want %s", got, want)
	}
}

func TestLinksInScriptsBecomeHTTPS(t *testing.T) {
	res := through(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		_, _ = io.WriteString(w, `const portal = "http://localhost:9002"`)
	}, "/config.ts")
	if body, _ := io.ReadAll(res.Body); string(body) != `const portal = "https://localhost:19002"` {
		t.Errorf("body = %s", body)
	}
}

// A saved scenario can hold any URL, in its name or as escaped JSON.
func TestDataIsPassedOnUnchanged(t *testing.T) {
	for contentType, text := range map[string]string{
		"application/json": `{"name":"http://localhost:9001/return","body":"{\"redirect_to\":\"http://localhost:9001\"}"}`,
		"image/png":        "http://localhost:9001",
	} {
		res := through(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", contentType)
			_, _ = io.WriteString(w, text)
		}, "/")
		if body, _ := io.ReadAll(res.Body); string(body) != text {
			t.Errorf("%s: body = %s, want it unchanged", contentType, body)
		}
	}
}

// The developer portal shows a run as it happens: an event has to come through
// while the stream is still open. A proxy that waits for the end times out.
func TestEventsArriveWhileTheStreamIsOpen(t *testing.T) {
	res := through(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: trace\n\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}, "/events")
	line, err := bufio.NewReader(res.Body).ReadString('\n')
	if err != nil || line != "event: trace\n" {
		t.Errorf("first line = %q, %v", line, err)
	}
}
