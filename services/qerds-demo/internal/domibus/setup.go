package domibus

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/textproto"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

//go:embed pmode.xml
var agreement string

const (
	// Demo shortcut: the administration keeps the password of a new Domibus.
	// The access points publish no port. A real one has accounts of its own.
	adminUser, adminPassword = "admin", "123456"

	webService = "backendWSPlugin"
)

// Setup keeps an access point configured as one party of the agreement.
type Setup struct {
	AccessPoint
	// Party is the name in pmode.xml: authority or company.
	Party string
	ready atomic.Bool
}

// Ready is whether the access point runs and has the agreement.
func (s *Setup) Ready() bool { return s.ready.Load() }

// Keep configures the access point when it comes up, until ctx ends. A new
// container starts without configuration, and starting takes minutes.
func (s *Setup) Keep(ctx context.Context, every time.Duration, log *slog.Logger) {
	for {
		if !s.up(ctx) {
			s.ready.Store(false)
		} else if !s.ready.Load() {
			if err := s.configure(ctx); err != nil {
				log.Warn("configure the access point", "url", s.Base, "error", err)
			} else {
				log.Info("access point configured", "url", s.Base, "party", s.Party)
				s.ready.Store(true)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

func (s *Setup) up(ctx context.Context) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.Base+"/domibus/services/wsplugin?wsdl", nil)
	if err != nil {
		return false
	}
	res, err := s.HTTP.Do(req)
	if err != nil {
		return false
	}
	_ = res.Body.Close()
	return res.StatusCode == http.StatusOK
}

// configure hands messages that come in to the web service plugin first, and
// only then loads the agreement: without one the access point accepts
// nothing. The image puts a plugin without its database tables first.
func (s *Setup) configure(ctx context.Context) error {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return err
	}
	admin := admin{base: s.Base + "/domibus/rest/", http: &http.Client{Timeout: s.HTTP.Timeout, Transport: s.HTTP.Transport, Jar: jar}}
	login, err := json.Marshal(map[string]string{"username": adminUser, "password": adminPassword})
	if err != nil {
		return err
	}
	if _, err := admin.do(ctx, http.MethodPost, "public/security/authentication", "application/json", login); err != nil {
		return fmt.Errorf("log in: %w", err)
	}

	raw, err := admin.do(ctx, http.MethodGet, "internal/admin/messagefilters", "", nil)
	if err != nil {
		return fmt.Errorf("read the message filters: %w", err)
	}
	var filters struct {
		Entries []map[string]any `json:"messageFilterEntries"`
	}
	if err := json.Unmarshal(raw, &filters); err != nil {
		return fmt.Errorf("message filters: %w", err)
	}
	first := slices.IndexFunc(filters.Entries, func(f map[string]any) bool { return f["backendName"] == webService })
	if first < 0 {
		return errors.New("the access point has no web service plugin")
	}
	ordered := slices.Concat(filters.Entries[first:first+1], filters.Entries[:first], filters.Entries[first+1:])
	for i, f := range ordered {
		f["index"] = i + 1
	}
	body, err := json.Marshal(ordered)
	if err != nil {
		return err
	}
	if _, err := admin.do(ctx, http.MethodPut, "internal/admin/messagefilters", "application/json", body); err != nil {
		return fmt.Errorf("order the message filters: %w", err)
	}

	var form bytes.Buffer
	w := multipart.NewWriter(&form)
	file, err := w.CreatePart(textproto.MIMEHeader{
		"Content-Disposition": {`form-data; name="file"; filename="pmode.xml"`},
		"Content-Type":        {"text/xml"},
	})
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(file, agreement, s.Party); err != nil {
		return err
	}
	if err := errors.Join(w.WriteField("description", "GBO demo"), w.Close()); err != nil {
		return err
	}
	if _, err := admin.do(ctx, http.MethodPost, "internal/admin/pmode", w.FormDataContentType(), form.Bytes()); err != nil {
		return fmt.Errorf("load the agreement: %w", err)
	}
	return nil
}

// admin is a session at the administration of Domibus.
type admin struct {
	base string
	http *http.Client
}

func (a admin) do(ctx context.Context, method, path, contentType string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, a.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for _, c := range a.http.Jar.Cookies(req.URL) {
		if c.Name == "XSRF-TOKEN" {
			req.Header.Set("X-XSRF-TOKEN", c.Value)
		}
	}
	res, err := a.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s: %.300s", path, res.Status, raw)
	}
	// Domibus puts this before its JSON, against inclusion as a script.
	return []byte(strings.TrimPrefix(string(raw), ")]}',\n")), nil
}
