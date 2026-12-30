// Package httpapi serves the run store over HTTP:
//
//	GET  /runs?session=<id>  Server-Sent Events: event "run" per record, with
//	                         id: <seq>. First the backlog, then live.
//	POST /runs               one record from a consumer stand-in, without seq:
//	                         201 when new, 200 when its run_id exists, 400 when
//	                         it is not a run.
//
// A client that reconnects sends the last seq it got as Last-Event-ID (a
// browser's EventSource does this by itself) and receives every record
// after it. When that id is not one this store issued (the store was
// emptied), the stream starts with event "reset" and then the backlog.
package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"time"

	"gbo-demo/dev-portal-backend/internal/runs"
)

// DefaultHeartbeat keeps an idle stream open through proxies that close a
// silent connection, such as nginx after 60 s.
const DefaultHeartbeat = 20 * time.Second

// maxBody bounds a posted record, which carries at most a query's response.
const maxBody = 1 << 20

// Handler serves GET and POST /runs.
type Handler struct {
	Runs      *runs.Service
	Heartbeat time.Duration
}

// New returns the handler for svc with the default heartbeat.
func New(svc *runs.Service) *Handler {
	return &Handler{Runs: svc, Heartbeat: DefaultHeartbeat}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		h.stream(w, r)
	case http.MethodPost:
		h.post(w, r)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (h *Handler) post(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	var rec runs.Record
	if err := json.Unmarshal(body, &rec); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	// The store sets seq; a posted record always comes from an adapter.
	rec.Seq = 0
	rec.Origin = runs.OriginAdapter
	stored, created, err := h.Runs.Append(rec)
	switch {
	case errors.Is(err, runs.ErrInvalid):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	case err != nil:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
	case created:
		writeJSON(w, http.StatusCreated, stored)
	default:
		writeJSON(w, http.StatusOK, stored)
	}
}

func (h *Handler) stream(w http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("Access-Control-Allow-Origin", "*")

	filter := runs.Filter{Session: r.URL.Query().Get("session")}
	sub, cancel := h.Runs.Subscribe(filter, cursor(r.Header.Get("Last-Event-ID")))
	defer cancel()

	if sub.Reset {
		_, _ = fmt.Fprint(w, "event: reset\ndata: {}\n\n")
	}
	for _, rec := range sub.Backlog {
		writeRun(w, rec)
	}
	// An empty backlog still answers at once, so the client knows the
	// stream is open.
	_, _ = fmt.Fprint(w, ": open\n\n")
	_ = rc.Flush()

	heartbeat := time.NewTicker(h.Heartbeat)
	defer heartbeat.Stop()
	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case <-heartbeat.C:
			_, _ = fmt.Fprint(w, ": heartbeat\n\n")
			_ = rc.Flush()
		case rec, ok := <-sub.C:
			if !ok {
				// Fell behind: end the stream; the client reconnects from
				// its last seq.
				return
			}
			writeRun(w, rec)
			_ = rc.Flush()
		}
	}
}

// cursor reads Last-Event-ID. Absent, the client has seen nothing. An id
// that is not a seq this store could have issued maps to one beyond every
// seq, so the client gets a reset.
func cursor(lastEventID string) int64 {
	if lastEventID == "" {
		return runs.NoCursor
	}
	n, err := strconv.ParseInt(lastEventID, 10, 64)
	if err != nil || n < 0 {
		return math.MaxInt64
	}
	return n
}

// writeRun writes rec as an SSE event "run" with its seq as the event id.
func writeRun(w io.Writer, rec runs.Record) {
	b, _ := json.Marshal(rec)
	_, _ = fmt.Fprintf(w, "event: run\nid: %d\ndata: %s\n\n", rec.Seq, b)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
