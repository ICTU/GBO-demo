package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"gbo-demo/dev-portal-backend/internal/runs"
	"gbo-demo/dev-portal-backend/internal/runs/httpapi"
	"gbo-demo/dev-portal-backend/internal/runs/jsonlstore"
)

// ── Runs: one record per demo run ───────────────────────────────────────
//
//	GET  /runs?session=<id>  SSE: event "run" per record (id: seq), then live
//	POST /runs               a record from a consumer stand-in
//
// A reference component reports a run by setting the gbo.run.* attributes
// on its server span; runFromSpan turns that span into a record when the
// collector delivers it. The consumer stand-ins post their own record,
// because only they have the query's response. internal/runs keeps the
// records in /var/runs.jsonl.

// runsFile is the run store in the existing var directory.
func runsFile(cfg config) string { return filepath.Join(cfg.VarDir, "runs.jsonl") }

// newRunService opens the run store. When it cannot be read the portal
// starts without runs, as it does for any block that cannot work.
func newRunService(cfg config) *runs.Service {
	store, err := jsonlstore.New(runsFile(cfg))
	if err == nil {
		var svc *runs.Service
		if svc, err = runs.New(store, time.Now); err == nil {
			return svc
		}
	}
	slog.Error("run store unavailable; /runs is off", "path", runsFile(cfg), "err", err.Error())
	return nil
}

// registerRuns adds GET and POST /runs; without svc there are none.
func registerRuns(mux *http.ServeMux, svc *runs.Service) {
	if svc == nil {
		return
	}
	mux.Handle("/runs", httpapi.New(svc))
}

// The span attributes a run record is made of. runFromSpan reads these and
// nothing else: never url.path, http.target or http.route, because on a
// revocation url.path holds the consent id.
const (
	attrRunFlow       = "gbo.run.flow"
	attrRunOutcome    = "gbo.run.outcome"
	attrRunReasonCode = "gbo.run.reason_code"
	attrScopes        = "gbo.consent.scopes"
	attrClientName    = "gbo.consent.client_name"
	attrConsumerOIN   = "gbo.consent.consumer_oin"
	attrDemoSession   = "gbo.demo.session"
	attrFscTxID       = "gbo.fsc.transaction_id"
	attrSourceID      = "dpl.gbo.sourceId"
	attrTypeID        = "dpl.gbo.typeId"
	attrDataService   = "gbo.asi.data_service"
)

// flowTitles head the label of a run made from a span.
var flowTitles = map[string]string{
	"dvtp.consent_issuance":   "Uitgifte toestemming",
	"dvtp.consent_decision":   "Toestemming",
	"dvtp.consent_revocation": "Intrekking toestemming",
	"eudi.issuance":           "EUDI-uitgifte",
	"asi.verify":              "ASI verify",
	"asi.retrieve":            "ASI retrieve",
}

// runFromSpan makes the run record of a span that carries gbo.run.outcome;
// ok is false for any other span. traceID and spanID are already hex.
// run_id is trace id plus span id: one trace can hold two runs (a QTSP's
// verify and retrieve), and a collector retry delivers the same span again.
// Whether flow and outcome are known is for runs.Service.Append to say.
func runFromSpan(service, traceID, spanID string, sp otlpSpan) (rec runs.Record, ok bool) {
	attrs := sp.Attributes
	outcome := stringAttr(attrs, attrRunOutcome)
	if outcome == "" {
		return runs.Record{}, false
	}
	flow := stringAttr(attrs, attrRunFlow)
	payload := map[string]any{}
	put := func(key, val string) {
		if val != "" {
			payload[key] = val
		}
	}
	scopes := stringsAttr(attrs, attrScopes)
	if len(scopes) > 0 {
		payload["scopes"] = scopes
	}
	put("client_name", stringAttr(attrs, attrClientName))
	put("consumer_oin", stringAttr(attrs, attrConsumerOIN))
	put("source_id", stringAttr(attrs, attrSourceID))
	put("type_id", stringAttr(attrs, attrTypeID))
	put("data_service", stringAttr(attrs, attrDataService))
	var raw json.RawMessage
	if len(payload) > 0 {
		raw, _ = json.Marshal(payload)
	}
	reason := stringAttr(attrs, attrRunReasonCode)
	return runs.Record{
		RunID:            traceID + "-" + spanID,
		TraceID:          traceID,
		Flow:             flow,
		Service:          service,
		Origin:           runs.OriginSpan,
		Outcome:          outcome,
		ReasonCode:       reason,
		FscTransactionID: stringAttr(attrs, attrFscTxID),
		DemoSession:      stringAttr(attrs, attrDemoSession),
		StartedAt:        unixNano(parseInt(sp.StartTimeUnixNano)),
		FinishedAt:       unixNano(parseInt(sp.EndTimeUnixNano)),
		Label:            runLabel(flow, reason, payload),
		Payload:          raw,
	}, true
}

// runLabel is the flow's title with what tells runs of it apart. A run
// with none of that (a refused request reference has no client or scopes)
// shows its reason instead.
func runLabel(flow, reason string, payload map[string]any) string {
	title := flowTitles[flow]
	if title == "" {
		title = flow
	}
	parts := []string{title}
	for _, key := range []string{"client_name", "data_service"} {
		if v, ok := payload[key].(string); ok {
			parts = append(parts, v)
		}
	}
	if src, ok := payload["source_id"].(string); ok {
		if typ, ok := payload["type_id"].(string); ok {
			src += "/" + typ
		}
		parts = append(parts, src)
	}
	if scopes, ok := payload["scopes"].([]string); ok {
		parts = append(parts, strings.Join(scopes, ", "))
	}
	if len(parts) == 1 && reason != "" {
		parts = append(parts, reason)
	}
	return strings.Join(parts, " · ")
}

func unixNano(n int64) time.Time {
	if n <= 0 {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}

// stringsAttr reads a string-array attribute (OTLP arrayValue of
// stringValues).
func stringsAttr(attrs []otlpKeyValue, key string) []string {
	for _, a := range attrs {
		if a.Key != key || len(a.Value.ArrayValue) == 0 {
			continue
		}
		var arr struct {
			Values []struct {
				StringValue *string `json:"stringValue"`
			} `json:"values"`
		}
		if err := json.Unmarshal(a.Value.ArrayValue, &arr); err != nil {
			return nil
		}
		var out []string
		for _, v := range arr.Values {
			if v.StringValue != nil {
				out = append(out, *v.StringValue)
			}
		}
		return out
	}
	return nil
}

// recordRun appends the run of a span, if it is one. A span the store does
// not take is logged and otherwise ignored: the export itself succeeded.
func recordRun(ctx context.Context, svc *runs.Service, service, traceID, spanID string, sp otlpSpan) {
	if svc == nil {
		return
	}
	rec, ok := runFromSpan(service, traceID, spanID, sp)
	if !ok {
		return
	}
	if _, _, err := svc.Append(rec); err != nil {
		level := slog.LevelError
		if errors.Is(err, runs.ErrInvalid) {
			level = slog.LevelWarn
		}
		slog.Log(ctx, level, "span not recorded as a run", "service", service, "trace_id", traceID, "err", err.Error())
	}
}
