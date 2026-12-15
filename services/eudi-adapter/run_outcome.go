package main

import (
	"net/http"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// The outcome of an issuance request, as attributes on the server span. They
// carry no personal data: no BSN, no claim value, no request body. Without an
// exporter they are a no-op. OBSERVABILITY.md describes the attributes and
// their values.
const (
	runFlowAttribute       = attribute.Key("gbo.run.flow")
	runOutcomeAttribute    = attribute.Key("gbo.run.outcome")
	runReasonCodeAttribute = attribute.Key("gbo.run.reason_code")

	runFlowEUDIIssuance = "eudi.issuance"

	runOutcomeAllow = "allow"
	runOutcomeDeny  = "deny"
	runOutcomeError = "error"

	runReasonMetadataUnavailable = "metadata_unavailable"
	runReasonUnknownSourceType   = "unknown_source_type"
	runReasonInvalidRequest      = "invalid_request"
	runReasonInvalidParameters   = "invalid_parameters"
	runReasonLDVUnavailable      = "ldv_unavailable"
	runReasonSourceRequestFailed = "source_request_failed"
	runReasonProjectionFailed    = "projection_failed"
	runReasonNoData              = "no_data"
)

// markRun sets the run outcome on the server span of r. Every exit of an
// issuance request calls it once, just before it answers; reasonCode is empty
// for allow.
func markRun(r *http.Request, outcome, reasonCode string) {
	attributes := []attribute.KeyValue{
		runFlowAttribute.String(runFlowEUDIIssuance),
		runOutcomeAttribute.String(outcome),
	}
	if reasonCode != "" {
		attributes = append(attributes, runReasonCodeAttribute.String(reasonCode))
	}
	trace.SpanFromContext(r.Context()).SetAttributes(attributes...)
}
