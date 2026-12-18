package main

import (
	"net/http"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// The run attributes of an issuance request, on the server span otelhttp
// starts for it. The route names the flow when the request comes in; fail
// names the reason when the request ends without an attestation. The outcome
// is the HTTP status otelhttp records on the same span. The attributes carry
// no personal data: no BSN, no claim value, no request body. Without an
// exporter they are a no-op. OBSERVABILITY.md describes them.
const (
	runFlowAttribute       = attribute.Key("gbo.run.flow")
	runReasonCodeAttribute = attribute.Key("gbo.run.reason_code")

	runFlowEUDIIssuance = "eudi.issuance"

	runReasonMetadataUnavailable = "metadata_unavailable"
	runReasonUnknownSourceType   = "unknown_source_type"
	runReasonInvalidRequest      = "invalid_request"
	runReasonInvalidParameters   = "invalid_parameters"
	runReasonLDVUnavailable      = "ldv_unavailable"
	runReasonSourceRequestFailed = "source_request_failed"
	runReasonProjectionFailed    = "projection_failed"
	runReasonNoData              = "no_data"
)

// markIssuanceRun marks r as an issuance run on its server span. The route
// calls it first, so every exit after it belongs to the run.
func markIssuanceRun(r *http.Request) {
	trace.SpanFromContext(r.Context()).SetAttributes(runFlowAttribute.String(runFlowEUDIIssuance))
}

// fail answers an issuance request that ends without an attestation and names
// why on the server span. The status tells the outcome: 4xx for a refused
// request or no data, 5xx for a failure of the adapter or what it depends on.
func fail(w http.ResponseWriter, r *http.Request, status int, reason, msg string) {
	trace.SpanFromContext(r.Context()).SetAttributes(runReasonCodeAttribute.String(reason))
	http.Error(w, msg, status)
}
