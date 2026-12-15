package httpapi

import (
	"context"
	"net/http"

	otelattribute "go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"gbo-demo/asi-provider/internal/accesstoken"
)

// Run attributes: every verify and retrieve request ends with its flow,
// outcome and, unless it was served, a fixed reason code on its server span.
// A trace consumer (the demo's developer portal) turns that span into one
// run. The attributes hold no BSN, attribute value or token; without an
// exporter they cost nothing.
const (
	runFlowAttribute       = "gbo.run.flow"
	runOutcomeAttribute    = "gbo.run.outcome"
	runReasonCodeAttribute = "gbo.run.reason_code"

	// outcomeAllow is a served request; outcomeDeny a refusal (the token
	// does not allow it) or no data (the source holds no value);
	// outcomeError every other failure.
	outcomeAllow = "allow"
	outcomeDeny  = "deny"
	outcomeError = "error"
)

type runFlowKey struct{}

// withRunFlow marks the request as a run of flow (asi.verify, asi.retrieve):
// markRun then records its outcome. Other requests are no run.
func withRunFlow(r *http.Request, flow string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), runFlowKey{}, flow))
}

// markRun puts the run's flow, outcome and reason code on the server span of
// r. It is a no-op for a request that is no run, such as the discovery
// records, which share writeUseCaseError with the operations.
func markRun(r *http.Request, outcome, reasonCode string) {
	flow, ok := r.Context().Value(runFlowKey{}).(string)
	if !ok {
		return
	}
	attrs := []otelattribute.KeyValue{
		otelattribute.String(runFlowAttribute, flow),
		otelattribute.String(runOutcomeAttribute, outcome),
	}
	if reasonCode != "" {
		attrs = append(attrs, otelattribute.String(runReasonCodeAttribute, reasonCode))
	}
	trace.SpanFromContext(r.Context()).SetAttributes(attrs...)
}

// authRun is the outcome and reason code of an access token failure. The
// codes of RFC 6750 and RFC 9449 get the prefix "auth.", so that
// auth.invalid_request (no DPoP proof) differs from invalid_request (a
// request against the schema). A request without a token has no error code
// (RFC 6750 section 3.1): auth.missing_token. When no token can be validated
// at all, it is an error, not a refusal.
func authRun(f *accesstoken.Failure) (outcome, code string) {
	switch {
	case f.Unavailable:
		return outcomeError, "auth_unavailable"
	case f.Code == "":
		return outcomeDeny, "auth.missing_token"
	default:
		return outcomeDeny, "auth." + f.Code
	}
}
