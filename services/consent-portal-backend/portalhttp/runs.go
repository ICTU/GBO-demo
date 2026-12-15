package portalhttp

import (
	"errors"
	"net/http"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"gbo-demo/consent-portal-backend/consent"
)

// Run attributes: how a decision, an issuance or a revocation ended, set on
// the server span so that whoever reads the traces sees the outcome without
// a separate channel. OBSERVABILITY.md describes them under "Run outcome
// attributes", subsection consent-portal-backend. Values are low-cardinality
// codes and names only: never a BSN, a consent ID, a token or an
// authorization code.
const (
	attrRunFlow       = attribute.Key("gbo.run.flow")
	attrRunOutcome    = attribute.Key("gbo.run.outcome")
	attrRunReasonCode = attribute.Key("gbo.run.reason_code")
	attrConsentScopes = attribute.Key("gbo.consent.scopes")
	attrConsentClient = attribute.Key("gbo.consent.client_name")
	attrConsentOIN    = attribute.Key("gbo.consent.consumer_oin")
)

const (
	runAllow = "allow"
	runDeny  = "deny"
	runError = "error"
)

// runFlows names the flow of each portal operation that is a run. Other
// operations (resolving a request, listing consents, reading uses) carry
// no run attributes.
var runFlows = map[string]string{
	decideRequestOp: "dvtp.consent_decision",
	giveConsentOp:   "dvtp.consent_issuance",
	revokeConsentOp: "dvtp.consent_revocation",
}

// serverSpan is the span otelhttp started for r. The run attributes go
// there, not on the portal.<op> child span citizen starts: the server span
// is the one that also carries gbo.demo.session and the HTTP status.
func serverSpan(r *http.Request) trace.Span {
	return trace.SpanFromContext(r.Context())
}

// markRun records how the run behind r ended. code is empty for allow.
func markRun(r *http.Request, outcome, code string, extra ...attribute.KeyValue) {
	attrs := append([]attribute.KeyValue{attrRunOutcome.String(outcome)}, extra...)
	if code != "" {
		attrs = append(attrs, attrRunReasonCode.String(code))
	}
	serverSpan(r).SetAttributes(attrs...)
}

// runFailure says how a failed run ended, from the error the handler
// returned and the status and body citizen answers with: a refusal with a
// reason code is a deny with that code, a decision that cannot be carried
// out or a request that cannot be read is an error with its own code, and
// anything else is a server error.
func runFailure(err error, status int, body map[string]any) (outcome, code string) {
	if reason, _ := body["reason"].(string); reason != "" {
		return runDeny, reason
	}
	switch {
	case errors.Is(err, consent.ErrInvalidDecision):
		return runError, "invalid_decision"
	case status == http.StatusBadRequest:
		return runError, "invalid_request"
	default:
		return runError, "server_error"
	}
}
