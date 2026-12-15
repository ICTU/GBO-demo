package portalhttp

import (
	"errors"
	"net/http"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"gbo-demo/consent-portal-backend/consent"
)

// Run attributes, set on the server span so that whoever reads the traces
// sees each run without a separate channel. OBSERVABILITY.md describes them
// under "Run attributes". A run route sets gbo.run.flow when the request
// comes in, and the error path names gbo.run.reason_code. How the run ended
// is the HTTP status otelhttp records on the same span. Only the PAR
// decision, which answers 200 whatever the citizen chose, sets
// gbo.run.outcome explicitly. Values are low-cardinality codes and names
// only: never a BSN, a consent ID, a token or an authorization code.
const (
	attrRunFlow       = attribute.Key("gbo.run.flow")
	attrRunOutcome    = attribute.Key("gbo.run.outcome")
	attrRunReasonCode = attribute.Key("gbo.run.reason_code")
	attrConsentScopes = attribute.Key("gbo.consent.scopes")
	attrConsentClient = attribute.Key("gbo.consent.client_name")
	attrConsentOIN    = attribute.Key("gbo.consent.consumer_oin")
)

// The outcomes the PAR decision sets explicitly. A grant sets none: its
// 200 says it.
const (
	runDeny  = "deny"
	runError = "error"
)

// runFlows names the flow of each portal operation that is a run. Other
// operations (resolving a request, listing consents, reading uses) carry
// no gbo.run.flow.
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

// runReason names why a portal request failed, from the error the handler
// returned and the status and body citizen answers with: the reason code
// of a refusal, invalid_decision for a decision the request does not
// allow, invalid_request for any other request that cannot be read, and
// server_error for anything else.
func runReason(err error, status int, body map[string]any) string {
	if reason, _ := body["reason"].(string); reason != "" {
		return reason
	}
	switch {
	case errors.Is(err, consent.ErrInvalidDecision):
		return "invalid_decision"
	case status == http.StatusBadRequest:
		return "invalid_request"
	default:
		return "server_error"
	}
}
