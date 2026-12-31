package httpapi

import "gbo-demo/asi-provider/internal/accesstoken"

// Run attributes on the server span: a verify or retrieve request names its
// flow when it comes in, and every error response names a fixed reason code.
// The outcome is the HTTP status otelhttp records on the same span
// (http.response.status_code): a trace consumer, such as the demo's developer
// portal, reads it from there. The attributes hold no BSN, attribute value or
// token; without an exporter they cost nothing.
const (
	runFlowAttribute       = "gbo.run.flow"
	runReasonCodeAttribute = "gbo.run.reason_code"
)

// authReason is the reason code of an access token failure. The codes of
// RFC 6750 and RFC 9449 get the prefix "auth.", so that auth.invalid_request
// (no DPoP proof) differs from invalid_request (a request against the
// schema). A request without a token has no error code (RFC 6750 section
// 3.1): auth.missing_token. When no token can be validated at all, the code
// is auth_unavailable.
func authReason(f *accesstoken.Failure) string {
	switch {
	case f.Unavailable:
		return "auth_unavailable"
	case f.Code == "":
		return "auth.missing_token"
	default:
		return "auth." + f.Code
	}
}
