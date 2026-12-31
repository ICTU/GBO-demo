package main

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
)

// The answers to an issuance request without an attestation, as the `error`
// of a JSON body. A caller that acts on "no data" or "refused" reads this
// code: a bare 404 or 403 can come from anything in between.
const (
	// answerNoData (404): the source answered that it has nothing for this
	// subject and these parameters.
	answerNoData = "no_data"
	// answerRefused (403): the PDP of the source refused the request.
	answerRefused = "refused"
	// answerUnavailable (502): there is no usable answer. This includes a PDP
	// that could not decide, and says nothing about the subject.
	answerUnavailable = "source_unavailable"
)

// errRefusedByPolicy is a decision of the PDP, not a failure on the way to it.
var errRefusedByPolicy = errors.New("refused by the policy of the source")

func writeSourceAnswer(w http.ResponseWriter, status int, code, description string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": description}); err != nil {
		slog.Error("encode source answer", "err", err.Error())
	}
}

// policyRefusal reports whether an FSC error answer is a decision of the PDP.
//
// The status and the code do not tell: OpenFSC v2.10.1 answers 401
// UNAUTHORIZED for a decision "false" and also for an error status of the
// PDP. Only the message differs: a decision gives the PDP's reason_user there,
// as reasonUser-<language>, and an error its status and title. A decision
// without a reason_user cannot be told from an error, and counts as one.
func policyRefusal(status int, body []byte) bool {
	var fscError struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	if status != http.StatusUnauthorized || json.Unmarshal(body, &fscError) != nil || fscError.Code != "UNAUTHORIZED" {
		return false
	}
	return strings.HasPrefix(fscError.Message, "authorization server denied request: reasonUser-")
}
