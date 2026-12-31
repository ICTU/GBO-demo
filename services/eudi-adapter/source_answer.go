package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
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

// errUnreadableAnswer replaces the decoder's error, which can quote a value
// from the answer.
var errUnreadableAnswer = errors.New("the answer is not a readable GraphQL response")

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

// fscErrorCodes are the codes of OpenFSC v2.10.1 (common/httperrors).
var fscErrorCodes = []string{
	"ACCESS_DENIED",
	"AUTH_HEADER_MUST_NOT_BE_SET",
	"COULD_NOT_SETUP_CONN_TO_INWAY",
	"ERROR_CODE_ACCESS_TOKEN_EXPIRED",
	"ERROR_CODE_ACCESS_TOKEN_INVALID",
	"ERROR_CODE_ACCESS_TOKEN_MISSING",
	"ERROR_CODE_PEER_CERTIFICATE_VERIFICATION_FAILED",
	"ERROR_CODE_SERVICE_NOT_FOUND",
	"ERROR_CODE_SERVICE_UNREACHABLE",
	"ERROR_CODE_UNAUTHORIZED_ADDRESS_IN_XFF_HEADER",
	"ERROR_CODE_WRONG_GROUP_ID_IN_TOKEN",
	"ERROR_EXECUTING_PLUGIN_CHAIN",
	"ERROR_WHILE_AUTHORIZING_REQUEST",
	"INVALID_CERTIFICATE",
	"INVALID_LOG_RECORD_ID",
	"MISSING_LOG_RECORD_ID",
	"MISSING_PEER_CERTIFICATE",
	"SERVER_ERROR",
	"TRANSACTION_LOG_WRITE_ERROR",
	"UNABLE_TO_GET_TOKEN_FOR_GRANT_HASH",
	"UNAUTHORIZED",
	"UNKNOWN_GRANT_HASH_IN_HEADER",
}

// describeFSCFailure describes a failed call over FSC for the log. The answer
// can come from the source itself, so nothing is quoted from it but a code
// that OpenFSC defines.
func describeFSCFailure(status int, body []byte) string {
	description := fmt.Sprintf("fsc proxy status %d", status)
	var fscError struct {
		Code string `json:"code"`
	}
	if json.Unmarshal(body, &fscError) == nil && slices.Contains(fscErrorCodes, fscError.Code) {
		description += ", code " + fscError.Code
	}
	return description
}
