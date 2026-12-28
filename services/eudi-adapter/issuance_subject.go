// Whom an issuance request is about: a person by BSN, or a company by KvK
// number.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
)

// disclosureRequest supports the two disclosure shapes used by the
// issuance integration:
//   - `attributes.urn:eudi:pid:nl:1.bsn` (nested, real PID sd-jwt)
//   - `attributes.bsn` (flat, test shape)
//
// We decode as `map[string]any` so both shapes can be scanned.
type disclosureRequest []struct {
	Attestations []struct {
		AttestationType string         `json:"attestation_type"`
		Attributes      map[string]any `json:"attributes"`
	} `json:"attestations"`
	ID string `json:"id"`
}

// The kinds of subject a source document may name for an attestation.
const (
	subjectPerson       = "person"
	subjectOrganisation = "organisation"
)

// subjectOrigin says where the subject of an issuance request came from.
type subjectOrigin int

const (
	// subjectFromPID: a wallet disclosed its PID to the credential issuer.
	subjectFromPID subjectOrigin = iota
	// subjectFromOfferCaller: the caller that made a pre-authorized offer
	// named the subject; no PID was presented.
	subjectFromOfferCaller
	// subjectFromLogin: the citizen logged in at GBO's authorization server
	// and the credential issuer took the BSN from that login.
	subjectFromLogin
	// subjectFromEBWOID: a business wallet disclosed its EBWOID to the
	// credential issuer.
	subjectFromEBWOID
)

// ebwoidType is the owner identification data of a European Business Wallet,
// as the WE BUILD rulebook names it.
const ebwoidType = "uri:eu.ebw.oid.1"

// ebwoidClaims are what the credential issuer asks of an EBWOID: the EUID and
// the name of the company.
var ebwoidClaims = []string{"id", "name"}

// dutchEUID is the EUID of a company in the Dutch business register (NHR),
// with its KvK number. The adapter asks Dutch sources only.
var dutchEUID = regexp.MustCompile(`^NLNHR\.([0-9]{8})$`)

// decodeSubject reads the subject of an issuance request: the BSN for an
// attestation about a person, the KvK number for one about an organisation.
func decodeSubject(kind string, body []byte) (string, subjectOrigin, error) {
	if kind == subjectOrganisation {
		kvkNumber, err := decodeOrganisation(body)
		return kvkNumber, subjectFromEBWOID, err
	}
	return decodeIssuanceSubject(body)
}

// decodeOrganisation reads the KvK number from a disclosed EBWOID, the only
// way a company is established. A subject named by an offer caller or taken
// from a citizen's login is refused, and so is any other attestation: neither
// says which company is asking.
func decodeOrganisation(body []byte) (string, error) {
	var request disclosureRequest
	if err := json.Unmarshal(body, &request); err != nil || len(request) != 1 || len(request[0].Attestations) != 1 {
		return "", fmt.Errorf("the request does not contain one disclosed attestation")
	}
	disclosed := request[0].Attestations[0]
	if disclosed.AttestationType != ebwoidType {
		return "", fmt.Errorf("the disclosed attestation is no EBWOID")
	}
	euid, _ := disclosed.Attributes["id"].(string)
	match := dutchEUID.FindStringSubmatch(euid)
	if match == nil {
		return "", fmt.Errorf("the EBWOID names no company in the Dutch business register")
	}
	return match[1], nil
}

// originLogin is the origin a credential issuer sends with the BSN from a
// login; without an origin the subject came from the offer caller.
const originLogin = "login"

// offerSubjectRequest is the request of a credential issuer that names the
// subject: {"subject": {"bsn": "..."}} for a pre-authorized offer, with
// "origin": "login" when the BSN comes from the citizen's login. It is an
// object, so it cannot be mistaken for a disclosure, which is an array.
type offerSubjectRequest struct {
	Subject map[string]any  `json:"subject"`
	Origin  json.RawMessage `json:"origin"`
}

// decodeIssuanceSubject reads the BSN from either request shape.
func decodeIssuanceSubject(body []byte) (string, subjectOrigin, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var request offerSubjectRequest
		if err := json.Unmarshal(trimmed, &request); err != nil || request.Subject == nil {
			return "", 0, fmt.Errorf("the offer request has no subject")
		}
		bsn, _ := request.Subject["bsn"].(string)
		if bsn == "" {
			return "", 0, fmt.Errorf("the offer subject has no BSN")
		}
		if request.Origin == nil {
			return bsn, subjectFromOfferCaller, nil
		}
		// An origin the adapter does not know is refused: logging it under
		// another Dataverwerking would be wrong.
		var origin string
		if err := json.Unmarshal(request.Origin, &origin); err != nil || origin != originLogin {
			return "", 0, fmt.Errorf("the subject has an unknown origin")
		}
		return bsn, subjectFromLogin, nil
	}
	var request disclosureRequest
	if err := json.Unmarshal(trimmed, &request); err != nil || len(request) == 0 || len(request[0].Attestations) == 0 {
		return "", 0, fmt.Errorf("the request contains no disclosed attestation")
	}
	// An EBWOID establishes a company; a BSN in it identifies no citizen.
	if request[0].Attestations[0].AttestationType == ebwoidType {
		return "", 0, fmt.Errorf("an EBWOID does not identify a person")
	}
	bsn := extractBSN(request[0].Attestations[0].Attributes)
	if bsn == "" {
		return "", 0, fmt.Errorf("the disclosed PID contains no BSN")
	}
	return bsn, subjectFromPID, nil
}

// extractBSN scans the attributes map for a BSN: first nested under the PID
// namespace, then flat.
func extractBSN(attrs map[string]any) string {
	if nested, ok := attrs["urn:eudi:pid:nl:1"].(map[string]any); ok {
		if s, ok := nested["bsn"].(string); ok {
			return s
		}
	}
	if s, ok := attrs["bsn"].(string); ok {
		return s
	}
	// Fallback: any one-level-deeper map with "bsn".
	for _, v := range attrs {
		if m, ok := v.(map[string]any); ok {
			if s, ok := m["bsn"].(string); ok {
				return s
			}
		}
	}
	return ""
}
