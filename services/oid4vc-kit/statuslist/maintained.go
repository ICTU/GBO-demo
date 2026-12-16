package statuslist

import (
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Reference points at one entry of a Status List Token: the status claim
// {"status_list": {"idx": ..., "uri": ...}} (section 6).
type Reference struct {
	URI   string `json:"uri"`
	Index int    `json:"idx"`
}

// Maintained is a status reference with the time until which its provider
// keeps the entry up to date: the client_status claim of a Wallet Instance
// Attestation and the key_storage_status claim of a key attestation (EUDI
// TS3 sections 2.3 and 2.4.1).
type Maintained struct {
	Reference Reference `json:"reference"`
	// Until is the exp sub-field: after it the entry says nothing.
	Until time.Time `json:"until"`
}

// ParseMaintained reads a {status: {status_list: {idx, uri}}, exp} object.
// A missing claim (nil or JSON null) gives nil without an error; a claim
// that is there but malformed gives an error.
func ParseMaintained(raw json.RawMessage) (*Maintained, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var c struct {
		Status *struct {
			StatusList *struct {
				Idx *int   `json:"idx"`
				URI string `json:"uri"`
			} `json:"status_list"`
		} `json:"status"`
		Exp *int64 `json:"exp"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, errors.New("statuslist: the status claim is not an object")
	}
	if c.Status == nil || c.Status.StatusList == nil || c.Status.StatusList.Idx == nil || *c.Status.StatusList.Idx < 0 ||
		!strings.HasPrefix(c.Status.StatusList.URI, "https://") {
		return nil, errors.New("statuslist: the status claim must hold status.status_list with idx and an https uri")
	}
	if c.Exp == nil {
		return nil, errors.New("statuslist: the status claim must hold exp")
	}
	return &Maintained{
		Reference: Reference{URI: c.Status.StatusList.URI, Index: *c.Status.StatusList.Idx},
		Until:     time.Unix(*c.Exp, 0),
	}, nil
}
