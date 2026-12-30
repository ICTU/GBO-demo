package issuance

import (
	"encoding/json"
	"errors"
	"math"
)

// checkRequestedClaims checks the claims member of an authorization detail: a
// non-empty array of claims descriptions (OpenID4VCI 1.0 section 5.1.1 and
// appendix B.1) without repeated or contradictory ones (appendix B.3). The
// issuer does not select claims by it: a credential always has all its claims.
func checkRequestedClaims(raw json.RawMessage, isMDoc bool) error {
	var claims []struct {
		Path      []any           `json:"path"`
		Mandatory json.RawMessage `json:"mandatory"`
	}
	if json.Unmarshal(raw, &claims) != nil || len(claims) == 0 {
		return errors.New("claims is not a non-empty array of claims descriptions")
	}
	for i, c := range claims {
		if !validClaimPath(c.Path, isMDoc) {
			return errors.New("claims has a path that is no claims path pointer into the credential")
		}
		if m := string(c.Mandatory); m != "" && m != "true" && m != "false" {
			return errors.New("claims has a mandatory that is no boolean")
		}
		for _, earlier := range claims[:i] {
			if pathsConflict(earlier.Path, c.Path) {
				return errors.New("claims has repeated or contradictory descriptions")
			}
		}
	}
	return nil
}

// validClaimPath reports whether path is a claims path pointer of strings,
// nulls and integers (appendix C). It starts with the name of a claim, and
// into an mdoc with the namespace and the data element identifier (C.2). Only
// a key of a map in an mdoc can be a negative integer (C.1).
func validClaimPath(path []any, isMDoc bool) bool {
	names := 1
	if isMDoc {
		names = 2
	}
	if len(path) < names {
		return false
	}
	for i, component := range path {
		switch c := component.(type) {
		case string:
		case nil:
			if i < names {
				return false
			}
		case float64:
			if i < names || c != math.Trunc(c) || c < 0 && !isMDoc {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// pathsConflict reports whether two valid paths address the same claim, or
// contradict each other where they part: one addresses all elements of an
// array and the other one element, or one takes a claim for an array and the
// other for an object (appendix B.3). A negative integer is a key of a map in
// an mdoc, as a string is (appendix C.2).
func pathsConflict(a, b []any) bool {
	for i := range min(len(a), len(b)) {
		if a[i] == b[i] {
			continue
		}
		if a[i] == nil || b[i] == nil {
			return true
		}
		return isArrayIndex(a[i]) && isString(b[i]) || isString(a[i]) && isArrayIndex(b[i])
	}
	return len(a) == len(b)
}

func isString(component any) bool {
	_, ok := component.(string)
	return ok
}

// isArrayIndex reports whether component can be the index of an array.
func isArrayIndex(component any) bool {
	n, ok := component.(float64)
	return ok && n >= 0
}
