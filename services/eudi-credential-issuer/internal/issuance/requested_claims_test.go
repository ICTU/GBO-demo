package issuance

import (
	"encoding/json"
	"testing"
)

// The claims of an authorization detail (OpenID4VCI 1.0 appendices B.1, B.3
// and C), per format.
func TestRequestedClaims(t *testing.T) {
	for name, c := range map[string]struct {
		claims      string
		sdjwt, mdoc bool // accepted
	}{
		"one component":                     {`[{"path":["bsn"]}]`, true, false},
		"two strings":                       {`[{"path":["a","b"]}]`, true, true},
		"different claims":                  {`[{"path":["a","b"]},{"path":["a","c"]}]`, true, true},
		"a claim and a part of it":          {`[{"path":["a","b"]},{"path":["a","b","c"]}]`, true, true},
		"two elements of an array":          {`[{"path":["a","b",0]},{"path":["a","b",1]}]`, true, true},
		"parts of all elements":             {`[{"path":["a","b",null,"c"]},{"path":["a","b",null,"d"]}]`, true, true},
		"mandatory":                         {`[{"path":["a","b"],"mandatory":true},{"path":["a","c"],"mandatory":false}]`, true, true},
		"another member":                    {`[{"path":["a","b"],"future":1}]`, true, true},
		"an array element as the second":    {`[{"path":["a",0]}]`, true, false},
		"all elements as the second":        {`[{"path":["a",null]}]`, true, false},
		"a negative integer":                {`[{"path":["a","b",-1]}]`, false, true},
		"a negative and a text key":         {`[{"path":["a","b",-1]},{"path":["a","b","c"]}]`, false, true},
		"a text and a negative key":         {`[{"path":["a","b","c"]},{"path":["a","b",-1]}]`, false, true},
		"two negative keys":                 {`[{"path":["a","b",-1]},{"path":["a","b",-2]}]`, false, true},
		"a repeated negative key":           {`[{"path":["a","b",-1]},{"path":["a","b",-1]}]`, false, false},
		"all elements and a negative key":   {`[{"path":["a","b",null]},{"path":["a","b",-1]}]`, false, false},
		"a fraction":                        {`[{"path":["a","b",0.5]}]`, false, false},
		"null first":                        {`[{"path":[null,"b"]}]`, false, false},
		"a number first":                    {`[{"path":[0,"b"]}]`, false, false},
		"a boolean":                         {`[{"path":["a","b",true]}]`, false, false},
		"an empty path":                     {`[{"path":[]}]`, false, false},
		"no path":                           {`[{"mandatory":true}]`, false, false},
		"a mandatory that is null":          {`[{"path":["a","b"],"mandatory":null}]`, false, false},
		"a repeated path":                   {`[{"path":["a","b"]},{"path":["a","c"]},{"path":["a","b"]}]`, false, false},
		"a repeated path, mandatory once":   {`[{"path":["a","b"]},{"path":["a","b"],"mandatory":true}]`, false, false},
		"all elements and one element":      {`[{"path":["a","b",null]},{"path":["a","b",0]}]`, false, false},
		"an array and an object":            {`[{"path":["a","b",0]},{"path":["a","b","c"]}]`, false, false},
		"an array of all and an object":     {`[{"path":["a","b","c"]},{"path":["a","b",null,"c"]}]`, false, false},
		"one that is no claims description": {`[{"path":["a","b"]},"bsn"]`, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			for _, f := range []struct {
				name             string
				isMDoc, accepted bool
			}{{"SD-JWT VC", false, c.sdjwt}, {"mdoc", true, c.mdoc}} {
				if err := checkRequestedClaims(json.RawMessage(c.claims), f.isMDoc); (err == nil) != f.accepted {
					t.Errorf("%s: err = %v, want accepted %v", f.name, err, f.accepted)
				}
			}
		})
	}
}
