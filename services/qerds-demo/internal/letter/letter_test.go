package letter_test

import (
	"bytes"
	"testing"
	"time"

	"gbo-demo/qerds-demo/internal/letter"
)

func TestADecisionCarriesTheDateInTheNetherlands(t *testing.T) {
	sent := time.Date(2026, 6, 30, 22, 30, 0, 0, time.UTC)
	if pdf := letter.Decision("Voorbeeld B.V.", "NLNHR.00000001", sent); !bytes.Contains(pdf, []byte("Datum: 01-07-2026")) {
		t.Errorf("the decision of %s does not carry the date 01-07-2026", sent)
	}
}
