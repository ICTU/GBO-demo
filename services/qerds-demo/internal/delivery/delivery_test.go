package delivery_test

import (
	"os"
	"strings"
	"testing"

	"gbo-demo/qerds-demo/internal/delivery"
)

// The page of business-wallet-demo shows a mailbox for each of its companies.
func TestEachCompanyOfTheBusinessWalletDemoHasAMailbox(t *testing.T) {
	raw, err := os.ReadFile("../../../business-wallet-demo/internal/demo/demo.go")
	if err != nil {
		t.Fatal(err)
	}
	_, list, _ := strings.Cut(string(raw), "var Companies = []Company{\n")
	list, _, _ = strings.Cut(list, "\n}\n")
	if got := len(strings.Split(list, "\n")); got != len(delivery.Companies) {
		t.Errorf("%d companies have a mailbox, the page has %d", len(delivery.Companies), got)
	}
	for _, c := range delivery.Companies {
		if !strings.Contains(list, `"`+c.Name+`", "`+c.EUID+`"`) {
			t.Errorf("the page does not have %v", c)
		}
	}
}
