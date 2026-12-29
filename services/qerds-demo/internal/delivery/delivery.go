// Package delivery is what the sender and the mailbox agree on: a message,
// how far its delivery is, and the companies that have a mailbox.
package delivery

// Message is a formal message between two parties behind the access points.
type Message struct {
	// ID is chosen by the sender and the same on both sides.
	ID                string
	Sender, Recipient string
	// Document is a PDF.
	Document []byte
}

// Progress is how far the delivery of a message is.
type Progress string

const (
	// NotSent is when the sender's own access point did not take the message.
	NotSent Progress = "not-sent"
	// UnderWay is also when it is not certain that the access point took it.
	UnderWay Progress = "under-way"
	// Retrying is after an attempt that failed; the access point tries again.
	Retrying Progress = "retrying"
	// Received is when the receiving access point signed a receipt. It says
	// nothing about whether anyone read the message.
	Received Progress = "received"
	Failed   Progress = "failed"
	// Lost is when the access point does not know the message (any more).
	Lost Progress = "lost"
)

// Final is whether the progress no longer changes.
func (p Progress) Final() bool { return p == NotSent || p == Received || p == Failed || p == Lost }

type Company struct{ EUID, Name string }

// Companies are those of business-wallet-demo (demo.Companies): the address
// book of the sender. In eDelivery a sender looks a recipient up in a
// directory (SMP), which this list stands in for.
var Companies = []Company{
	{"NLNHR.00000001", "Voorbeeld Installatietechniek B.V."},
	{"NLNHR.00000002", "Voorbeeld Handelshuis B.V."},
	{"NLNHR.00000003", "Voorbeeld Beheer B.V."},
	{"DEK1101R.HRB000001", "Beispiel Handel GmbH"},
}

// Find returns the company with a mailbox at this EUID.
func Find(euid string) (Company, bool) {
	for _, c := range Companies {
		if c.EUID == euid {
			return c, true
		}
	}
	return Company{}, false
}
