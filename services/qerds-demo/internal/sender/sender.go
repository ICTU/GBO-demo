// Package sender is the test authority: it sends a made-up decision to a
// company by registered delivery and follows what became of it.
package sender

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"time"

	"gbo-demo/qerds-demo/internal/delivery"
)

// Name is the authority as the sender of a message.
const Name = "demo-authority"

// AccessPoint sends messages for a party.
type AccessPoint interface {
	// Submit may have taken the message in spite of an error, unless
	// notTaken.
	Submit(ctx context.Context, m delivery.Message) (notTaken bool, err error)
	Progress(ctx context.Context, id string) (delivery.Progress, error)
}

// Store keeps what was sent.
type Store interface {
	Save(id string, s Sent) error
	All() ([]Sent, error)
}

// Sent is a message the authority wanted to send.
type Sent struct {
	ID, Recipient string
	// Impostor is whether it went over the access point of the impostor.
	Impostor bool
	At       time.Time
	Progress delivery.Progress
	// UnknownRecipient is when nobody has a mailbox at Recipient: the reason
	// that it was not sent.
	UnknownRecipient bool
}

type Sender struct {
	Authority, Impostor AccessPoint
	Store               Store
	// Decision makes the document for a company.
	Decision func(c delivery.Company, at time.Time) []byte
	Now      func() time.Time
}

// ErrNotKept is when a message could not be kept, and so was not sent.
var ErrNotKept = errors.New("the message could not be kept")

// lostAfter is how long the access point may take to know a message it was
// handed.
const lostAfter = time.Minute

// Send checks the address before it sends: the receiving access point also
// signs a receipt for a company nobody knows. As the impostor it sends under
// the authority's name, with another key. The message is kept before it is
// handed over, so one that was taken without an answer is followed too.
func (s Sender) Send(ctx context.Context, recipient string, impostor bool) error {
	sent := Sent{ID: rand.Text() + "@gbo-demo", Recipient: recipient, Impostor: impostor, At: s.Now(), Progress: delivery.UnderWay}
	company, ok := delivery.Find(recipient)
	if !ok {
		sent.Progress, sent.UnknownRecipient = delivery.NotSent, true
	}
	if err := s.Store.Save(sent.ID, sent); err != nil {
		return errors.Join(ErrNotKept, err)
	}
	if sent.UnknownRecipient {
		return nil
	}
	notTaken, err := s.over(sent).Submit(ctx, delivery.Message{ID: sent.ID, Sender: Name, Recipient: company.EUID, Document: s.Decision(company, sent.At)})
	if err != nil {
		err = fmt.Errorf("hand message %s to the access point: %w", sent.ID, err)
	}
	if notTaken {
		sent.Progress = delivery.NotSent
		err = errors.Join(err, s.Store.Save(sent.ID, sent))
	}
	return err
}

func (s Sender) over(m Sent) AccessPoint {
	if m.Impostor {
		return s.Impostor
	}
	return s.Authority
}

// All are the messages, the last one first. When an access point does not
// answer it returns them as they were, with the error.
func (s Sender) All(ctx context.Context) ([]Sent, error) {
	all, err := s.Store.All()
	if err != nil {
		return nil, err
	}
	slices.SortFunc(all, func(a, b Sent) int { return b.At.Compare(a.At) })
	var failed error
	for i, m := range all {
		if m.Progress.Final() {
			continue
		}
		now, err := s.over(m).Progress(ctx, m.ID)
		if now == delivery.Lost && s.Now().Sub(m.At) < lostAfter {
			continue
		}
		if err == nil && now != m.Progress {
			all[i].Progress = now
			err = s.Store.Save(m.ID, all[i])
		}
		failed = errors.Join(failed, err)
	}
	return all, failed
}
