// Package mailbox keeps the messages that came in for companies. It stands
// in for the mailbox at a company's provider of registered delivery.
package mailbox

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"gbo-demo/qerds-demo/internal/delivery"
)

// AccessPoint is where messages come in.
type AccessPoint interface {
	Pending(ctx context.Context) (ids []string, err error)
	// Read leaves the message at the access point; Take deletes it there.
	Read(ctx context.Context, id string) (delivery.Message, error)
	Take(ctx context.Context, id string) error
}

// Store keeps the messages.
type Store interface {
	Save(id string, i Item) error
	Get(id string) (Item, bool, error)
	All() ([]Item, error)
}

type Item struct {
	delivery.Message
	At time.Time
}

type Mailbox struct {
	AccessPoint AccessPoint
	Store       Store
	Now         func() time.Time
}

// Collect moves what came in to the mailbox. A message leaves the access
// point only once it is kept here, so one that was cut off comes again and
// is kept once. A message that fails does not hold up the others. It returns
// what is new.
func (m Mailbox) Collect(ctx context.Context) ([]Item, error) {
	ids, err := m.AccessPoint.Pending(ctx)
	if err != nil {
		return nil, fmt.Errorf("ask the access point for messages: %w", err)
	}
	var fresh []Item
	var failed error
	for _, id := range ids {
		item, kept, err := m.collect(ctx, id)
		if kept {
			fresh = append(fresh, item)
		}
		if err != nil {
			failed = errors.Join(failed, fmt.Errorf("message %s: %w", id, err))
		}
	}
	return fresh, failed
}

func (m Mailbox) collect(ctx context.Context, id string) (item Item, kept bool, err error) {
	_, have, err := m.Store.Get(id)
	if err != nil {
		return item, false, err
	}
	if !have {
		message, err := m.AccessPoint.Read(ctx, id)
		if err != nil {
			return item, false, err
		}
		item = Item{Message: message, At: m.Now()}
		if err := m.Store.Save(id, item); err != nil {
			return item, false, err
		}
	}
	return item, !have, m.AccessPoint.Take(ctx, id)
}

// Of are the messages for a company, the last one first.
func (m Mailbox) Of(euid string) ([]Item, error) {
	all, err := m.Store.All()
	if err != nil {
		return nil, err
	}
	all = slices.DeleteFunc(all, func(i Item) bool { return i.Recipient != euid })
	slices.SortFunc(all, func(a, b Item) int { return b.At.Compare(a.At) })
	return all, nil
}

// Open returns a message of a company, not one of another company.
func (m Mailbox) Open(euid, id string) (Item, bool, error) {
	item, ok, err := m.Store.Get(id)
	if err != nil || !ok || item.Recipient != euid {
		return Item{}, false, err
	}
	return item, true, nil
}
