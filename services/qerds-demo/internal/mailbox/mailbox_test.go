package mailbox_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"gbo-demo/qerds-demo/internal/delivery"
	"gbo-demo/qerds-demo/internal/filestore"
	"gbo-demo/qerds-demo/internal/mailbox"
)

const company, other = "NLNHR.00000001", "NLNHR.00000002"

// accessPoint keeps a message until it is taken, like Domibus.
type accessPoint struct {
	in       map[string]delivery.Message
	broken   string
	takeFail bool
}

func (a *accessPoint) Pending(context.Context) (ids []string, err error) {
	for id := range a.in {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids, nil
}

func (a *accessPoint) Read(_ context.Context, id string) (delivery.Message, error) {
	if id == a.broken {
		return delivery.Message{}, errors.New("cannot be read")
	}
	m := a.in[id]
	m.ID = id
	return m, nil
}

func (a *accessPoint) Take(_ context.Context, id string) error {
	if a.takeFail {
		return errors.New("connection lost")
	}
	delete(a.in, id)
	return nil
}

func decision(to string) delivery.Message {
	return delivery.Message{Sender: "demo-authority", Recipient: to, Document: []byte("%PDF for " + to)}
}

func open(t *testing.T, dir string, a *accessPoint) mailbox.Mailbox {
	t.Helper()
	store, err := filestore.Open[mailbox.Item](dir)
	if err != nil {
		t.Fatal(err)
	}
	return mailbox.Mailbox{AccessPoint: a, Store: store, Now: time.Now}
}

func ids(t *testing.T, m mailbox.Mailbox, euid string) (out []string) {
	t.Helper()
	items, err := m.Of(euid)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range items {
		out = append(out, i.ID)
	}
	return out
}

type fullDisk struct{ mailbox.Store }

func (fullDisk) Save(string, mailbox.Item) error { return errors.New("disk full") }

func TestAMessageLeavesTheAccessPointOnlyOnceItIsKept(t *testing.T) {
	a := &accessPoint{in: map[string]delivery.Message{"m1": decision(company)}}
	m := open(t, t.TempDir(), a)
	broken := m
	broken.Store = fullDisk{m.Store}
	if fresh, err := broken.Collect(t.Context()); err == nil || len(fresh) != 0 || len(a.in) != 1 {
		t.Fatalf("new %v, error %v, at the access point %v", fresh, err, a.in)
	}
	if _, err := m.Collect(t.Context()); err != nil || len(a.in) != 0 {
		t.Fatalf("error %v, at the access point %v", err, a.in)
	}
	if got := ids(t, m, company); !slices.Equal(got, []string{"m1"}) {
		t.Errorf("mailbox has %v", got)
	}
}

func TestAMessageThatComesInTwiceIsKeptOnce(t *testing.T) {
	a := &accessPoint{in: map[string]delivery.Message{"m1": decision(company)}, takeFail: true}
	m := open(t, t.TempDir(), a)
	if fresh, err := m.Collect(t.Context()); err == nil || len(fresh) != 1 {
		t.Fatalf("new %v, error %v", fresh, err)
	}
	a.takeFail = false
	if fresh, err := m.Collect(t.Context()); err != nil || len(fresh) != 0 || len(a.in) != 0 {
		t.Fatalf("new %v, error %v, at the access point %v", fresh, err, a.in)
	}
	if got := ids(t, m, company); !slices.Equal(got, []string{"m1"}) {
		t.Errorf("mailbox has %v", got)
	}
}

func TestAnOpenedMessageIsStillThereAfterARestart(t *testing.T) {
	dir := t.TempDir()
	m := open(t, dir, &accessPoint{in: map[string]delivery.Message{"m1": decision(company)}})
	if _, err := m.Collect(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, box := range []mailbox.Mailbox{m, open(t, dir, &accessPoint{})} {
		item, ok, err := box.Open(company, "m1")
		if err != nil || !ok || string(item.Document) != "%PDF for "+company {
			t.Errorf("%v %v %q", ok, err, item.Document)
		}
	}
}

func TestAMessageThatFailsDoesNotHoldUpTheOthers(t *testing.T) {
	a := &accessPoint{in: map[string]delivery.Message{"m1": decision(company), "m2": decision(company)}, broken: "m1"}
	m := open(t, t.TempDir(), a)
	if _, err := m.Collect(t.Context()); err == nil {
		t.Error("the message that failed is not reported")
	}
	if got := ids(t, m, company); !slices.Equal(got, []string{"m2"}) {
		t.Errorf("mailbox has %v", got)
	}
}

func TestACompanySeesOnlyItsOwnMessages(t *testing.T) {
	m := open(t, t.TempDir(), &accessPoint{in: map[string]delivery.Message{"m1": decision(company), "m2": decision(other)}})
	if _, err := m.Collect(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := ids(t, m, other); !slices.Equal(got, []string{"m2"}) {
		t.Errorf("mailbox has %v", got)
	}
	if _, ok, err := m.Open(other, "m1"); ok || err != nil {
		t.Errorf("opened the message of another company (%v)", err)
	}
}
