package sender_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"gbo-demo/qerds-demo/internal/delivery"
	"gbo-demo/qerds-demo/internal/filestore"
	"gbo-demo/qerds-demo/internal/sender"
)

const company = "NLNHR.00000001"

type accessPoint struct {
	got      []delivery.Message
	progress delivery.Progress
	asked    int
	err      error
	notTaken bool
}

func (a *accessPoint) Submit(_ context.Context, m delivery.Message) (bool, error) {
	if !a.notTaken {
		a.got = append(a.got, m)
	}
	return a.notTaken, a.err
}

func (a *accessPoint) Progress(context.Context, string) (delivery.Progress, error) {
	a.asked++
	return a.progress, a.err
}

func setup(t *testing.T) (s sender.Sender, authority, impostor *accessPoint) {
	t.Helper()
	store, err := filestore.Open[sender.Sent](t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	authority, impostor = &accessPoint{progress: delivery.UnderWay}, &accessPoint{progress: delivery.UnderWay}
	return sender.Sender{Authority: authority, Impostor: impostor, Store: store, Now: time.Now,
		Decision: func(c delivery.Company, _ time.Time) []byte { return []byte("for " + c.Name) }}, authority, impostor
}

func only(t *testing.T, s sender.Sender) (sender.Sent, error) {
	t.Helper()
	all, err := s.All(t.Context())
	if len(all) != 1 {
		t.Fatalf("sent %v (%v)", all, err)
	}
	return all[0], err
}

func TestAMessageForAnUnknownCompanyIsNotSent(t *testing.T) {
	s, authority, _ := setup(t)
	if err := s.Send(t.Context(), "NLNHR.99999999", false); err != nil {
		t.Fatal(err)
	}
	if sent, err := only(t, s); err != nil || !sent.UnknownRecipient || sent.Progress != delivery.NotSent {
		t.Errorf("%+v %v", sent, err)
	}
	if len(authority.got) != 0 || authority.asked != 0 {
		t.Errorf("the access point got %v and was asked %d times", authority.got, authority.asked)
	}
}

func TestTheImpostorUsesTheNameOfTheAuthorityAndItsOwnAccessPoint(t *testing.T) {
	s, authority, impostor := setup(t)
	if err := s.Send(t.Context(), company, true); err != nil {
		t.Fatal(err)
	}
	if len(authority.got) != 0 || len(impostor.got) != 1 || impostor.got[0].Sender != sender.Name {
		t.Fatalf("authority %v, impostor %v", authority.got, impostor.got)
	}
	impostor.progress = delivery.Failed
	if sent, err := only(t, s); err != nil || sent.Progress != delivery.Failed || authority.asked != 0 {
		t.Errorf("%+v %v, authority asked %d times", sent, err, authority.asked)
	}
}

func TestAMessageIsFollowedUntilItsEnd(t *testing.T) {
	s, authority, _ := setup(t)
	if err := s.Send(t.Context(), company, false); err != nil {
		t.Fatal(err)
	}
	for _, p := range []delivery.Progress{delivery.Retrying, delivery.Received} {
		authority.progress = p
		if sent, err := only(t, s); err != nil || sent.Progress != p {
			t.Fatalf("%+v %v, want %s", sent, err, p)
		}
	}
	// A receipt stays, also when the access point has lost the message.
	authority.progress = delivery.Lost
	if sent, err := only(t, s); err != nil || sent.Progress != delivery.Received {
		t.Errorf("%+v %v", sent, err)
	}
}

func TestWithoutTheAccessPointTheLastProgressStays(t *testing.T) {
	s, authority, _ := setup(t)
	if err := s.Send(t.Context(), company, false); err != nil {
		t.Fatal(err)
	}
	authority.err = errors.New("unreachable")
	if sent, err := only(t, s); err == nil || sent.Progress != delivery.UnderWay {
		t.Errorf("%+v, error %v", sent, err)
	}
}

func TestAMessageTheAccessPointDidNotTakeIsNotSent(t *testing.T) {
	s, authority, _ := setup(t)
	authority.err, authority.notTaken = errors.New("connection refused"), true
	if err := s.Send(t.Context(), company, false); err == nil {
		t.Error("no error")
	}
	authority.err = nil
	if sent, err := only(t, s); err != nil || sent.Progress != delivery.NotSent {
		t.Errorf("%+v %v", sent, err)
	}
}

type fullDisk struct{ sender.Store }

func (fullDisk) Save(string, sender.Sent) error { return errors.New("disk full") }

func TestAMessageThatCannotBeKeptIsNotSent(t *testing.T) {
	s, authority, _ := setup(t)
	s.Store = fullDisk{s.Store}
	if err := s.Send(t.Context(), company, false); !errors.Is(err, sender.ErrNotKept) || len(authority.got) != 0 {
		t.Errorf("error %v, handed over %v", err, authority.got)
	}
}

// The access point may have taken a message whose answer got lost: the page
// must not say that it was not sent.
func TestAMessageWithoutAnAnswerIsFollowed(t *testing.T) {
	s, authority, _ := setup(t)
	at := time.Now()
	s.Now = func() time.Time { return at }
	authority.err = errors.New("timeout")
	if err := s.Send(t.Context(), company, false); err == nil {
		t.Error("no error")
	}
	authority.err, authority.progress = nil, delivery.Lost
	if sent, err := only(t, s); err != nil || sent.Progress != delivery.UnderWay || sent.ID != authority.got[0].ID {
		t.Fatalf("%+v %v, handed over as %s", sent, err, authority.got[0].ID)
	}
	authority.progress = delivery.Received
	if sent, err := only(t, s); err != nil || sent.Progress != delivery.Received {
		t.Errorf("%+v %v", sent, err)
	}
}

func TestAMessageTheAccessPointForgotIsLostAfterAWhile(t *testing.T) {
	s, authority, _ := setup(t)
	if err := s.Send(t.Context(), company, false); err != nil {
		t.Fatal(err)
	}
	authority.progress = delivery.Lost
	s.Now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	if sent, err := only(t, s); err != nil || sent.Progress != delivery.Lost {
		t.Errorf("%+v %v", sent, err)
	}
}
