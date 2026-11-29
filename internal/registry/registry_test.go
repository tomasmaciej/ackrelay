package registry

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/ack"
	"github.com/tomasmaciej/ackrelay/internal/domain"
	"github.com/tomasmaciej/ackrelay/internal/session"
)

func makeS(t *testing.T, id, user, device string) *session.Session {
	t.Helper()
	s, e := session.New(domain.SessionInfo{ID: id, UserID: user, DeviceID: device, Transport: domain.TransportTCP}, session.DefaultConfig())
	if e != nil {
		t.Fatal(e)
	}
	return s
}

func stop(t *testing.T, r *Registry) {
	t.Helper()
	r.CloseAll()
	ctx, c := context.WithTimeout(context.Background(), time.Second)
	defer c()
	if e := r.Wait(ctx); e != nil {
		t.Fatal(e)
	}
}

func TestReplacementLimits(t *testing.T) {
	c := DefaultConfig()
	c.MaxConnections = 2
	c.MaxPerUser = 1
	r, _ := New(c, nil, nil)
	defer stop(t, r)
	a := makeS(t, "a", "u", "d")
	b := makeS(t, "b", "u", "d")
	if r.Register(a) != nil || r.Register(b) != nil {
		t.Fatal("register")
	}
	if a.Reason() != domain.CloseReplaced {
		t.Fatal(a.Reason())
	}
	if e := r.Register(makeS(t, "c", "u", "other")); !errors.Is(e, domain.ErrCapacity) {
		t.Fatal(e)
	}
	if e := r.Register(makeS(t, "b", "v", "")); !errors.Is(e, domain.ErrSessionCollision) {
		t.Fatal(e)
	}
	if ss, _ := r.Resolve(domain.Target{UserID: "v", SessionID: "b"}); len(ss) != 0 {
		t.Fatal("cross user")
	}
	if ss, _ := r.Resolve(domain.Target{UserID: "u", DeviceID: "d"}); len(ss) != 1 || ss[0] != b {
		t.Fatal(ss)
	}
}

func TestPresence(t *testing.T) {
	r, _ := New(DefaultConfig(), nil, nil)
	defer stop(t, r)
	for _, id := range []string{"c", "a", "b"} {
		if e := r.Register(makeS(t, id, "u", "")); e != nil {
			t.Fatal(e)
		}
	}
	q := domain.PresenceRequest{Target: domain.Target{UserID: "u"}, PageSize: 2}
	p, e := r.Presence(q)
	if e != nil || len(p.Sessions) != 2 || p.Sessions[0].ID != "a" || p.NextPageToken == "" {
		t.Fatal(p, e)
	}
	q.PageToken = p.NextPageToken
	p, e = r.Presence(q)
	if e != nil || len(p.Sessions) != 1 || p.Sessions[0].ID != "c" || p.NextPageToken != "" {
		t.Fatal(p, e)
	}
	q.Target.UserID = "v"
	if _, e = r.Presence(q); !errors.Is(e, domain.ErrInvalidPageToken) {
		t.Fatal(e)
	}
}

func TestDisconnectTracker(t *testing.T) {
	tr, _ := ack.NewTracker(ack.DefaultConfig())
	defer tr.Close()
	r, _ := New(DefaultConfig(), tr, nil)
	s := makeS(t, "a", "u", "")
	if e := r.Register(s); e != nil {
		t.Fatal(e)
	}
	a, e := tr.Begin(context.Background(), "delivery", "event", []string{"a"}, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Finish()
	a.ConfirmEnqueue("a", true)
	a.Seal()
	d, e := r.Disconnect(domain.Target{UserID: "u"})
	if e != nil || d.ClosingConnections != 1 {
		t.Fatal(d, e)
	}
	stop(t, r)
	rs, _, _, _ := a.Snapshot()
	if !rs["a"].Disconnected {
		t.Fatal(rs)
	}
	if e = r.Register(makeS(t, "b", "u", "")); !errors.Is(e, domain.ErrShuttingDown) {
		t.Fatal(e)
	}
}

func TestConcurrentShutdown(t *testing.T) {
	r, _ := New(DefaultConfig(), nil, nil)
	var w sync.WaitGroup
	for i := 0; i < 100; i++ {
		s := makeS(t, fmt.Sprint(i), fmt.Sprint(i), "")
		w.Add(1)
		go func() {
			defer w.Done()
			if e := r.Register(s); e != nil {
				s.Close(domain.CloseNormal)
			}
			r.Resolve(domain.Target{UserID: s.Info().UserID})
		}()
	}
	stop(t, r)
	w.Wait()
	if r.Stats().ActiveConnections != 0 {
		t.Fatal(r.Stats())
	}
}
