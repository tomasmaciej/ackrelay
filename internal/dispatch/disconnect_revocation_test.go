package dispatch

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/ack"
	"github.com/tomasmaciej/ackrelay/internal/domain"
	"github.com/tomasmaciej/ackrelay/internal/registry"
	"github.com/tomasmaciej/ackrelay/internal/session"
)

type spyRevoker struct {
	calls [][2]string
	err   error
}

func (r *spyRevoker) Revoke(userID, deviceID string) error {
	r.calls = append(r.calls, [2]string{userID, deviceID})
	return r.err
}

func TestDisconnectInvokesTicketRevokerByTargetScope(t *testing.T) {
	tracker, err := ack.NewTracker(ack.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer tracker.Close()
	reg, err := registry.New(registry.DefaultConfig(), tracker, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		reg.CloseAll()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = reg.Wait(ctx)
	}()
	svc, err := NewPublishService(reg, tracker, DefaultConfig(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	spy := &spyRevoker{}
	svc.SetTicketRevoker(spy)

	s1, err := session.New(domain.SessionInfo{ID: "s1", UserID: "u1", DeviceID: "d1", Transport: domain.TransportTCP}, session.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(s1); err != nil {
		t.Fatal(err)
	}

	// Session-scoped disconnect must NOT revoke unused tickets.
	if res, err := svc.Disconnect(domain.Target{UserID: "u1", SessionID: "s1"}); err != nil || res.ClosingConnections != 1 {
		t.Fatalf("session disconnect: %+v %v", res, err)
	}
	if len(spy.calls) != 0 {
		t.Fatalf("session disconnect revoked tickets: %v", spy.calls)
	}

	// Device-scoped disconnect revokes (u1, d1).
	if _, err := svc.Disconnect(domain.Target{UserID: "u1", DeviceID: "d1"}); err != nil {
		t.Fatal(err)
	}
	if len(spy.calls) != 1 || spy.calls[0] != [2]string{"u1", "d1"} {
		t.Fatalf("device disconnect calls: %v", spy.calls)
	}

	// User-wide disconnect revokes (u1, "").
	if _, err := svc.Disconnect(domain.Target{UserID: "u1"}); err != nil {
		t.Fatal(err)
	}
	if len(spy.calls) != 2 || spy.calls[1] != [2]string{"u1", ""} {
		t.Fatalf("user disconnect calls: %v", spy.calls)
	}

	// Revoker capacity failure still closes active sessions and surfaces ErrCapacity.
	s2, err := session.New(domain.SessionInfo{ID: "s2", UserID: "u2", DeviceID: "d2", Transport: domain.TransportTCP}, session.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(s2); err != nil {
		t.Fatal(err)
	}
	spy.err = domain.ErrCapacity
	if _, err := svc.Disconnect(domain.Target{UserID: "u2"}); !errors.Is(err, domain.ErrCapacity) {
		t.Fatalf("want ErrCapacity, got %v", err)
	}
	select {
	case <-s2.Done():
		if s2.Reason() != domain.CloseAdministrative {
			t.Fatalf("unexpected close reason: %s", s2.Reason())
		}
	default:
		t.Fatal("active session was not closed when revoker returned capacity error")
	}

	// Closing service rejects Disconnect before invoking revoker.
	before := len(spy.calls)
	svc.Close()
	if _, err := svc.Disconnect(domain.Target{UserID: "u3"}); !errors.Is(err, domain.ErrShuttingDown) {
		t.Fatalf("want ErrShuttingDown, got %v", err)
	}
	if len(spy.calls) != before {
		t.Fatal("revoker called while shutting down")
	}
}
