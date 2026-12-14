package dispatch

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/ack"
	"github.com/tomasmaciej/ackrelay/internal/domain"
	"github.com/tomasmaciej/ackrelay/internal/registry"
	"github.com/tomasmaciej/ackrelay/internal/security/ticket"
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

type blockingRevoker struct {
	entered chan struct{}
	release chan struct{}
}

func (r *blockingRevoker) Revoke(string, string) error {
	close(r.entered)
	<-r.release
	return nil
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

func TestDisconnectSkipsRevokeAboveTicketMaxIDBytes(t *testing.T) {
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
	pubCfg := DefaultConfig()
	pubCfg.Limits.MaxIDBytes = 64
	svc, err := NewPublishService(reg, tracker, pubCfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	tCfg := ticket.DefaultConfig()
	tCfg.MaxIDBytes = 32
	tm, err := ticket.NewManager(tCfg, ticket.KeySet{
		ActiveID: "primary",
		Keys:     map[string][]byte{"primary": make([]byte, 32)},
	})
	if err != nil {
		t.Fatal(err)
	}
	svc.SetTicketRevoker(tm)

	// A 48-byte user ID is valid for Publish/Disconnect (<=64) but cannot have
	// any minted ticket (>32). Disconnect must succeed without ErrInvalidRecipients.
	longUser := strings.Repeat("u", 48)
	if res, err := svc.Disconnect(domain.Target{UserID: longUser}); err != nil || res.MatchedConnections != 0 {
		t.Fatalf("long user disconnect failed: %+v %v", res, err)
	}
	if tm.Stats().Revocations != 0 {
		t.Fatalf("unexpected revocation recorded: %+v", tm.Stats())
	}

	// A short user with a 48-byte device ID also succeeds as a safe no-op.
	if res, err := svc.Disconnect(domain.Target{UserID: "u1", DeviceID: strings.Repeat("d", 48)}); err != nil || res.MatchedConnections != 0 {
		t.Fatalf("long device disconnect failed: %+v %v", res, err)
	}
	if tm.Stats().Revocations != 0 {
		t.Fatalf("unexpected revocation recorded for long device: %+v", tm.Stats())
	}

	// A target within Ticket.MaxIDBytes still records a revocation.
	if _, err := svc.Disconnect(domain.Target{UserID: "u1", DeviceID: "d1"}); err != nil {
		t.Fatalf("in-bounds disconnect failed: %v", err)
	}
	if tm.Stats().Revocations != 1 {
		t.Fatalf("expected 1 revocation, got %+v", tm.Stats())
	}
}

func TestDisconnectDoesNotBlockPublishAdmissionAndDrainsOnClose(t *testing.T) {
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

	blocker := &blockingRevoker{entered: make(chan struct{}), release: make(chan struct{})}
	svc.SetTicketRevoker(blocker)

	discDone := make(chan error, 1)
	go func() {
		_, err := svc.Disconnect(domain.Target{UserID: "u1"})
		discDone <- err
	}()
	select {
	case <-blocker.entered:
	case <-time.After(time.Second):
		t.Fatal("Disconnect did not invoke revoker")
	}

	// Publish must not block while Disconnect is inside Revoke, and Stats must
	// not inflate ActivePublishes.
	if svc.Stats().ActivePublishes != 0 {
		t.Fatalf("Disconnect inflated ActivePublishes: %+v", svc.Stats())
	}
	pubCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := svc.Publish(pubCtx, domain.PublishRequest{
		Event:   domain.Event{ID: "e1", Type: "demo"},
		Targets: []domain.Target{{UserID: "u2"}},
		Mode:    domain.DeliveryModeBestEffort,
	}); err != nil {
		t.Fatalf("Publish blocked or failed during Disconnect: %v", err)
	}

	// Close must wait for the in-flight Disconnect before Wait returns.
	svc.Close()
	waitCtx, waitCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	err = svc.Wait(waitCtx)
	waitCancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Wait returned before in-flight Disconnect finished: %v", err)
	}

	close(blocker.release)
	if err := <-discDone; err != nil {
		t.Fatalf("in-flight Disconnect failed: %v", err)
	}
	finalCtx, finalCancel := context.WithTimeout(context.Background(), time.Second)
	defer finalCancel()
	if err := svc.Wait(finalCtx); err != nil {
		t.Fatalf("Wait did not complete after Disconnect finished: %v", err)
	}
}
