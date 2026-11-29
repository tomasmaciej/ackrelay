package dispatch

import (
	"context"
	"errors"
	"testing"

	"github.com/tomasmaciej/ackrelay/internal/domain"
	"github.com/tomasmaciej/ackrelay/internal/session"
)

type snapshotHookSession struct {
	*session.Session
	onInfo func()
}

func (s *snapshotHookSession) Info() domain.SessionInfo {
	if s.onInfo != nil {
		h := s.onInfo
		s.onInfo = nil
		h()
	}
	return s.Session.Info()
}
func TestOverlappingTargetsUseSameRegistrySnapshot(t *testing.T) {
	svc, _, reg := setup(t, DefaultConfig())
	old, _ := session.New(domain.SessionInfo{ID: "old", UserID: "u", DeviceID: "d", Transport: domain.TransportTCP}, session.DefaultConfig())
	replacement, _ := session.New(domain.SessionInfo{ID: "new", UserID: "u", DeviceID: "d", Transport: domain.TransportTCP}, session.DefaultConfig())
	h := &snapshotHookSession{Session: old}
	if err := reg.Register(h); err != nil {
		t.Fatal(err)
	}
	h.onInfo = func() {
		if err := reg.Register(replacement); err != nil {
			t.Fatal(err)
		}
	}
	req := request(domain.DeliveryModeBestEffort)
	req.Targets = append(req.Targets, domain.Target{UserID: "u", DeviceID: "d"})
	result, err := svc.Publish(context.Background(), req)
	if err != nil || len(result.Deliveries) != 2 {
		t.Fatal(result, err)
	}
	for _, d := range result.Deliveries {
		if d.Status != domain.DeliveryStatusRejected || d.MatchedConnections != 1 {
			t.Fatal(d)
		}
	}
	if n, _ := replacement.Pending(); n != 0 {
		t.Fatal("mixed routing snapshots")
	}
}
func TestInvalidUTF8HasNoEnqueueSideEffects(t *testing.T) {
	svc, tracker, reg := setup(t, DefaultConfig())
	s := add(t, reg, "s", "")
	req := request(domain.DeliveryModeRequireAck)
	req.Event.PayloadJSON = []byte{'"', 0xff, '"'}
	if _, err := svc.Publish(context.Background(), req); !errors.Is(err, domain.ErrInvalidEvent) {
		t.Fatal(err)
	}
	if n, _ := s.Pending(); n != 0 || s.Reason() != "" || tracker.Stats().ActiveAttempts != 0 {
		t.Fatal("side effect after invalid publication")
	}
}
