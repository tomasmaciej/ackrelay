package grpc

import (
	"context"
	"crypto/tls"
	"fmt"
	"strings"
	"testing"
	"time"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	"github.com/tomasmaciej/ackrelay/internal/ack"
	"github.com/tomasmaciej/ackrelay/internal/dispatch"
	"github.com/tomasmaciej/ackrelay/internal/domain"
	"github.com/tomasmaciej/ackrelay/internal/registry"
	"github.com/tomasmaciej/ackrelay/internal/security/ticket"
	"github.com/tomasmaciej/ackrelay/internal/session"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func newTestService(t *testing.T) (*Service, *registry.Registry) {
	t.Helper()
	a, e := ack.NewTracker(ack.DefaultConfig())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(a.Close)
	r, e := registry.New(registry.DefaultConfig(), a, nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		r.CloseAll()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := r.Wait(ctx); err != nil {
			t.Errorf("registry shutdown: %v", err)
		}
	})
	d, e := dispatch.NewPublishService(r, a, dispatch.DefaultConfig(), nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(d.Close)
	m, e := ticket.NewManager(ticket.DefaultConfig(), ticket.KeySet{ActiveID: "primary", Keys: map[string][]byte{"primary": make([]byte, 32)}})
	if e != nil {
		t.Fatal(e)
	}
	s := &Service{app: d, tickets: m, health: func() domain.Health { return domain.Health{Ready: true, ActiveConnections: 1} }}
	return s, r
}
func registerTestSession(t *testing.T, r *registry.Registry) *session.Session {
	t.Helper()
	x, e := session.New(domain.SessionInfo{ID: "s", UserID: "u", DeviceID: "d", Transport: domain.TransportTCP}, session.DefaultConfig())
	if e != nil {
		t.Fatal(e)
	}
	if e = r.Register(x); e != nil {
		t.Fatal(e)
	}
	return x
}
func TestNew_RejectsMissingServiceTokenAndImplicitPlaintext(t *testing.T) {
	s, _ := newTestService(t)
	for _, tc := range []struct {
		name     string
		token    string
		insecure bool
		wantErr  bool
	}{
		{"missing token", "", true, true},
		{"short token", "short", true, true},
		{"maximum token length", strings.Repeat("a", 1024), true, false},
		{"oversized token", strings.Repeat("a", 1025), true, true},
		{"plaintext without opt-in", strings.Repeat("a", 32), false, true},
		{"explicit plaintext with token", strings.Repeat("a", 32), true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.ServiceToken = tc.token
			cfg.Insecure = tc.insecure
			srv, err := New(cfg, s.app, s.tickets, s.health)
			if srv != nil {
				t.Cleanup(srv.Stop)
			}
			if tc.wantErr {
				if err == nil {
					t.Fatal("unsafe configuration accepted")
				}
				return
			}
			if err != nil {
				t.Fatalf("valid configuration rejected: %v", err)
			}
		})
	}
}
func TestHealth_ReportsApplicationReadiness(t *testing.T) {
	s, _ := newTestService(t)
	ctx := context.Background()
	h, e := s.Health(ctx, &pb.HealthRequest{})
	if e != nil || !h.GetReady() || h.GetActiveConnections() != 1 {
		t.Fatalf("health %v %v", h, e)
	}
}
func TestTargetAndTransportMapping_PreservesSelectors(t *testing.T) {
	for _, tr := range []domain.Transport{domain.TransportTCP, domain.TransportWebSocket} {
		if transport(transportPB(tr)) != tr {
			t.Fatal("transport mismatch")
		}
	}
	if transportPB("") != pb.Transport_TRANSPORT_UNSPECIFIED {
		t.Fatal("unknown transport")
	}
	for _, v := range []domain.Target{{UserID: "u"}, {UserID: "u", DeviceID: "d"}, {UserID: "u", SessionID: "s"}} {
		x, e := target(targetPB(v))
		if e != nil || x != v {
			t.Fatalf("target %v %v", x, e)
		}
	}
	for _, v := range []*pb.Target{nil, {UserId: "u", Selector: &pb.Target_DeviceId{}}, {UserId: "u", Selector: &pb.Target_SessionId{}}} {
		if _, e := target(v); e == nil {
			t.Fatal("invalid target accepted")
		}
	}
}
func TestPresenceAndDisconnect_OperateOnRegisteredSessions(t *testing.T) {
	s, r := newTestService(t)
	sess := registerTestSession(t, r)
	ctx := context.Background()
	p, e := s.Presence(ctx, &pb.PresenceRequest{Target: &pb.Target{UserId: "u"}})
	if e != nil || len(p.GetSessions()) != 1 || p.GetSessions()[0].GetSessionId() != "s" {
		t.Fatalf("presence %v %v", p, e)
	}
	q, e := s.Disconnect(ctx, &pb.DisconnectRequest{Target: &pb.Target{UserId: "u"}})
	if e != nil || q.GetClosingConnections() != 1 || q.GetMatchedConnections() != 1 {
		t.Fatalf("disconnect %v %v", q, e)
	}
	select {
	case <-sess.Done():
		if sess.Reason() != domain.CloseAdministrative {
			t.Fatalf("unexpected close reason: %s", sess.Reason())
		}
	default:
		t.Fatal("disconnect did not close the target session")
	}
}
func TestAdministrativeRPCs_RejectMissingTargets(t *testing.T) {
	s, _ := newTestService(t)
	ctx := context.Background()
	for _, v := range []*pb.PresenceRequest{nil, {}, {Target: &pb.Target{}}} {
		if _, e := s.Presence(ctx, v); status.Code(e) != codes.InvalidArgument {
			t.Fatal(e)
		}
	}
	for _, v := range []*pb.DisconnectRequest{nil, {}, {Target: &pb.Target{}}} {
		if _, e := s.Disconnect(ctx, v); status.Code(e) != codes.InvalidArgument {
			t.Fatal(e)
		}
	}
}
func TestPublish_ReturnsQueuedResultAndEnqueuesEvent(t *testing.T) {
	s, r := newTestService(t)
	sess := registerTestSession(t, r)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	out, e := s.Publish(ctx, &pb.PublishRequest{Event: &pb.Event{EventId: "e", EventType: "test"}, Targets: []*pb.Target{{UserId: "u"}}, DeliveryMode: pb.DeliveryMode_DELIVERY_MODE_BEST_EFFORT})
	if e != nil || !out.GetPolicySatisfied() {
		t.Fatalf("publish %v %v", out, e)
	}
	if len(out.GetDeliveries()) != 1 || out.GetDeliveries()[0].GetStatus() != pb.DeliveryStatus_DELIVERY_STATUS_QUEUED || out.GetDeliveries()[0].GetQueuedConnections() != 1 {
		t.Fatalf("unexpected delivery result: %v", out)
	}
	delivery, err := sess.Next(ctx)
	if err != nil || delivery.Event.ID != "e" || delivery.AckRequired {
		t.Fatalf("unexpected queued event: %+v, %v", delivery, err)
	}

}
func TestPublish_RejectsInvalidRequests(t *testing.T) {
	s, _ := newTestService(t)
	ctx := context.Background()
	for _, v := range []*pb.PublishRequest{nil, {}, {Event: &pb.Event{}}, {Event: &pb.Event{}, DeliveryMode: pb.DeliveryMode_DELIVERY_MODE_BEST_EFFORT, Targets: []*pb.Target{nil}}, {Event: &pb.Event{}, DeliveryMode: pb.DeliveryMode_DELIVERY_MODE_BEST_EFFORT}} {
		if _, e := s.Publish(ctx, v); status.Code(e) != codes.InvalidArgument {
			t.Fatal(e)
		}
	}
}
func TestMintTicket_RejectsInvalidRequests(t *testing.T) {
	s, _ := newTestService(t)
	ctx := context.Background()
	if _, e := s.MintTicket(ctx, nil); status.Code(e) != codes.InvalidArgument {
		t.Fatal(e)
	}
	if _, e := s.MintTicket(ctx, &pb.MintTicketRequest{UserId: "u"}); status.Code(e) != codes.InvalidArgument {
		t.Fatal(e)
	}
}

func TestMintTicket_BindsIdentityAndTransport(t *testing.T) {
	s, _ := newTestService(t)
	res, err := s.MintTicket(context.Background(), &pb.MintTicketRequest{UserId: "user", DeviceId: "terminal", ClientKind: "native", Transport: pb.Transport_TRANSPORT_TCP, TtlSeconds: 30})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := s.tickets.Verify(res.GetTicket(), domain.TransportTCP)
	if err != nil {
		t.Fatal(err)
	}
	if claims.UserID != "user" || claims.DeviceID != "terminal" || claims.ClientKind != "native" || claims.Transport != domain.TransportTCP || claims.ExpiresAt.Unix() != res.GetExpiresUnix() {
		t.Fatalf("unexpected claims: %+v", claims)
	}
}

func TestNewRejectsTLS12Only(t *testing.T) {
	s, _ := newTestService(t)
	cfg := DefaultConfig()
	cfg.ServiceToken = strings.Repeat("a", 32)
	cfg.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
	srv, err := New(cfg, s.app, s.tickets, s.health)
	if srv != nil {
		srv.Stop()
	}
	if err == nil {
		t.Fatal("TLS 1.2-only configuration accepted")
	}
}

func TestPublishTargetCountBeforeMapping(t *testing.T) {
	s, r := newTestService(t)
	sess := registerTestSession(t, r)
	limit := s.app.MaxTargets()
	req := &pb.PublishRequest{Event: &pb.Event{EventId: "e", EventType: "test"}, DeliveryMode: pb.DeliveryMode_DELIVERY_MODE_BEST_EFFORT, Targets: make([]*pb.Target, limit+1)}
	for i := range req.Targets {
		req.Targets[i] = &pb.Target{UserId: fmt.Sprintf("u%d", i)}
	}
	req.Targets[0] = &pb.Target{UserId: "u"}
	// The count is rejected even when every selector is otherwise valid.
	if _, err := s.Publish(context.Background(), req); status.Code(err) != codes.InvalidArgument {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := sess.Next(ctx); err == nil {
		t.Fatal("oversized request queued a delivery")
	}
	req.Targets = req.Targets[:limit]
	// Valid count, invalid final selector: still no partial enqueue.
	last := req.Targets[limit-1]
	req.Targets[limit-1] = &pb.Target{UserId: "u", Selector: &pb.Target_SessionId{}}
	if _, err := s.Publish(context.Background(), req); status.Code(err) != codes.InvalidArgument {
		t.Fatal(err)
	}
	req.Targets[limit-1] = last
	canceled, stop := context.WithCancel(context.Background())
	stop()
	if _, err := s.Publish(canceled, req); status.Code(err) != codes.Canceled {
		t.Fatal(err)
	}
	result, err := s.Publish(context.Background(), req)
	if err != nil || len(result.GetDeliveries()) != limit || !result.GetPolicySatisfied() {
		t.Fatal(err)
	}
	check, done := context.WithTimeout(context.Background(), time.Second)
	defer done()
	if delivery, err := sess.Next(check); err != nil || delivery.Event.ID != "e" {
		t.Fatal(delivery, err)
	}
	empty, stopEmpty := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer stopEmpty()
	if _, err := sess.Next(empty); err == nil {
		t.Fatal("invalid or canceled request queued an extra delivery")
	}
}

func BenchmarkPublishRejectsOversizedTargets(b *testing.B) {
	// Benchmark only the adapter guard, not protobuf decode. A real request
	// with many small targets must not allocate a mapped domain slice.
	cfg := dispatch.DefaultConfig()
	a, err := ack.NewTracker(ack.DefaultConfig())
	if err != nil {
		b.Fatal(err)
	}
	defer a.Close()
	r, err := registry.New(registry.DefaultConfig(), a, nil)
	if err != nil {
		b.Fatal(err)
	}
	defer r.CloseAll()
	d, err := dispatch.NewPublishService(r, a, cfg, nil)
	if err != nil {
		b.Fatal(err)
	}
	defer d.Close()
	s := &Service{app: d}
	for _, n := range []int{cfg.Limits.MaxTargets + 1, 10 * cfg.Limits.MaxTargets} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			req := &pb.PublishRequest{Event: &pb.Event{EventId: "e", EventType: "test"}, DeliveryMode: pb.DeliveryMode_DELIVERY_MODE_BEST_EFFORT, Targets: make([]*pb.Target, n)}
			for i := range req.Targets {
				req.Targets[i] = &pb.Target{UserId: "u"}
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := s.Publish(context.Background(), req); status.Code(err) != codes.InvalidArgument {
					b.Fatal(err)
				}
			}
		})
	}
}
