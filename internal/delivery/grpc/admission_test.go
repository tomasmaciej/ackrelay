package grpc

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	"github.com/tomasmaciej/ackrelay/internal/delivery/connection"
	"github.com/tomasmaciej/ackrelay/internal/domain"
	"github.com/tomasmaciej/ackrelay/internal/session"
	g "google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const publishRPC = "/notification.v1.NotificationGatewayService/Publish"

func admissionServer(t *testing.T, duration time.Duration) (*g.ClientConn, string, func() connection.RPCStats, *session.Session) {
	t.Helper()
	s, r := newTestService(t)
	sess := registerTestSession(t, r)
	cfg := DefaultConfig()
	cfg.Insecure = true
	cfg.ServiceToken = strings.Repeat("a", 32)
	cfg.MaxConcurrentRPCs = 2
	cfg.MaxConcurrentStreams = 4
	cfg.RPCMaxDuration = duration
	var snapshot func() connection.RPCStats
	cfg.AdmissionStats = &snapshot
	srv, err := New(cfg, s.app, s.tickets, s.health)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		srv.Stop()
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(l) }()
	t.Cleanup(func() { srv.Stop(); _ = l.Close(); <-done })
	cc, err := g.NewClient(l.Addr().String(), g.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cc.Close() })
	return cc, cfg.ServiceToken, snapshot, sess
}
func admissionContext(t *testing.T, token string) (context.Context, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	if token != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
	}
	return ctx, cancel
}
func waitAdmission(t *testing.T, snapshot func() connection.RPCStats, f func(connection.RPCStats) bool) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for {
		s := snapshot()
		if f(s) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal(s)
		}
		time.Sleep(time.Millisecond)
	}
}
func openPublish(t *testing.T, ctx context.Context, cc *g.ClientConn, opts ...g.CallOption) g.ClientStream {
	t.Helper()
	stream, err := cc.NewStream(ctx, &g.StreamDesc{ClientStreams: true}, publishRPC, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return stream
}
func TestAdmissionRejectsBeforeBodyAndReservesHealth(t *testing.T) {
	cc, token, snapshot, _ := admissionServer(t, 10*time.Second)
	// No body and no half-close: authentication must not wait for Protobuf.
	unauth, _ := admissionContext(t, "")
	stream := openPublish(t, unauth, cc)
	if err := stream.RecvMsg(&pb.PublishResponse{}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("authentication before body: %v", err)
	}
	ctx, cancel := admissionContext(t, token)
	_ = openPublish(t, ctx, cc)
	waitAdmission(t, snapshot, func(s connection.RPCStats) bool { return s.Active == 1 && s.Methods[connection.RPCPublish].Active == 1 })
	other, _ := admissionContext(t, token)
	rejected := openPublish(t, other, cc)
	if err := rejected.RecvMsg(&pb.PublishResponse{}); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("capacity before body: %v", err)
	}
	hc, _ := admissionContext(t, token)
	h, err := pb.NewNotificationGatewayServiceClient(cc).Health(hc, &pb.HealthRequest{})
	if err != nil || !h.GetReady() {
		t.Fatal(h, err)
	}
	cancel()
	waitAdmission(t, snapshot, func(s connection.RPCStats) bool { return s.Active == 0 })
	s := snapshot().Methods[connection.RPCPublish]
	if s.AuthRejected != 1 || s.CapacityRejected != 1 || s.Accepted != 1 {
		t.Fatal(s)
	}
}

type malformedCodec struct{}

func (malformedCodec) Name() string { return "proto" }
func (malformedCodec) Marshal(v any) ([]byte, error) {
	if b, ok := v.([]byte); ok {
		return b, nil
	}
	return proto.Marshal(v.(proto.Message))
}
func (malformedCodec) Unmarshal(b []byte, v any) error { return proto.Unmarshal(b, v.(proto.Message)) }
func TestAdmissionReleasesMalformedBodyAndTimeout(t *testing.T) {
	cc, token, snapshot, _ := admissionServer(t, time.Second)
	ctx, _ := admissionContext(t, token)
	err := cc.Invoke(ctx, publishRPC, []byte{0xff}, &pb.PublishResponse{}, g.ForceCodec(malformedCodec{}))
	if status.Code(err) != codes.Internal {
		t.Fatalf("malformed body: %v", err)
	}
	waitAdmission(t, snapshot, func(s connection.RPCStats) bool { return s.Active == 0 && s.Methods[connection.RPCPublish].Failed == 1 })
	ctx, _ = admissionContext(t, token)
	stream := openPublish(t, ctx, cc)
	waitAdmission(t, snapshot, func(s connection.RPCStats) bool { return s.Active == 1 })
	err = stream.RecvMsg(&pb.PublishResponse{})
	if status.Code(err) != codes.DeadlineExceeded && status.Code(err) != codes.Canceled {
		t.Fatalf("stalled body: %v", err)
	}
	// The client's five-second deadline is longer than the server's one-second limit.
	if ctx.Err() != nil {
		t.Fatal("server did not enforce its own deadline")
	}
	waitAdmission(t, snapshot, func(s connection.RPCStats) bool { return s.Active == 0 })
	hc, _ := admissionContext(t, token)
	if _, err = pb.NewNotificationGatewayServiceClient(cc).Health(hc, &pb.HealthRequest{}); err != nil {
		t.Fatal(err)
	}
}

func TestAdmissionReleasesUnaryWithoutHalfClose(t *testing.T) {
	cc, token, snapshot, sess := admissionServer(t, time.Second)
	ctx, _ := admissionContext(t, token)
	stream := openPublish(t, ctx, cc)
	if err := stream.SendMsg(&pb.PublishRequest{Event: &pb.Event{EventId: "e", EventType: "test"}, DeliveryMode: pb.DeliveryMode_DELIVERY_MODE_BEST_EFFORT, Targets: []*pb.Target{{UserId: "u"}}}); err != nil {
		t.Fatal(err)
	}
	waitAdmission(t, snapshot, func(s connection.RPCStats) bool { return s.Active == 1 })
	if err := stream.RecvMsg(&pb.PublishResponse{}); status.Code(err) != codes.DeadlineExceeded && status.Code(err) != codes.Canceled {
		t.Fatal(err)
	}
	waitAdmission(t, snapshot, func(s connection.RPCStats) bool { return s.Active == 0 })
	v := snapshot().Methods[connection.RPCPublish]
	if v.Accepted != v.Completed+v.CancelledBeforeStart || v.Failed != 1 {
		t.Fatal(v)
	}
	assertNoDelivery(t, sess)
}

func TestAdmissionReleasesMultipleUnaryMessages(t *testing.T) {
	cc, token, snapshot, sess := admissionServer(t, 3*time.Second)
	ctx, _ := admissionContext(t, token)
	stream := openPublish(t, ctx, cc)
	req := &pb.PublishRequest{Event: &pb.Event{EventId: "e", EventType: "test"}, DeliveryMode: pb.DeliveryMode_DELIVERY_MODE_BEST_EFFORT, Targets: []*pb.Target{{UserId: "u"}}}
	if err := stream.SendMsg(req); err != nil {
		t.Fatal(err)
	}
	if err := stream.SendMsg(req); err != nil && !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	if err := stream.CloseSend(); err != nil && !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	if err := stream.RecvMsg(&pb.PublishResponse{}); err == nil || errors.Is(err, io.EOF) || status.Code(err) == codes.DeadlineExceeded {
		t.Fatalf("multiple unary messages not rejected promptly: %v", err)
	}
	waitAdmission(t, snapshot, func(s connection.RPCStats) bool {
		return s.Active == 0 && s.Methods[connection.RPCPublish].Completed == 1
	})
	v := snapshot().Methods[connection.RPCPublish]
	if v.Accepted != 1 || v.Failed != 1 {
		t.Fatal(v)
	}
	assertNoDelivery(t, sess)
}

func TestIdleGRPCConnectionReleasesListenerSlot(t *testing.T) {
	s, _ := newTestService(t)
	cfg := DefaultConfig()
	cfg.Insecure = true
	cfg.ServiceToken = strings.Repeat("a", 32)
	cfg.Connection.IdleTimeout = time.Second
	srv, err := New(cfg, s.app, s.tickets, s.health)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := connection.LimitListener(raw, 1, 0, 0)
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(l) }()
	defer func() { srv.Stop(); l.Abort(); <-done }()
	var attempts atomic.Int32
	var dialer net.Dialer
	cc, err := g.NewClient("passthrough:///"+l.Addr().String(), g.WithTransportCredentials(insecure.NewCredentials()), g.WithContextDialer(func(ctx context.Context, address string) (net.Conn, error) {
		if attempts.Add(1) != 1 {
			return nil, errors.New("test disables reconnect")
		}
		return dialer.DialContext(ctx, "tcp", address)
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	ctx, _ := admissionContext(t, cfg.ServiceToken)
	if _, err := pb.NewNotificationGatewayServiceClient(cc).Health(ctx, &pb.HealthRequest{}); err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(5 * time.Second)
	for l.Stats().Active != 0 && time.Now().Before(until) {
		time.Sleep(10 * time.Millisecond)
	}
	if l.Stats().Active != 0 {
		t.Fatal("idle socket not released", l.Stats())
	}
	// A separate client must be able to establish a new transport afterwards.
	other, err := g.NewClient(l.Addr().String(), g.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	ctx, _ = admissionContext(t, cfg.ServiceToken)
	if _, err := pb.NewNotificationGatewayServiceClient(other).Health(ctx, &pb.HealthRequest{}); err != nil {
		t.Fatal(err)
	}
}

func TestAdmissionCancelledStreamsReturnCapacity(t *testing.T) {
	cc, token, snapshot, _ := admissionServer(t, 3*time.Second)
	// Use multiple cancel-before-body attempts. Some may never be admitted;
	// every admitted lease must end or be cancelled before processing.
	for i := 0; i < 32; i++ {
		ctx, cancel := admissionContext(t, token)
		_ = openPublish(t, ctx, cc)
		cancel()
	}
	// A subsequent admitted request is a barrier for the transport; the lease
	// count must settle after its processing, not just after client cancellation.
	ctx, _ := admissionContext(t, token)
	if _, err := pb.NewNotificationGatewayServiceClient(cc).Health(ctx, &pb.HealthRequest{}); err != nil {
		t.Fatal(err)
	}
	waitAdmission(t, snapshot, func(s connection.RPCStats) bool {
		v := s.Methods[connection.RPCPublish]
		return s.Active == 0 && v.Accepted == v.Completed+v.CancelledBeforeStart
	})
}

func assertNoDelivery(t *testing.T, sess *session.Session) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if d, err := sess.Next(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unexpected delivery or session error: %v %v", d, err)
	}
}

func TestAdmissionReleasesOversizedTargetRequest(t *testing.T) {
	cc, token, snapshot, sess := admissionServer(t, 3*time.Second)
	ctx, _ := admissionContext(t, token)
	req := &pb.PublishRequest{Event: &pb.Event{EventId: "e", EventType: "test"}, DeliveryMode: pb.DeliveryMode_DELIVERY_MODE_BEST_EFFORT, Targets: make([]*pb.Target, domain.DefaultLimits().MaxTargets+1)}
	for i := range req.Targets {
		req.Targets[i] = &pb.Target{UserId: "u"}
	}
	client := pb.NewNotificationGatewayServiceClient(cc)
	if _, err := client.Publish(ctx, req); status.Code(err) != codes.InvalidArgument {
		t.Fatal(err)
	}
	waitAdmission(t, snapshot, func(s connection.RPCStats) bool { return s.Active == 0 && s.Methods[connection.RPCPublish].Failed == 1 })
	assertNoDelivery(t, sess)
	req.Targets = req.Targets[:1]
	res, err := client.Publish(ctx, req)
	if err != nil || !res.GetPolicySatisfied() {
		t.Fatal(res, err)
	}
	if delivery, err := sess.Next(ctx); err != nil || delivery.Event.ID != "e" {
		t.Fatal(delivery, err)
	}
	waitAdmission(t, snapshot, func(s connection.RPCStats) bool {
		return s.Active == 0 && s.Methods[connection.RPCPublish].Completed == 2
	})
}
