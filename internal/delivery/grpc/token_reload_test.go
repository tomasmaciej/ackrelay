package grpc

import (
	"net"
	"strings"
	"sync"
	"testing"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	g "google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

func TestServiceTokenRotationWithoutReconnect(t *testing.T) {
	s, _ := newTestService(t)
	t1 := strings.Repeat("a", 32)
	t2 := strings.Repeat("b", 32)
	cfg := DefaultConfig()
	cfg.Insecure = true
	cfg.ServiceTokens = []string{t1}
	var prepare func([]string) (func(), error)
	cfg.PrepareTokens = &prepare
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
	defer cc.Close()
	cl := pb.NewNotificationGatewayServiceClient(cc)

	call := func(tok string) codes.Code {
		ctx, _ := admissionContext(t, tok)
		_, err := cl.Health(ctx, &pb.HealthRequest{})
		return status.Code(err)
	}

	if c := call(t1); c != codes.OK {
		t.Fatalf("initial token: %v", c)
	}
	if c := call(t2); c != codes.Unauthenticated {
		t.Fatalf("unconfigured token: %v", c)
	}

	// Invalid rotation must not alter active tokens.
	if _, err := prepare([]string{"short"}); err == nil {
		t.Fatal("accepted invalid token during rotation")
	}
	if c := call(t1); c != codes.OK {
		t.Fatalf("active token affected by failed prepare: %v", c)
	}

	// Overlap phase: both old and new tokens work over the same HTTP/2 connection.
	apply, err := prepare([]string{t1, t2})
	if err != nil {
		t.Fatal(err)
	}
	apply()
	if c := call(t1); c != codes.OK {
		t.Fatalf("t1 during overlap: %v", c)
	}
	if c := call(t2); c != codes.OK {
		t.Fatalf("t2 during overlap: %v", c)
	}

	// Concurrent reads and rotations under race detector.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if c := call(t2); c != codes.OK {
					t.Errorf("concurrent t2: %v", c)
				}
			}
		}()
	}
	for i := 0; i < 10; i++ {
		a, err := prepare([]string{t1, t2})
		if err != nil {
			t.Fatal(err)
		}
		a()
	}
	wg.Wait()

	// Retire old token.
	apply, err = prepare([]string{t2})
	if err != nil {
		t.Fatal(err)
	}
	apply()
	if c := call(t1); c != codes.Unauthenticated {
		t.Fatalf("retired token still accepted: %v", c)
	}
	if c := call(t2); c != codes.OK {
		t.Fatalf("new token after retire: %v", c)
	}
}
