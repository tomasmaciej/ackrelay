package app

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	"github.com/tomasmaciej/ackrelay/internal/config"
	"github.com/tomasmaciej/ackrelay/pkg/client"
	g "google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestGatewayClientDynamicTokenRotationWithoutReconnect(t *testing.T) {
	dir := t.TempDir()
	serverCert, serverKey, serverTLS := generateCertFiles(t, dir, "server", 71)
	tok1 := strings.Repeat("a", 32)
	tok2 := strings.Repeat("b", 32)

	base := devConfig(t)
	base.AdminAddr = "127.0.0.1:0"
	base.ShutdownTimeout = 8 * time.Second
	base.ServiceToken = ""
	base.ServiceTokens = []string{tok1}
	for _, e := range []*config.Endpoint{&base.GRPC, &base.HTTP, &base.TCP} {
		e.Insecure = false
		e.CertFile = serverCert
		e.KeyFile = serverKey
	}

	var mu sync.Mutex
	current := base
	reloadCh := make(chan struct{}, 1)
	reloadDone := make(chan error, 1)
	opts := Options{
		Reload: reloadCh,
		LoadConfig: func() (config.Config, error) {
			mu.Lock()
			defer mu.Unlock()
			return current, nil
		},
		OnReload: func(err error) { reloadDone <- err },
	}

	ctx, cancelRequests := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancelRequests)
	appCtx, cancelApp := context.WithCancel(ctx)

	bound := make(chan string, 4)
	done := make(chan error, 1)
	go func() {
		done <- runWithOptions(appCtx, base, slog.New(slog.NewTextHandler(io.Discard, nil)), func(network, addr string) (net.Listener, error) {
			l, err := net.Listen(network, addr)
			if err == nil {
				bound <- l.Addr().String()
			}
			return l, err
		}, opts)
	}()
	t.Cleanup(func() {
		cancelApp()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(10 * time.Second):
			t.Error("gateway shutdown timeout")
		}
	})

	gw := &testGateway{ctx: ctx, cancel: cancelApp, done: done, tls: serverTLS}
	for _, p := range []*string{&gw.grpc, &gw.web, &gw.tcp, &gw.admin} {
		select {
		case *p = <-bound:
		case <-ctx.Done():
			t.Fatal("bind timeout")
		}
	}
	hc := &http.Client{Timeout: 200 * time.Millisecond}
	defer hc.CloseIdleConnections()
	for {
		r, err := hc.Get("http://" + gw.admin + "/readyz")
		if err == nil {
			r.Body.Close()
			if r.StatusCode == 204 {
				break
			}
		}
		select {
		case <-ctx.Done():
			t.Fatal("readiness timeout")
		case <-time.After(10 * time.Millisecond):
		}
	}

	dt, err := client.NewDynamicToken(tok1)
	if err != nil {
		t.Fatal(err)
	}
	var dials atomic.Int32
	var dialer net.Dialer
	backend, err := client.NewWithOptions(
		gw.grpc,
		client.WithTokenProvider(dt.Token),
		client.WithRootCA(serverCert),
		client.WithTimeout(5*time.Second),
		client.WithDialOptions(g.WithContextDialer(func(dctx context.Context, addr string) (net.Conn, error) {
			dials.Add(1)
			return dialer.DialContext(dctx, "tcp", addr)
		})),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	gw.backend = backend

	triggerReload := func() {
		t.Helper()
		reloadCh <- struct{}{}
		select {
		case err := <-reloadDone:
			if err != nil {
				t.Fatalf("reload failed: %v", err)
			}
		case <-ctx.Done():
			t.Fatal("reload timeout")
		}
	}

	// Connect a WebSocket client using a ticket minted with tok1.
	wsConn := gw.webClient(t, gw.mint(t, pb.Transport_TRANSPORT_WEBSOCKET, "dev-rot"))

	verifyPublish := func() {
		t.Helper()
		ch := gw.publish(request(pb.DeliveryMode_DELIVERY_MODE_REQUIRE_ACK))
		d := gw.readWS(t, wsConn)
		gw.ackWS(t, wsConn, d)
		gw.outcome(t, ch, pb.DeliveryStatus_DELIVERY_STATUS_ACKNOWLEDGED, 1)
	}

	// Phase 1: initial token.
	verifyPublish()
	if got := dials.Load(); got != 1 {
		t.Fatalf("expected 1 TCP dial, got %d", got)
	}

	// Phase 2: overlap [tok1, tok2] on gateway, rotate client to tok2.
	mu.Lock()
	current.ServiceTokens = []string{tok1, tok2}
	mu.Unlock()
	triggerReload()

	if err := dt.Set(tok2); err != nil {
		t.Fatal(err)
	}
	_ = gw.mint(t, pb.Transport_TRANSPORT_WEBSOCKET, "dev-rot-2")
	verifyPublish()

	// Phase 3: retire tok1 on gateway; tok2 continues on the exact same TCP/TLS connection.
	mu.Lock()
	current.ServiceTokens = []string{tok2}
	mu.Unlock()
	triggerReload()

	_ = gw.mint(t, pb.Transport_TRANSPORT_TCP, "dev-rot-3")
	verifyPublish()

	// Using retired tok1 fails immediately; restoring tok2 recovers without reconnecting.
	if err := dt.Set(tok1); err != nil {
		t.Fatal(err)
	}
	if _, err := backend.Health(ctx, &pb.HealthRequest{}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated for retired token, got %v", err)
	}
	if err := dt.Set(tok2); err != nil {
		t.Fatal(err)
	}
	if h, err := backend.Health(ctx, &pb.HealthRequest{}); err != nil || !h.GetReady() {
		t.Fatalf("health after restoring active token: %v %v", h, err)
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("expected connection reuse without reconnect (dials=1), got %d", got)
	}
}

func TestGatewayClientMTLSAndPresenceAllE2E(t *testing.T) {
	dir := t.TempDir()
	serverCert, serverKey, serverTLS := generateCertFiles(t, dir, "server", 81)
	ca := makeMTLSCA(t, dir, "client-ca", 82)
	clientCert := ca.issueClientCert(t, "sdk-backend", 83)

	clientCertPath := filepath.Join(dir, "client.crt")
	clientKeyPath := filepath.Join(dir, "client.key")
	if err := os.WriteFile(clientCertPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientCert.Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(clientCert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clientKeyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}

	base := devConfig(t)
	base.AdminAddr = "127.0.0.1:0"
	base.ShutdownTimeout = 8 * time.Second
	for _, e := range []*config.Endpoint{&base.GRPC, &base.HTTP, &base.TCP} {
		e.Insecure = false
		e.CertFile = serverCert
		e.KeyFile = serverKey
	}
	base.GRPC.ClientCAFile = ca.file

	ctx, cancelRequests := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancelRequests)
	appCtx, cancelApp := context.WithCancel(ctx)
	bound := make(chan string, 4)
	done := make(chan error, 1)
	go func() {
		done <- runWithOptions(appCtx, base, slog.New(slog.NewTextHandler(io.Discard, nil)), func(network, addr string) (net.Listener, error) {
			l, err := net.Listen(network, addr)
			if err == nil {
				bound <- l.Addr().String()
			}
			return l, err
		}, Options{})
	}()
	t.Cleanup(func() {
		cancelApp()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(10 * time.Second):
			t.Error("gateway shutdown timeout")
		}
	})

	gw := &testGateway{ctx: ctx, cancel: cancelApp, done: done, tls: serverTLS}
	for _, p := range []*string{&gw.grpc, &gw.web, &gw.tcp, &gw.admin} {
		select {
		case *p = <-bound:
		case <-ctx.Done():
			t.Fatal("bind timeout")
		}
	}
	hc := &http.Client{Timeout: 200 * time.Millisecond}
	defer hc.CloseIdleConnections()
	for {
		r, err := hc.Get("http://" + gw.admin + "/readyz")
		if err == nil {
			r.Body.Close()
			if r.StatusCode == 204 {
				break
			}
		}
		select {
		case <-ctx.Done():
			t.Fatal("readiness timeout")
		case <-time.After(10 * time.Millisecond):
		}
	}

	backend, err := client.NewWithOptions(
		gw.grpc,
		client.WithServiceToken(base.ServiceToken),
		client.WithMTLS(clientCertPath, clientKeyPath, serverCert),
		client.WithTimeout(5*time.Second),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	gw.backend = backend

	wantIDs := make(map[string]struct{}, 3)
	for _, dev := range []string{"dev-a", "dev-b", "dev-c"} {
		_, sid := gw.webClientWithID(t, gw.mint(t, pb.Transport_TRANSPORT_WEBSOCKET, dev))
		wantIDs[sid] = struct{}{}
	}

	gotIDs := make(map[string]struct{}, 3)
	for sess, err := range backend.PresenceAll(ctx, &pb.PresenceRequest{
		Target:   &pb.Target{UserId: "test"},
		PageSize: 1,
	}) {
		if err != nil {
			t.Fatalf("PresenceAll error: %v", err)
		}
		if _, dup := gotIDs[sess.GetSessionId()]; dup {
			t.Fatalf("duplicate session %s", sess.GetSessionId())
		}
		gotIDs[sess.GetSessionId()] = struct{}{}
	}
	if len(gotIDs) != len(wantIDs) {
		t.Fatalf("got %d sessions (%v), want %d (%v)", len(gotIDs), gotIDs, len(wantIDs), wantIDs)
	}
	for id := range wantIDs {
		if _, ok := gotIDs[id]; !ok {
			t.Fatalf("missing session %s in %v", id, gotIDs)
		}
	}
}
