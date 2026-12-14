package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	"github.com/tomasmaciej/ackrelay/internal/config"
	"github.com/tomasmaciej/ackrelay/internal/security/ticket"
	"github.com/tomasmaciej/ackrelay/pkg/client"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func generateCertFiles(t *testing.T, dir, name string, serial int64) (string, string, *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	cp, kp := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	if err := os.WriteFile(cp, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kp, keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("append cert")
	}
	return cp, kp, &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}
}

func TestGatewayZeroDowntimeReload(t *testing.T) {
	dir := t.TempDir()
	cp1, kp1, tls1 := generateCertFiles(t, dir, "v1", 11)
	cp2, kp2, tls2 := generateCertFiles(t, dir, "v2", 22)

	tok1 := strings.Repeat("a", 32)
	tok2 := strings.Repeat("b", 32)
	key1 := bytes.Repeat([]byte{1}, 32)
	key2 := bytes.Repeat([]byte{2}, 32)

	base := devConfig(t)
	base.AdminAddr = "127.0.0.1:0"
	base.ShutdownTimeout = 8 * time.Second
	base.ServiceToken = ""
	base.ServiceTokens = []string{tok1}
	base.Keys = ticket.KeySet{ActiveID: "k1", Keys: map[string][]byte{"k1": key1}}
	for _, e := range []*config.Endpoint{&base.GRPC, &base.HTTP, &base.TCP} {
		e.Insecure = false
		e.CertFile = cp1
		e.KeyFile = kp1
	}

	var cfgMu sync.Mutex
	currentCfg := base
	var loadErr error

	reloadCh := make(chan struct{}, 1)
	reloadDone := make(chan error, 1)
	opts := Options{
		Reload: reloadCh,
		LoadConfig: func() (config.Config, error) {
			cfgMu.Lock()
			defer cfgMu.Unlock()
			if loadErr != nil {
				return config.Config{}, loadErr
			}
			return currentCfg, nil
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

	g := &testGateway{ctx: ctx, cancel: cancelApp, done: done, tls: tls1, token: tok1}
	for _, p := range []*string{&g.grpc, &g.web, &g.tcp, &g.admin} {
		select {
		case *p = <-bound:
		case <-ctx.Done():
			t.Fatal("bind timeout")
		}
	}
	hc := &http.Client{Timeout: 200 * time.Millisecond}
	defer hc.CloseIdleConnections()
	for {
		r, err := hc.Get("http://" + g.admin + "/readyz")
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

	backend1, err := client.New(client.Config{Address: g.grpc, ServiceToken: tok1, TLS: tls1})
	if err != nil {
		t.Fatal(err)
	}
	defer backend1.Close()
	g.backend = backend1

	// Establish both WebSocket and TCP sessions before any reload.
	wsConn := g.webClient(t, g.mint(t, pb.Transport_TRANSPORT_WEBSOCKET, "web"))
	tcpConn := g.tcpClient(t)
	// Mint an extra k1 ticket to verify it remains valid during key overlap.
	overlapTicket := g.mint(t, pb.Transport_TRANSPORT_WEBSOCKET, "web-overlap")

	triggerReload := func() error {
		reloadCh <- struct{}{}
		select {
		case err := <-reloadDone:
			return err
		case <-ctx.Done():
			t.Fatal("reload timeout")
			return nil
		}
	}

	// Reload 1: swap TLS certs to v2, overlap service tokens [tok1, tok2] and ticket keys {k1, k2 (active)}.
	cfgMu.Lock()
	currentCfg.ServiceTokens = []string{tok1, tok2}
	currentCfg.Keys = ticket.KeySet{ActiveID: "k2", Keys: map[string][]byte{"k1": key1, "k2": key2}}
	for _, e := range []*config.Endpoint{&currentCfg.GRPC, &currentCfg.HTTP, &currentCfg.TCP} {
		e.CertFile = cp2
		e.KeyFile = kp2
	}
	cfgMu.Unlock()
	if err := triggerReload(); err != nil {
		t.Fatalf("reload 1: %v", err)
	}

	// New gRPC client verifies the new TLS certificate (v2) and new service token (tok2).
	backend2, err := client.New(client.Config{Address: g.grpc, ServiceToken: tok2, TLS: tls2})
	if err != nil {
		t.Fatal(err)
	}
	defer backend2.Close()
	if h, err := backend2.Health(ctx, &pb.HealthRequest{}); err != nil || !h.GetReady() {
		t.Fatalf("backend2 health after reload: %v %v", h, err)
	}

	// Existing gRPC connection with tok1 continues to work during overlap.
	if h, err := backend1.Health(ctx, &pb.HealthRequest{}); err != nil || !h.GetReady() {
		t.Fatalf("backend1 health during overlap: %v %v", h, err)
	}

	// Existing WebSocket and TCP sessions survived the reload and can receive+ACK.
	g.backend = backend2
	ch := g.publish(request(pb.DeliveryMode_DELIVERY_MODE_REQUIRE_ACK))
	wd := g.readWS(t, wsConn)
	td := readProto(t, tcpConn).GetDelivery()
	if td == nil || td.Event.GetEventId() != "event-1" {
		t.Fatal("TCP session broken after reload")
	}
	g.ackWS(t, wsConn, wd)
	g.outcome(t, ch, pb.DeliveryStatus_DELIVERY_STATUS_ACKNOWLEDGED, 2)

	// New WebSocket client connects using the new TLS certificate (v2) and the overlap k1 ticket.
	g.tls = tls2
	_ = g.webClient(t, overlapTicket)
	// Newly minted ticket uses active key k2.
	k2Ticket := g.mint(t, pb.Transport_TRANSPORT_WEBSOCKET, "web-k2")
	if !strings.HasPrefix(k2Ticket, "v1.k2.") {
		t.Fatalf("expected k2 ticket, got prefix %q", k2Ticket[:min(10, len(k2Ticket))])
	}
	_ = g.webClient(t, k2Ticket)
	// New native TCP client verifies the new TLS certificate (v2) with TLS 1.3.
	_ = g.tcpClient(t)

	// Reload 2: retire tok1 and k1.
	cfgMu.Lock()
	currentCfg.ServiceTokens = []string{tok2}
	currentCfg.Keys = ticket.KeySet{ActiveID: "k2", Keys: map[string][]byte{"k2": key2}}
	cfgMu.Unlock()
	if err := triggerReload(); err != nil {
		t.Fatalf("reload 2: %v", err)
	}
	if _, err := backend1.Health(ctx, &pb.HealthRequest{}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("retired service token still accepted: %v", err)
	}
	if h, err := backend2.Health(ctx, &pb.HealthRequest{}); err != nil || !h.GetReady() {
		t.Fatalf("backend2 after retire: %v %v", h, err)
	}

	// Reload 3 (atomic failure): reactivating retired key k1 must fail without altering TLS or tok2.
	cfgMu.Lock()
	currentCfg.ServiceTokens = []string{tok1}
	currentCfg.Keys = ticket.KeySet{ActiveID: "k1", Keys: map[string][]byte{"k1": key1, "k2": key2}}
	for _, e := range []*config.Endpoint{&currentCfg.GRPC, &currentCfg.HTTP, &currentCfg.TCP} {
		e.CertFile = cp1
		e.KeyFile = kp1
	}
	cfgMu.Unlock()
	if err := triggerReload(); err == nil {
		t.Fatal("expected reload failure when reactivating retired ticket key")
	}
	// Confirm tok2 and cert v2 are completely unaffected.
	if h, err := backend2.Health(ctx, &pb.HealthRequest{}); err != nil || !h.GetReady() {
		t.Fatalf("failed reload corrupted active credentials: %v %v", h, err)
	}
	if _, err := backend1.Health(ctx, &pb.HealthRequest{}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("failed reload applied service tokens prematurely: %v", err)
	}
	// Verify reload metrics reflect 2 successes and 1 error.
	resp, err := hc.Get("http://" + g.admin + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	body := string(bodyBytes)
	if !strings.Contains(body, `ackrelay_reloads_total{outcome="success"} 2`+"\n") ||
		!strings.Contains(body, `ackrelay_reloads_total{outcome="error"} 1`+"\n") ||
		!strings.Contains(body, "ackrelay_last_reload_success 0\n") ||
		strings.Contains(body, "ackrelay_last_reload_timestamp_seconds 0\n") {
		t.Fatalf("unexpected reload metrics in:\n%s", body)
	}
}

func TestGatewayReloadInPlaceWithoutLoadConfig(t *testing.T) {
	dir := t.TempDir()
	cp1, kp1, tls1 := generateCertFiles(t, dir, "v1", 41)
	cp2, kp2, tls2 := generateCertFiles(t, dir, "v2", 42)
	activeCert := filepath.Join(dir, "active.crt")
	activeKey := filepath.Join(dir, "active.key")
	copyFile := func(src, dst string) {
		b, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	copyFile(cp1, activeCert)
	copyFile(kp1, activeKey)

	base := devConfig(t)
	base.AdminAddr = "127.0.0.1:0"
	base.ShutdownTimeout = 8 * time.Second
	for _, e := range []*config.Endpoint{&base.GRPC, &base.HTTP, &base.TCP} {
		e.Insecure = false
		e.CertFile = activeCert
		e.KeyFile = activeKey
	}

	reloadCh := make(chan struct{}, 1)
	reloadDone := make(chan error, 1)
	opts := Options{
		Reload:   reloadCh,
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

	g := &testGateway{ctx: ctx, cancel: cancelApp, done: done, tls: tls1, token: base.ServiceToken}
	for _, p := range []*string{&g.grpc, &g.web, &g.tcp, &g.admin} {
		select {
		case *p = <-bound:
		case <-ctx.Done():
			t.Fatal("bind timeout")
		}
	}
	hc := &http.Client{Timeout: 200 * time.Millisecond}
	defer hc.CloseIdleConnections()
	for {
		r, err := hc.Get("http://" + g.admin + "/readyz")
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

	// Overwrite cert/key files in place and trigger reload with LoadConfig == nil.
	copyFile(cp2, activeCert)
	copyFile(kp2, activeKey)
	reloadCh <- struct{}{}
	select {
	case err := <-reloadDone:
		if err != nil {
			t.Fatalf("in-place TLS reload failed: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("reload timeout")
	}

	backend2, err := client.New(client.Config{Address: g.grpc, ServiceToken: base.ServiceToken, TLS: tls2})
	if err != nil {
		t.Fatal(err)
	}
	defer backend2.Close()
	g.backend = backend2
	g.tls = tls2
	if h, err := backend2.Health(ctx, &pb.HealthRequest{}); err != nil || !h.GetReady() {
		t.Fatalf("gRPC health with v2 cert: %v %v", h, err)
	}
	_ = g.webClient(t, g.mint(t, pb.Transport_TRANSPORT_WEBSOCKET, "ws-v2"))
	_ = g.tcpClient(t)
}

func TestGatewayReloadRejectsDisablingActiveTransport(t *testing.T) {
	dir := t.TempDir()
	cp, kp, tlsCfg := generateCertFiles(t, dir, "v1", 51)
	base := devConfig(t)
	base.AdminAddr = "127.0.0.1:0"
	base.ShutdownTimeout = 8 * time.Second
	for _, e := range []*config.Endpoint{&base.GRPC, &base.HTTP, &base.TCP} {
		e.Insecure = false
		e.CertFile = cp
		e.KeyFile = kp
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
	var grpcAddr, adminAddr string
	for i := 0; i < 4; i++ {
		select {
		case a := <-bound:
			if i == 0 {
				grpcAddr = a
			}
			if i == 3 {
				adminAddr = a
			}
		case <-ctx.Done():
			t.Fatal("bind timeout")
		}
	}
	hc := &http.Client{Timeout: 200 * time.Millisecond}
	defer hc.CloseIdleConnections()
	for {
		r, err := hc.Get("http://" + adminAddr + "/readyz")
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

	for _, tc := range []struct {
		name   string
		mutate func(*config.Config)
	}{
		{"disable websocket", func(c *config.Config) {
			c.WebSocketEnabled = false
			c.HTTP.CertFile = ""
			c.HTTP.KeyFile = ""
		}},
		{"disable tcp", func(c *config.Config) {
			c.TCPEnabled = false
			c.TCP.CertFile = ""
			c.TCP.KeyFile = ""
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mu.Lock()
			current = base
			tc.mutate(&current)
			mu.Unlock()
			reloadCh <- struct{}{}
			select {
			case err := <-reloadDone:
				if err == nil {
					t.Fatalf("expected error for %s", tc.name)
				}
			case <-ctx.Done():
				t.Fatal("reload timeout")
			}
		})
	}

	// Existing TLS service continues functioning after rejected reloads.
	backend, err := client.New(client.Config{Address: grpcAddr, ServiceToken: base.ServiceToken, TLS: tlsCfg})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	if h, err := backend.Health(ctx, &pb.HealthRequest{}); err != nil || !h.GetReady() {
		t.Fatalf("health after rejected reloads: %v %v", h, err)
	}
}

func TestGatewayBlockedReloadDoesNotDelayShutdown(t *testing.T) {
	base := devConfig(t)
	base.AdminAddr = "127.0.0.1:0"
	base.ShutdownTimeout = 8 * time.Second

	loadEntered := make(chan struct{})
	unblockLoad := make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(unblockLoad) }) })

	reloadCh := make(chan struct{}, 1)
	opts := Options{
		Reload: reloadCh,
		LoadConfig: func() (config.Config, error) {
			close(loadEntered)
			<-unblockLoad
			return base, nil
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bound := make(chan string, 4)
	done := make(chan error, 1)
	go func() {
		done <- runWithOptions(ctx, base, slog.New(slog.NewTextHandler(io.Discard, nil)), func(network, addr string) (net.Listener, error) {
			l, err := net.Listen(network, addr)
			if err == nil {
				bound <- l.Addr().String()
			}
			return l, err
		}, opts)
	}()
	startDeadline := time.Now().Add(5 * time.Second)
	var adminAddr string
	for i := 0; i < 4; i++ {
		select {
		case a := <-bound:
			if i == 3 {
				adminAddr = a
			}
		case <-time.After(time.Until(startDeadline)):
			t.Fatal("bind timeout")
		}
	}
	hc := &http.Client{Timeout: 200 * time.Millisecond}
	defer hc.CloseIdleConnections()
	for {
		r, err := hc.Get("http://" + adminAddr + "/readyz")
		if err == nil {
			r.Body.Close()
			if r.StatusCode == 204 {
				break
			}
		}
		if time.Now().After(startDeadline) {
			t.Fatal("readiness timeout")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Trigger reload that stalls in LoadConfig, then immediately request shutdown.
	reloadCh <- struct{}{}
	select {
	case <-loadEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("reload worker did not invoke LoadConfig")
	}
	start := time.Now()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("shutdown failed: %v", err)
		}
		if elapsed := time.Since(start); elapsed >= 3*time.Second {
			t.Fatalf("blocked reload delayed shutdown: %v", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown blocked by stalled reload")
	}
}

func TestGatewayLargeMaxIDBytesEndToEnd(t *testing.T) {
	const maxID = 256
	g := startGatewayConfigured(t, false, func(c *config.Config) {
		c.Publish.Limits.MaxIDBytes = maxID
		c.Ticket.MaxIDBytes = maxID
		c.ACK.MaxIDBytes = maxID
		c.Registry.MaxIDBytes = maxID
		c.WebSocket.Session.MaxIDBytes = maxID
		c.Native.Session.MaxIDBytes = maxID
	}, nil)

	longUser := strings.Repeat("u", 200)
	longDevice := strings.Repeat("d", 200)
	longEvent := strings.Repeat("e", 200)

	mintResp, err := g.backend.MintTicket(g.ctx, &pb.MintTicketRequest{
		UserId:    longUser,
		DeviceId:  longDevice,
		Transport: pb.Transport_TRANSPORT_WEBSOCKET,
	})
	if err != nil {
		t.Fatalf("mint with 200B IDs: %v", err)
	}
	wsConn, sid := g.webClientWithID(t, mintResp.GetTicket())
	if sid == "" {
		t.Fatal("missing session ID")
	}

	pres, err := g.backend.Presence(g.ctx, &pb.PresenceRequest{
		Target: &pb.Target{UserId: longUser, Selector: &pb.Target_DeviceId{DeviceId: longDevice}},
	})
	if err != nil || len(pres.GetSessions()) != 1 || pres.GetSessions()[0].GetUserId() != longUser {
		t.Fatalf("presence with 200B IDs: %v %v", pres, err)
	}

	req := &pb.PublishRequest{
		Event:        &pb.Event{EventId: longEvent, EventType: "large-id.test", PayloadJson: []byte(`{}`)},
		Targets:      []*pb.Target{{UserId: longUser, Selector: &pb.Target_DeviceId{DeviceId: longDevice}}},
		DeliveryMode: pb.DeliveryMode_DELIVERY_MODE_REQUIRE_ACK,
	}
	ch := g.publish(req)
	typ, raw, err := wsConn.Read(g.ctx)
	if err != nil || typ != ws.MessageText {
		t.Fatalf("read WS delivery: %v %v", typ, err)
	}
	var d struct {
		DeliveryID string `json:"delivery_id"`
		Event      struct {
			ID string `json:"id"`
		} `json:"event"`
	}
	if err := json.Unmarshal(raw, &d); err != nil || d.Event.ID != longEvent {
		t.Fatalf("decode WS delivery: %s %v", raw, err)
	}
	ackPayload, _ := json.Marshal(map[string]string{"type": "ack", "delivery_id": d.DeliveryID, "event_id": d.Event.ID})
	if err := wsConn.Write(g.ctx, ws.MessageText, ackPayload); err != nil {
		t.Fatal(err)
	}
	g.outcome(t, ch, pb.DeliveryStatus_DELIVERY_STATUS_ACKNOWLEDGED, 1)

	disc, err := g.backend.Disconnect(g.ctx, &pb.DisconnectRequest{
		Target: &pb.Target{UserId: longUser, Selector: &pb.Target_DeviceId{DeviceId: longDevice}},
	})
	if err != nil || disc.GetClosingConnections() != 1 {
		t.Fatalf("disconnect with 200B IDs: %v %v", disc, err)
	}
}
