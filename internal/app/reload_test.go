package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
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
		!strings.Contains(body, `ackrelay_reloads_total{outcome="error"} 1`+"\n") {
		t.Fatalf("unexpected reload metrics in:\n%s", body)
	}
}
