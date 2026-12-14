package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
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
	"github.com/tomasmaciej/ackrelay/pkg/client"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type mtlsCA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
	file    string
}

func makeMTLSCA(t *testing.T, dir, name string, serial int64) *mtlsCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	path := filepath.Join(dir, name+".pem")
	if err := os.WriteFile(path, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	return &mtlsCA{cert: cert, key: key, certPEM: certPEM, file: path}
}

func (ca *mtlsCA) issueClientCert(t *testing.T, cn string, serial int64) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func startMTLSGateway(t *testing.T, base config.Config, loadConfig func() (config.Config, error)) (ctx context.Context, grpcAddr string, triggerReload func() error) {
	t.Helper()
	base.AdminAddr = "127.0.0.1:0"
	base.ShutdownTimeout = 8 * time.Second
	reloadCh := make(chan struct{}, 1)
	reloadDone := make(chan error, 1)
	opts := Options{
		Reload:     reloadCh,
		LoadConfig: loadConfig,
		OnReload:   func(err error) { reloadDone <- err },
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
	var adminAddr string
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
	triggerReload = func() error {
		reloadCh <- struct{}{}
		select {
		case err := <-reloadDone:
			return err
		case <-ctx.Done():
			t.Fatal("reload timeout")
			return nil
		}
	}
	return ctx, grpcAddr, triggerReload
}

func checkGRPCHealth(ctx context.Context, addr, token string, tc *tls.Config) error {
	c, err := client.New(client.Config{Address: addr, ServiceToken: token, TLS: tc})
	if err != nil {
		return err
	}
	defer c.Close()
	callCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	h, err := c.Health(callCtx, &pb.HealthRequest{})
	if err != nil {
		return err
	}
	if !h.GetReady() {
		return status.Error(codes.Unavailable, "not ready")
	}
	return nil
}

func TestGatewayGRPCMTLSAndCARotation(t *testing.T) {
	dir := t.TempDir()
	serverCert, serverKey, serverTLS := generateCertFiles(t, dir, "server", 10)
	ca1 := makeMTLSCA(t, dir, "ca1", 100)
	ca2 := makeMTLSCA(t, dir, "ca2", 200)
	overlapFile := filepath.Join(dir, "ca-overlap.pem")
	if err := os.WriteFile(overlapFile, append(append([]byte(nil), ca1.certPEM...), ca2.certPEM...), 0600); err != nil {
		t.Fatal(err)
	}
	corruptFile := filepath.Join(dir, "ca-corrupt.pem")
	if err := os.WriteFile(corruptFile, []byte("not a certificate"), 0600); err != nil {
		t.Fatal(err)
	}

	cert1 := ca1.issueClientCert(t, "backend-1", 101)
	cert2 := ca2.issueClientCert(t, "backend-2", 201)

	base := devConfig(t)
	for _, e := range []*config.Endpoint{&base.GRPC, &base.HTTP, &base.TCP} {
		e.Insecure = false
		e.CertFile = serverCert
		e.KeyFile = serverKey
	}
	base.GRPC.ClientCAFile = ca1.file

	var mu sync.Mutex
	current := base
	ctx, grpcAddr, triggerReload := startMTLSGateway(t, base, func() (config.Config, error) {
		mu.Lock()
		defer mu.Unlock()
		return current, nil
	})

	withClientCert := func(cert *tls.Certificate) *tls.Config {
		tc := serverTLS.Clone()
		if cert != nil {
			tc.Certificates = []tls.Certificate{*cert}
		}
		return tc
	}

	// Initial state: CA1 trusted, CA2 and missing cert rejected, wrong token still rejected.
	if err := checkGRPCHealth(ctx, grpcAddr, base.ServiceToken, withClientCert(&cert1)); err != nil {
		t.Fatalf("CA1 client failed: %v", err)
	}
	if err := checkGRPCHealth(ctx, grpcAddr, strings.Repeat("z", 32), withClientCert(&cert1)); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("wrong service token with valid mTLS cert: %v", err)
	}
	if err := checkGRPCHealth(ctx, grpcAddr, base.ServiceToken, withClientCert(nil)); err == nil || status.Code(err) == codes.Unauthenticated {
		t.Fatalf("missing client cert accepted: %v", err)
	}
	if err := checkGRPCHealth(ctx, grpcAddr, base.ServiceToken, withClientCert(&cert2)); err == nil || status.Code(err) == codes.Unauthenticated {
		t.Fatalf("untrusted CA2 client accepted: %v", err)
	}

	// Reload 1: overlap bundle trusts both CA1 and CA2.
	mu.Lock()
	current.GRPC.ClientCAFile = overlapFile
	mu.Unlock()
	if err := triggerReload(); err != nil {
		t.Fatalf("overlap reload: %v", err)
	}
	if err := checkGRPCHealth(ctx, grpcAddr, base.ServiceToken, withClientCert(&cert1)); err != nil {
		t.Fatalf("CA1 during overlap: %v", err)
	}
	if err := checkGRPCHealth(ctx, grpcAddr, base.ServiceToken, withClientCert(&cert2)); err != nil {
		t.Fatalf("CA2 during overlap: %v", err)
	}

	// Reload 2: retire CA1, trust only CA2.
	mu.Lock()
	current.GRPC.ClientCAFile = ca2.file
	mu.Unlock()
	if err := triggerReload(); err != nil {
		t.Fatalf("retire CA1 reload: %v", err)
	}
	if err := checkGRPCHealth(ctx, grpcAddr, base.ServiceToken, withClientCert(&cert1)); err == nil || status.Code(err) == codes.Unauthenticated {
		t.Fatalf("retired CA1 client still accepted: %v", err)
	}
	if err := checkGRPCHealth(ctx, grpcAddr, base.ServiceToken, withClientCert(&cert2)); err != nil {
		t.Fatalf("CA2 after retire: %v", err)
	}

	// Reload 3: corrupt CA file fails atomically without breaking CA2 trust.
	mu.Lock()
	current.GRPC.ClientCAFile = corruptFile
	mu.Unlock()
	if err := triggerReload(); err == nil {
		t.Fatal("expected reload error for corrupt CA bundle")
	}
	if err := checkGRPCHealth(ctx, grpcAddr, base.ServiceToken, withClientCert(&cert2)); err != nil {
		t.Fatalf("CA2 broken after failed reload: %v", err)
	}
}

func TestGatewayGRPCMTLSCanBeEnabledLiveOnReload(t *testing.T) {
	dir := t.TempDir()
	serverCert, serverKey, serverTLS := generateCertFiles(t, dir, "server", 30)
	ca := makeMTLSCA(t, dir, "ca-live", 300)
	clientCert := ca.issueClientCert(t, "backend-live", 301)

	base := devConfig(t)
	for _, e := range []*config.Endpoint{&base.GRPC, &base.HTTP, &base.TCP} {
		e.Insecure = false
		e.CertFile = serverCert
		e.KeyFile = serverKey
	}

	var mu sync.Mutex
	current := base
	ctx, grpcAddr, triggerReload := startMTLSGateway(t, base, func() (config.Config, error) {
		mu.Lock()
		defer mu.Unlock()
		return current, nil
	})

	// Initially TLS without mTLS: client without certificate succeeds.
	if err := checkGRPCHealth(ctx, grpcAddr, base.ServiceToken, serverTLS.Clone()); err != nil {
		t.Fatalf("initial non-mTLS client failed: %v", err)
	}

	// Enable mTLS live via reload.
	mu.Lock()
	current.GRPC.ClientCAFile = ca.file
	mu.Unlock()
	if err := triggerReload(); err != nil {
		t.Fatalf("enable mTLS reload: %v", err)
	}
	if err := checkGRPCHealth(ctx, grpcAddr, base.ServiceToken, serverTLS.Clone()); err == nil || status.Code(err) == codes.Unauthenticated {
		t.Fatalf("client without cert accepted after enabling mTLS: %v", err)
	}
	mtlsClient := serverTLS.Clone()
	mtlsClient.Certificates = []tls.Certificate{clientCert}
	if err := checkGRPCHealth(ctx, grpcAddr, base.ServiceToken, mtlsClient); err != nil {
		t.Fatalf("client with cert failed after enabling mTLS: %v", err)
	}

	// Disable mTLS live via reload: client without certificate succeeds again.
	mu.Lock()
	current.GRPC.ClientCAFile = ""
	mu.Unlock()
	if err := triggerReload(); err != nil {
		t.Fatalf("disable mTLS reload: %v", err)
	}
	if err := checkGRPCHealth(ctx, grpcAddr, base.ServiceToken, serverTLS.Clone()); err != nil {
		t.Fatalf("client without cert failed after disabling mTLS: %v", err)
	}
}
