package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
)

func writeTestCertFiles(t *testing.T, dir, prefix string, isCA bool) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	usage := x509.KeyUsageDigitalSignature
	extUsage := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	if isCA {
		usage |= x509.KeyUsageCertSign
		extUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: prefix},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:              usage,
		ExtKeyUsage:           extUsage,
		IsCA:                  isCA,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cp := filepath.Join(dir, prefix+".crt")
	kp := filepath.Join(dir, prefix+".key")
	if err := os.WriteFile(cp, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kp, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	return cp, kp
}

func TestConfigTokenProviderValidationAndNilClose(t *testing.T) {
	var nilClient *Client
	if err := nilClient.Close(); err != nil {
		t.Fatalf("nil Client.Close: %v", err)
	}
	var zeroClient Client
	if err := zeroClient.Close(); err != nil {
		t.Fatalf("zero Client.Close: %v", err)
	}

	tok := strings.Repeat("a", 32)
	dt, err := NewDynamicToken(tok)
	if err != nil {
		t.Fatal(err)
	}
	if err := (Config{Address: "localhost:50051", TokenProvider: dt.Token}).Validate(); err != nil {
		t.Fatalf("valid TokenProvider config rejected: %v", err)
	}
	if err := (Config{Address: "localhost:50051", ServiceToken: tok, TokenProvider: dt.Token}).Validate(); err == nil {
		t.Fatal("accepted conflicting ServiceToken and TokenProvider")
	}
}

func TestNewWithOptionsValidConfigurations(t *testing.T) {
	dir := t.TempDir()
	caCert, _ := writeTestCertFiles(t, dir, "ca", true)
	clientCert, clientKey := writeTestCertFiles(t, dir, "client", false)
	tok := strings.Repeat("a", 32)
	dt, err := NewDynamicToken(tok)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		opts []Option
	}{
		{"default TLS + static token", []Option{WithServiceToken(tok)}},
		{"insecure + dynamic token", []Option{WithInsecure(), WithTokenProvider(dt.Token)}},
		{"root CA + timeout + limits + dial options", []Option{
			WithTokenProvider(dt.Token),
			WithRootCA(caCert),
			WithTimeout(5 * time.Second),
			WithMessageLimits(MessageLimits{MaxRecvBytes: 2 << 20, MaxSendBytes: 1 << 20}),
			WithDialOptions(grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: time.Minute})),
		}},
		{"mTLS with custom CA", []Option{WithServiceToken(tok), WithMTLS(clientCert, clientKey, caCert)}},
		{"mTLS with system roots", []Option{WithServiceToken(tok), WithMTLS(clientCert, clientKey, "")}},
		{"custom TLS config", []Option{WithServiceToken(tok), WithTLSConfig(&tls.Config{ServerName: "gateway.internal"})}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewWithOptions("127.0.0.1:50051", tc.opts...)
			if err != nil {
				t.Fatalf("NewWithOptions failed: %v", err)
			}
			if err := c.Close(); err != nil {
				t.Fatalf("Close failed: %v", err)
			}
		})
	}
}

func TestNewWithOptionsRejectsInvalidAndConflictingOptions(t *testing.T) {
	dir := t.TempDir()
	caCert, caKey := writeTestCertFiles(t, dir, "ca", true)
	clientCert, clientKey := writeTestCertFiles(t, dir, "client", false)
	corruptCA := filepath.Join(dir, "corrupt.pem")
	if err := os.WriteFile(corruptCA, []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"), 0600); err != nil {
		t.Fatal(err)
	}
	truncatedCA := filepath.Join(dir, "truncated.pem")
	validCABytes, err := os.ReadFile(caCert)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(truncatedCA, append(validCABytes, []byte("-----BEGIN CERTIFICATE-----\nMIIB")...), 0600); err != nil {
		t.Fatal(err)
	}
	oversizedPEM := filepath.Join(dir, "oversized.pem")
	if err := os.WriteFile(oversizedPEM, make([]byte, maxTLSFileBytes+1), 0600); err != nil {
		t.Fatal(err)
	}
	tok := strings.Repeat("a", 32)
	dt, err := NewDynamicToken(tok)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		addr string
		opts []Option
	}{
		{"empty address", "", []Option{WithServiceToken(tok)}},
		{"nil option", "127.0.0.1:50051", []Option{nil}},
		{"missing token", "127.0.0.1:50051", []Option{WithInsecure()}},
		{"token and provider conflict", "127.0.0.1:50051", []Option{WithServiceToken(tok), WithTokenProvider(dt.Token)}},
		{"empty token and provider conflict", "127.0.0.1:50051", []Option{WithServiceToken(""), WithTokenProvider(dt.Token)}},
		{"provider and empty token conflict", "127.0.0.1:50051", []Option{WithTokenProvider(dt.Token), WithServiceToken("")}},
		{"nil provider", "127.0.0.1:50051", []Option{WithTokenProvider(nil)}},
		{"nil TLS config", "127.0.0.1:50051", []Option{WithServiceToken(tok), WithTLSConfig(nil)}},
		{"insecure and TLS config", "127.0.0.1:50051", []Option{WithServiceToken(tok), WithInsecure(), WithTLSConfig(&tls.Config{})}},
		{"insecure and root CA", "127.0.0.1:50051", []Option{WithServiceToken(tok), WithInsecure(), WithRootCA(caCert)}},
		{"insecure and mTLS", "127.0.0.1:50051", []Option{WithServiceToken(tok), WithInsecure(), WithMTLS(clientCert, clientKey, caCert)}},
		{"TLS config and root CA", "127.0.0.1:50051", []Option{WithServiceToken(tok), WithTLSConfig(&tls.Config{}), WithRootCA(caCert)}},
		{"TLS config and mTLS", "127.0.0.1:50051", []Option{WithServiceToken(tok), WithTLSConfig(&tls.Config{}), WithMTLS(clientCert, clientKey, caCert)}},
		{"root CA and mTLS", "127.0.0.1:50051", []Option{WithServiceToken(tok), WithRootCA(caCert), WithMTLS(clientCert, clientKey, "")}},
		{"mismatched mTLS key pair", "127.0.0.1:50051", []Option{WithServiceToken(tok), WithMTLS(clientCert, caKey, caCert)}},
		{"missing mTLS cert path", "127.0.0.1:50051", []Option{WithServiceToken(tok), WithMTLS("", clientKey, caCert)}},
		{"missing mTLS key path", "127.0.0.1:50051", []Option{WithServiceToken(tok), WithMTLS(clientCert, "", caCert)}},
		{"oversized root CA", "127.0.0.1:50051", []Option{WithServiceToken(tok), WithRootCA(oversizedPEM)}},
		{"oversized mTLS cert", "127.0.0.1:50051", []Option{WithServiceToken(tok), WithMTLS(oversizedPEM, clientKey, caCert)}},
		{"oversized mTLS key", "127.0.0.1:50051", []Option{WithServiceToken(tok), WithMTLS(clientCert, oversizedPEM, caCert)}},
		{"non-certificate PEM as root CA", "127.0.0.1:50051", []Option{WithServiceToken(tok), WithRootCA(caKey)}},
		{"corrupt root CA", "127.0.0.1:50051", []Option{WithServiceToken(tok), WithRootCA(corruptCA)}},
		{"truncated trailing root CA", "127.0.0.1:50051", []Option{WithServiceToken(tok), WithRootCA(truncatedCA)}},
		{"non-positive timeout", "127.0.0.1:50051", []Option{WithServiceToken(tok), WithTimeout(0)}},
		{"negative timeout", "127.0.0.1:50051", []Option{WithServiceToken(tok), WithTimeout(-time.Second)}},
		{"invalid message limits", "127.0.0.1:50051", []Option{WithServiceToken(tok), WithMessageLimits(MessageLimits{})}},
		{"nil dial option", "127.0.0.1:50051", []Option{WithServiceToken(tok), WithDialOptions(nil)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewWithOptions(tc.addr, tc.opts...)
			if c != nil {
				_ = c.Close()
			}
			if err == nil {
				t.Fatal("expected error for invalid option combination")
			}
		})
	}
}

func TestWithTimeoutRunsBeforeCustomDialOptionInterceptors(t *testing.T) {
	tok := strings.Repeat("a", 32)
	sawDeadline := false
	stopSentinel := errors.New("short-circuit")
	c, err := NewWithOptions(
		"127.0.0.1:50051",
		WithServiceToken(tok),
		WithInsecure(),
		WithTimeout(3*time.Second),
		WithDialOptions(grpc.WithChainUnaryInterceptor(func(ctx context.Context, _ string, _, _ any, _ *grpc.ClientConn, _ grpc.UnaryInvoker, _ ...grpc.CallOption) error {
			_, sawDeadline = ctx.Deadline()
			return stopSentinel
		})),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Health(context.Background(), &pb.HealthRequest{}); !errors.Is(err, stopSentinel) {
		t.Fatalf("unexpected err: %v", err)
	}
	if !sawDeadline {
		t.Fatal("custom unary interceptor did not observe deadline applied by WithTimeout")
	}
}

type probeHealthServer struct {
	pb.UnimplementedNotificationGatewayServiceServer
	called atomic.Bool
}

func (p *probeHealthServer) Health(context.Context, *pb.HealthRequest) (*pb.HealthResponse, error) {
	p.called.Store(true)
	return &pb.HealthResponse{Ready: true}, nil
}

func TestWithDialOptionsCannotDowngradeTLS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	probe := &probeHealthServer{}
	srv := grpc.NewServer()
	pb.RegisterNotificationGatewayServiceServer(srv, probe)
	go func() { _ = srv.Serve(ln) }()
	defer srv.Stop()

	c, err := NewWithOptions(
		ln.Addr().String(),
		WithServiceToken(strings.Repeat("a", 32)),
		WithDialOptions(grpc.WithTransportCredentials(insecure.NewCredentials())),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	// Plaintext server must NOT be accepted when TLS was not disabled via WithInsecure.
	if _, err := c.Health(ctx, &pb.HealthRequest{}); err == nil || probe.called.Load() {
		t.Fatalf("WithDialOptions downgraded TLS to plaintext: err=%v called=%t", err, probe.called.Load())
	}
}

func TestDefaultTimeoutInterceptor(t *testing.T) {
	interceptor := defaultTimeoutInterceptor(2 * time.Second)

	// Applies default timeout when caller context has no deadline.
	before := time.Now()
	err := interceptor(context.Background(), "/test", nil, nil, nil, func(ctx context.Context, _ string, _, _ any, _ *grpc.ClientConn, _ ...grpc.CallOption) error {
		dl, ok := ctx.Deadline()
		if !ok {
			t.Fatal("expected default deadline")
		}
		if rem := dl.Sub(before); rem < 1500*time.Millisecond || rem > 3*time.Second {
			t.Fatalf("unexpected default deadline delta: %v", rem)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// Preserves caller-supplied deadline without shortening or extending it.
	explicitDeadline := time.Now().Add(200 * time.Millisecond)
	parent, cancel := context.WithDeadline(context.Background(), explicitDeadline)
	defer cancel()
	err = interceptor(parent, "/test", nil, nil, nil, func(ctx context.Context, _ string, _, _ any, _ *grpc.ClientConn, _ ...grpc.CallOption) error {
		dl, ok := ctx.Deadline()
		if !ok || !dl.Equal(explicitDeadline) {
			t.Fatalf("caller deadline altered: got %v want %v", dl, explicitDeadline)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
