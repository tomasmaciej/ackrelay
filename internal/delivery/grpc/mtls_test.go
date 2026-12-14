package grpc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	g "google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newTestCA(t *testing.T, cn string, serial int64) *testCA {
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
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert: cert, key: key, pool: pool}
}

func (ca *testCA) issue(t *testing.T, cn string, serial int64, server bool) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	usage := x509.ExtKeyUsageClientAuth
	var ips []net.IP
	if server {
		usage = x509.ExtKeyUsageServerAuth
		ips = []net.IP{net.ParseIP("127.0.0.1")}
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IPAddresses:           ips,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{usage},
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

func TestNewRejectsClientAuthWithoutExplicitClientCAs(t *testing.T) {
	s, _ := newTestService(t)
	for _, auth := range []tls.ClientAuthType{tls.VerifyClientCertIfGiven, tls.RequireAndVerifyClientCert} {
		cfg := DefaultConfig()
		cfg.ServiceToken = strings.Repeat("a", 32)
		cfg.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: auth}
		srv, err := New(cfg, s.app, s.tickets, s.health)
		if srv != nil {
			srv.Stop()
		}
		if err == nil {
			t.Fatalf("accepted ClientAuth=%v without explicit ClientCAs", auth)
		}
	}
}

func TestMTLSWithGetConfigForClientEnforcesClientCertAndToken(t *testing.T) {
	s, _ := newTestService(t)
	serverCA := newTestCA(t, "server-ca", 1)
	clientCA := newTestCA(t, "client-ca", 2)
	untrustedCA := newTestCA(t, "untrusted-ca", 3)

	serverCert := serverCA.issue(t, "server", 10, true)
	goodClient := clientCA.issue(t, "backend", 11, false)
	badClient := untrustedCA.issue(t, "rogue", 12, false)

	token := strings.Repeat("a", 32)
	cfg := DefaultConfig()
	cfg.ServiceToken = token
	// Intentionally omit NextProtos in GetConfigForClient to verify server.go ensures h2.
	cfg.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			return &tls.Config{
				MinVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{serverCert},
				ClientAuth:   tls.RequireAndVerifyClientCert,
				ClientCAs:    clientCA.pool,
			}, nil
		},
	}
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

	call := func(clientTLS *tls.Config, tok string) error {
		cc, err := g.NewClient(l.Addr().String(), g.WithTransportCredentials(credentials.NewTLS(clientTLS)))
		if err != nil {
			return err
		}
		defer cc.Close()
		ctx, cancel := admissionContext(t, tok)
		defer cancel()
		callCtx, stop := context.WithTimeout(ctx, 2*time.Second)
		defer stop()
		_, err = pb.NewNotificationGatewayServiceClient(cc).Health(callCtx, &pb.HealthRequest{})
		return err
	}

	// 1. Trusted client cert + valid token -> OK.
	if err := call(&tls.Config{MinVersion: tls.VersionTLS13, RootCAs: serverCA.pool, Certificates: []tls.Certificate{goodClient}}, token); err != nil {
		t.Fatalf("valid mTLS call failed: %v", err)
	}
	// 2. Trusted client cert + wrong token -> Unauthenticated.
	if err := call(&tls.Config{MinVersion: tls.VersionTLS13, RootCAs: serverCA.pool, Certificates: []tls.Certificate{goodClient}}, strings.Repeat("z", 32)); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("wrong token with valid cert: %v", err)
	}
	// 3. No client cert -> rejected at TLS layer.
	if err := call(&tls.Config{MinVersion: tls.VersionTLS13, RootCAs: serverCA.pool}, token); err == nil || status.Code(err) == codes.Unauthenticated {
		t.Fatalf("missing client cert not rejected at TLS layer: %v", err)
	}
	// 4. Untrusted client cert -> rejected at TLS layer.
	if err := call(&tls.Config{MinVersion: tls.VersionTLS13, RootCAs: serverCA.pool, Certificates: []tls.Certificate{badClient}}, token); err == nil || status.Code(err) == codes.Unauthenticated {
		t.Fatalf("untrusted client cert not rejected at TLS layer: %v", err)
	}
}
