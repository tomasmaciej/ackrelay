package tcpclient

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
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	frame "github.com/tomasmaciej/ackrelay/pkg/protocol/tcp"
)

func generateTestCert(t *testing.T) (string, tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "tcpclient-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	caFile := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caFile, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("append cert")
	}
	return caFile, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

func startMockTCPServer(t *testing.T, tlsCfg *tls.Config, handle func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}
	var connsMu sync.Mutex
	conns := make(map[net.Conn]struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			connsMu.Lock()
			conns[c] = struct{}{}
			connsMu.Unlock()
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer func() {
					connsMu.Lock()
					delete(conns, conn)
					connsMu.Unlock()
					_ = conn.Close()
				}()
				handle(conn)
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		connsMu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		connsMu.Unlock()
		wg.Wait()
	})
	return ln.Addr().String()
}

func acceptMockHandshake(t *testing.T, c net.Conn, sessionID string) *pb.ClientHello {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	var hello pb.ClientHello
	if err := frame.ReadMessage(c, &hello, frame.DefaultMaxFrameBytes); err != nil {
		t.Errorf("read ClientHello: %v", err)
		return nil
	}
	ready := &pb.ServerFrame{
		Body: &pb.ServerFrame_Ready{
			Ready: &pb.Ready{ProtocolVersion: frame.ProtocolVersion, SessionId: sessionID},
		},
	}
	if err := frame.WriteMessage(c, ready, frame.DefaultMaxFrameBytes); err != nil {
		t.Errorf("write Ready: %v", err)
		return nil
	}
	_ = c.SetDeadline(time.Time{})
	return &hello
}

func TestSessionTLSHandshakeDeliveryPingAckAndCleanClose(t *testing.T) {
	caFile, cert, _ := generateTestCert(t)
	serverDone := make(chan error, 1)
	addr := startMockTCPServer(t, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}, func(c net.Conn) {
		hello := acceptMockHandshake(t, c, "sess-tls-1")
		if hello == nil || hello.GetTicket() != "tok-1" {
			serverDone <- fmt.Errorf("unexpected hello: %v", hello)
			return
		}
		if tc, ok := c.(*tls.Conn); !ok || tc.ConnectionState().Version != tls.VersionTLS13 {
			serverDone <- errors.New("expected TLS 1.3")
			return
		}
		// Send Ping, expect Pong.
		if err := frame.WriteMessage(c, &pb.ServerFrame{
			Body: &pb.ServerFrame_Ping{Ping: &pb.Ping{Nonce: 4242}},
		}, frame.DefaultMaxFrameBytes); err != nil {
			serverDone <- err
			return
		}
		var cf pb.ClientFrame
		if err := frame.ReadMessage(c, &cf, frame.DefaultMaxFrameBytes); err != nil {
			serverDone <- err
			return
		}
		if cf.GetPong().GetNonce() != 4242 {
			serverDone <- fmt.Errorf("unexpected pong: %v", cf.GetPong())
			return
		}
		// Send Delivery, expect Ack.
		if err := frame.WriteMessage(c, &pb.ServerFrame{
			Body: &pb.ServerFrame_Delivery{Delivery: &pb.Delivery{
				DeliveryId:  "del-1",
				AckRequired: true,
				Event: &pb.Event{
					EventId:     "ev-1",
					EventType:   "order.created",
					PayloadJson: []byte(`{"id":1}`),
				},
			}},
		}, frame.DefaultMaxFrameBytes); err != nil {
			serverDone <- err
			return
		}
		cf.Reset()
		if err := frame.ReadMessage(c, &cf, frame.DefaultMaxFrameBytes); err != nil {
			serverDone <- err
			return
		}
		if cf.GetAck().GetDeliveryId() != "del-1" || cf.GetAck().GetEventId() != "ev-1" {
			serverDone <- fmt.Errorf("unexpected ack: %v", cf.GetAck())
			return
		}
		// Wait for clean EOF from client Close.
		cf.Reset()
		if err := frame.ReadMessage(c, &cf, frame.DefaultMaxFrameBytes); !errors.Is(err, io.EOF) {
			serverDone <- fmt.Errorf("expected io.EOF on clean close, got %v", err)
			return
		}
		serverDone <- nil
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sess, err := Dial(ctx, addr, "tok-1", WithRootCA(caFile))
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	if sess.SessionID() != "sess-tls-1" {
		t.Fatalf("sessionID=%q", sess.SessionID())
	}

	select {
	case d := <-sess.Deliveries():
		if d.GetDeliveryId() != "del-1" || d.GetEvent().GetEventId() != "ev-1" {
			t.Fatalf("unexpected delivery: %v", d)
		}
		if err := sess.AckDelivery(ctx, d); err != nil {
			t.Fatalf("AckDelivery: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for delivery")
	}

	// Best-effort delivery AckDelivery is a no-op.
	if err := sess.AckDelivery(ctx, &pb.Delivery{DeliveryId: "be-1", AckRequired: false}); err != nil {
		t.Fatalf("best-effort AckDelivery: %v", err)
	}

	if err := sess.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Idempotent second Close.
	if err := sess.Close(ctx); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if sess.Err() != nil {
		t.Fatalf("clean close recorded error: %v", sess.Err())
	}
	if err := sess.Ack(ctx, "del-2", "ev-2"); !errors.Is(err, ErrClosed) {
		t.Fatalf("Ack after Close: %v", err)
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("server assertion failed: %v", err)
	}
}

func TestSessionHandshakeFailuresAndTimeout(t *testing.T) {
	t.Run("stalled handshake times out", func(t *testing.T) {
		release := make(chan struct{})
		defer close(release)
		addr := startMockTCPServer(t, nil, func(c net.Conn) {
			<-release
		})
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err := Dial(ctx, addr, "tok", WithInsecure(), WithHandshakeTimeout(100*time.Millisecond))
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("want DeadlineExceeded, got %v", err)
		}
	})

	for _, tc := range []struct {
		name  string
		frame *pb.ServerFrame
	}{
		{"wrong protocol version", &pb.ServerFrame{Body: &pb.ServerFrame_Ready{Ready: &pb.Ready{ProtocolVersion: 2, SessionId: "s1"}}}},
		{"empty session id", &pb.ServerFrame{Body: &pb.ServerFrame_Ready{Ready: &pb.Ready{ProtocolVersion: 1, SessionId: ""}}}},
		{"ping instead of ready", &pb.ServerFrame{Body: &pb.ServerFrame_Ping{Ping: &pb.Ping{Nonce: 1}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := startMockTCPServer(t, nil, func(c net.Conn) {
				var h pb.ClientHello
				if err := frame.ReadMessage(c, &h, frame.DefaultMaxFrameBytes); err != nil {
					return
				}
				_ = frame.WriteMessage(c, tc.frame, frame.DefaultMaxFrameBytes)
			})
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, err := Dial(ctx, addr, "tok", WithInsecure())
			if !errors.Is(err, frame.ErrProtocolViolation) {
				t.Fatalf("want ErrProtocolViolation, got %v", err)
			}
		})
	}
}

func TestSessionReadTimeoutDetectsSilentPeer(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	addr := startMockTCPServer(t, nil, func(c net.Conn) {
		if acceptMockHandshake(t, c, "sess-silent") == nil {
			return
		}
		<-release
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	sess, err := Dial(ctx, addr, "tok", WithInsecure(), WithReadTimeout(80*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-sess.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("read timeout did not terminate session")
	}
	var ne net.Error
	if !errors.As(sess.Err(), &ne) || !ne.Timeout() {
		t.Fatalf("expected timeout error, got %v", sess.Err())
	}
}

func TestSessionConcurrentAckPingAndCloseUnderRace(t *testing.T) {
	const ackCount = 64
	const pingCount = 32
	var gotAcks atomic.Int32
	var gotPongs atomic.Int32

	addr := startMockTCPServer(t, nil, func(c net.Conn) {
		if acceptMockHandshake(t, c, "sess-race") == nil {
			return
		}
		// Send pings concurrently while reading client frames.
		doneReading := make(chan struct{})
		go func() {
			defer close(doneReading)
			for {
				var cf pb.ClientFrame
				if err := frame.ReadMessage(c, &cf, frame.DefaultMaxFrameBytes); err != nil {
					return
				}
				if cf.GetAck() != nil {
					gotAcks.Add(1)
				}
				if cf.GetPong() != nil {
					gotPongs.Add(1)
				}
			}
		}()
		for i := uint64(1); i <= pingCount; i++ {
			if err := frame.WriteMessage(c, &pb.ServerFrame{
				Body: &pb.ServerFrame_Ping{Ping: &pb.Ping{Nonce: i}},
			}, frame.DefaultMaxFrameBytes); err != nil {
				break
			}
		}
		<-doneReading
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sess, err := Dial(ctx, addr, "tok", WithInsecure(), WithMaxPendingWrites(256))
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for j := 0; j < ackCount/8; j++ {
				id := fmt.Sprintf("d-%d-%d", worker, j)
				_ = sess.Ack(ctx, id, "ev")
			}
		}(i)
	}
	// Concurrent Close alongside active writers.
	time.Sleep(5 * time.Millisecond)
	wg.Add(2)
	go func() { defer wg.Done(); _ = sess.Close(ctx) }()
	go func() { defer wg.Done(); _ = sess.Close(ctx) }()
	wg.Wait()

	select {
	case <-sess.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("session did not finish")
	}
}

func TestSessionAbruptDropAndBackpressureUnblockOnClose(t *testing.T) {
	t.Run("abrupt drop terminates session with EOF", func(t *testing.T) {
		addr := startMockTCPServer(t, nil, func(c net.Conn) {
			if acceptMockHandshake(t, c, "sess-drop") == nil {
				return
			}
			_ = c.Close()
		})
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		sess, err := Dial(ctx, addr, "tok", WithInsecure())
		if err != nil {
			t.Fatal(err)
		}
		select {
		case <-sess.Done():
		case <-time.After(2 * time.Second):
			t.Fatal("abrupt drop not observed")
		}
		if sess.Err() == nil {
			t.Fatal("expected non-nil error on abrupt server close")
		}
	})

	t.Run("full delivery buffer unblocks immediately on Close", func(t *testing.T) {
		sentAll := make(chan struct{})
		addr := startMockTCPServer(t, nil, func(c net.Conn) {
			if acceptMockHandshake(t, c, "sess-bp") == nil {
				return
			}
			for i := 0; i < 5; i++ {
				if err := frame.WriteMessage(c, &pb.ServerFrame{
					Body: &pb.ServerFrame_Delivery{Delivery: &pb.Delivery{
						DeliveryId: fmt.Sprintf("d-%d", i),
						Event:      &pb.Event{EventId: "e", EventType: "t"},
					}},
				}, frame.DefaultMaxFrameBytes); err != nil {
					break
				}
			}
			close(sentAll)
			var cf pb.ClientFrame
			_ = frame.ReadMessage(c, &cf, frame.DefaultMaxFrameBytes)
		})
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		sess, err := Dial(ctx, addr, "tok", WithInsecure(), WithDeliveryBuffer(1))
		if err != nil {
			t.Fatal(err)
		}
		<-sentAll
		// Do not read sess.Deliveries(); Close must still terminate promptly without deadlock.
		closeCtx, closeCancel := context.WithTimeout(context.Background(), time.Second)
		defer closeCancel()
		if err := sess.Close(closeCtx); err != nil {
			t.Fatalf("Close blocked on full delivery buffer: %v", err)
		}
	})
}

func TestSessionValidationAndOptionConflicts(t *testing.T) {
	caFile, _, _ := generateTestCert(t)
	badCA := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(badCA, []byte("not-a-pem"), 0600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		ctx    context.Context
		addr   string
		ticket string
		opts   []Option
	}{
		{"nil ctx", nil, "127.0.0.1:9000", "tok", []Option{WithInsecure()}},
		{"empty addr", context.Background(), "", "tok", []Option{WithInsecure()}},
		{"empty ticket", context.Background(), "127.0.0.1:9000", "", []Option{WithInsecure()}},
		{"nil option", context.Background(), "127.0.0.1:9000", "tok", []Option{nil}},
		{"insecure and TLS", context.Background(), "127.0.0.1:9000", "tok", []Option{WithInsecure(), WithTLSConfig(&tls.Config{})}},
		{"insecure and root CA", context.Background(), "127.0.0.1:9000", "tok", []Option{WithInsecure(), WithRootCA(caFile)}},
		{"TLS and root CA", context.Background(), "127.0.0.1:9000", "tok", []Option{WithTLSConfig(&tls.Config{}), WithRootCA(caFile)}},
		{"InsecureSkipVerify rejected", context.Background(), "127.0.0.1:9000", "tok", []Option{WithTLSConfig(&tls.Config{InsecureSkipVerify: true})}},
		{"TLS 1.2 max rejected", context.Background(), "127.0.0.1:9000", "tok", []Option{WithTLSConfig(&tls.Config{MaxVersion: tls.VersionTLS12})}},
		{"bad root CA", context.Background(), "127.0.0.1:9000", "tok", []Option{WithRootCA(badCA)}},
		{"invalid max frame bytes", context.Background(), "127.0.0.1:9000", "tok", []Option{WithInsecure(), WithMaxFrameBytes(100)}},
		{"invalid delivery buffer", context.Background(), "127.0.0.1:9000", "tok", []Option{WithInsecure(), WithDeliveryBuffer(0)}},
		{"invalid dial timeout", context.Background(), "127.0.0.1:9000", "tok", []Option{WithInsecure(), WithDialTimeout(0)}},
		{"invalid handshake timeout", context.Background(), "127.0.0.1:9000", "tok", []Option{WithInsecure(), WithHandshakeTimeout(0)}},
		{"invalid write timeout", context.Background(), "127.0.0.1:9000", "tok", []Option{WithInsecure(), WithWriteTimeout(0)}},
		{"negative read timeout", context.Background(), "127.0.0.1:9000", "tok", []Option{WithInsecure(), WithReadTimeout(-time.Second)}},
		{"nil dialer", context.Background(), "127.0.0.1:9000", "tok", []Option{WithInsecure(), WithDialContext(nil)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Dial(tc.ctx, tc.addr, tc.ticket, tc.opts...); err == nil {
				t.Fatal("expected error for invalid configuration")
			}
		})
	}
}
