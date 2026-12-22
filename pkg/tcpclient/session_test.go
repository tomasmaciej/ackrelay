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
		// Wait for clean EOF from client Close (TLS close_notify).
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
	// Deterministic idempotent Close even with an already-canceled context.
	canceledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	for i := 0; i < 20; i++ {
		if err := sess.Close(canceledCtx); err != nil {
			t.Fatalf("idempotent Close with canceled ctx failed: %v", err)
		}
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

func TestSessionTLSCloseSendsCloseNotifyAfterPreviousWriteDeadlineExpired(t *testing.T) {
	caFile, cert, _ := generateTestCert(t)
	serverDone := make(chan error, 1)
	addr := startMockTCPServer(t, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}, func(c net.Conn) {
		if acceptMockHandshake(t, c, "sess-close-notify") == nil {
			serverDone <- errors.New("handshake failed")
			return
		}
		var cf pb.ClientFrame
		if err := frame.ReadMessage(c, &cf, frame.DefaultMaxFrameBytes); err != nil {
			serverDone <- fmt.Errorf("read initial ack: %w", err)
			return
		}
		// Expect clean TLS EOF (close_notify) rather than unexpected EOF / reset.
		cf.Reset()
		if err := frame.ReadMessage(c, &cf, frame.DefaultMaxFrameBytes); !errors.Is(err, io.EOF) {
			serverDone <- fmt.Errorf("expected clean TLS io.EOF, got %v", err)
			return
		}
		serverDone <- nil
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sess, err := Dial(ctx, addr, "tok", WithRootCA(caFile), WithWriteTimeout(40*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Ack(ctx, "d1", "e1"); err != nil {
		t.Fatal(err)
	}
	// Let the previous WriteDeadline expire before calling Close.
	time.Sleep(80 * time.Millisecond)
	if err := sess.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("TLS close_notify check failed: %v", err)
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

func TestSessionProtocolViolationsAfterReady(t *testing.T) {
	cases := []struct {
		name  string
		frame *pb.ServerFrame
	}{
		{"second Ready frame", &pb.ServerFrame{Body: &pb.ServerFrame_Ready{Ready: &pb.Ready{ProtocolVersion: 1, SessionId: "dup"}}}},
		{"delivery missing delivery_id", &pb.ServerFrame{Body: &pb.ServerFrame_Delivery{Delivery: &pb.Delivery{Event: &pb.Event{EventId: "e", EventType: "t"}}}}},
		{"delivery missing event", &pb.ServerFrame{Body: &pb.ServerFrame_Delivery{Delivery: &pb.Delivery{DeliveryId: "d"}}}},
		{"delivery missing event_id", &pb.ServerFrame{Body: &pb.ServerFrame_Delivery{Delivery: &pb.Delivery{DeliveryId: "d", Event: &pb.Event{EventType: "t"}}}}},
		{"delivery missing event_type", &pb.ServerFrame{Body: &pb.ServerFrame_Delivery{Delivery: &pb.Delivery{DeliveryId: "d", Event: &pb.Event{EventId: "e"}}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := startMockTCPServer(t, nil, func(c net.Conn) {
				if acceptMockHandshake(t, c, "sess-proto") == nil {
					return
				}
				_ = frame.WriteMessage(c, tc.frame, frame.DefaultMaxFrameBytes)
				var cf pb.ClientFrame
				_ = frame.ReadMessage(c, &cf, frame.DefaultMaxFrameBytes)
			})
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			sess, err := Dial(ctx, addr, "tok", WithInsecure())
			if err != nil {
				t.Fatal(err)
			}
			select {
			case <-sess.Done():
			case <-time.After(2 * time.Second):
				t.Fatal("session did not terminate on protocol violation")
			}
			if !errors.Is(sess.Err(), frame.ErrProtocolViolation) {
				t.Fatalf("want ErrProtocolViolation, got %v", sess.Err())
			}
		})
	}
}

func TestSessionReadTimeoutDetectsSilentPeerAndZeroDisablesDeadline(t *testing.T) {
	t.Run("positive timeout terminates silent peer", func(t *testing.T) {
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
	})

	t.Run("zero read timeout stays alive until Close", func(t *testing.T) {
		addr := startMockTCPServer(t, nil, func(c net.Conn) {
			if acceptMockHandshake(t, c, "sess-no-read-timeout") == nil {
				return
			}
			var cf pb.ClientFrame
			_ = frame.ReadMessage(c, &cf, frame.DefaultMaxFrameBytes)
		})
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		sess, err := Dial(ctx, addr, "tok", WithInsecure(), WithReadTimeout(0))
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
		select {
		case <-sess.Done():
			t.Fatalf("session closed unexpectedly: %v", sess.Err())
		default:
		}
		if err := sess.Close(ctx); err != nil {
			t.Fatal(err)
		}
	})
}

func TestSessionAckValidationWriteQueueFullPongPriorityAndCloseDrain(t *testing.T) {
	t.Run("invalid ack inputs", func(t *testing.T) {
		var nilSess *Session
		if err := nilSess.Ack(context.Background(), "d", "e"); !errors.Is(err, ErrClosed) {
			t.Fatalf("nil session Ack: %v", err)
		}
		if err := nilSess.Close(context.Background()); err != nil {
			t.Fatalf("nil session Close: %v", err)
		}
		s := &Session{}
		if err := s.Ack(context.Background(), "", "e"); !errors.Is(err, ErrInvalidAck) {
			t.Fatalf("empty deliveryID: %v", err)
		}
		if err := s.Ack(context.Background(), "d", ""); !errors.Is(err, ErrInvalidAck) {
			t.Fatalf("empty eventID: %v", err)
		}
		if err := s.AckDelivery(context.Background(), nil); !errors.Is(err, ErrInvalidAck) {
			t.Fatalf("nil delivery: %v", err)
		}
	})

	t.Run("ErrWriteQueueFull, Pong priority, Close drain, and Close timeout", func(t *testing.T) {
		// Use a custom net.Conn wrapper whose Write blocks on demand so we can
		// deterministically fill the write queue, prioritize Pong, and test Close.
		blockWrite := make(chan struct{})
		writeEntered := make(chan struct{}, 1)
		var writtenOrder []string
		var orderMu sync.Mutex
		var blockOnce sync.Once

		clientPipe, serverPipe := net.Pipe()
		defer serverPipe.Close()

		var serverWG sync.WaitGroup
		serverWG.Add(1)
		go func() {
			defer serverWG.Done()
			if acceptMockHandshake(t, serverPipe, "sess-prio") == nil {
				return
			}
			for {
				var cf pb.ClientFrame
				if err := frame.ReadMessage(serverPipe, &cf, frame.DefaultMaxFrameBytes); err != nil {
					return
				}
				orderMu.Lock()
				if cf.GetPong() != nil {
					writtenOrder = append(writtenOrder, fmt.Sprintf("pong:%d", cf.GetPong().GetNonce()))
				} else if cf.GetAck() != nil {
					writtenOrder = append(writtenOrder, "ack:"+cf.GetAck().GetDeliveryId())
				}
				orderMu.Unlock()
			}
		}()

		var holdWrites atomic.Bool
		wrapped := &blockingWriteConn{
			Conn: clientPipe,
			onWrite: func() {
				if holdWrites.Load() {
					blockOnce.Do(func() { close(writeEntered) })
					<-blockWrite
				}
			},
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		sess, err := Dial(ctx, "pipe:0", "tok",
			WithInsecure(),
			WithMaxPendingWrites(2),
			WithDialContext(func(context.Context, string, string) (net.Conn, error) {
				return wrapped, nil
			}),
		)
		if err != nil {
			t.Fatal(err)
		}

		holdWrites.Store(true)
		ack1Done := make(chan error, 1)
		go func() { ack1Done <- sess.Ack(ctx, "a1", "e") }()
		<-writeEntered

		waitQueueLen := func(want int) {
			t.Helper()
			deadline := time.Now().Add(time.Second)
			for {
				sess.wqMu.Lock()
				qlen := sess.acks.len()
				sess.wqMu.Unlock()
				if qlen == want {
					return
				}
				if time.Now().After(deadline) {
					t.Fatalf("expected %d queued ACKs, got %d", want, qlen)
				}
				time.Sleep(time.Millisecond)
			}
		}

		// Queue two more ACKs sequentially so FIFO order (a2 then a3) is deterministic.
		ack2Done := make(chan error, 1)
		go func() { ack2Done <- sess.Ack(ctx, "a2", "e") }()
		waitQueueLen(1)

		ack3Done := make(chan error, 1)
		go func() { ack3Done <- sess.Ack(ctx, "a3", "e") }()
		waitQueueLen(2)

		// Fourth ACK must fail immediately with ErrWriteQueueFull.
		if err := sess.Ack(ctx, "a4", "e"); !errors.Is(err, ErrWriteQueueFull) {
			t.Fatalf("want ErrWriteQueueFull, got %v", err)
		}

		// Enqueue a Pong while ACKs are queued; Pong must overtake a2 and a3.
		sess.enqueuePong(77)

		// Start Close(ctx) before unblocking writes: it must drain a1, pong:77, a2, a3 cleanly.
		closeDone := make(chan error, 1)
		go func() { closeDone <- sess.Close(ctx) }()
		closingDeadline := time.Now().Add(time.Second)
		for {
			sess.wqMu.Lock()
			isClosing := sess.closing
			sess.wqMu.Unlock()
			if isClosing {
				break
			}
			if time.Now().After(closingDeadline) {
				t.Fatal("Close did not mark session closing")
			}
			time.Sleep(time.Millisecond)
		}
		close(blockWrite)

		for _, ch := range []chan error{ack1Done, ack2Done, ack3Done, closeDone} {
			if err := <-ch; err != nil {
				t.Fatalf("unexpected error during drain: %v", err)
			}
		}
		serverWG.Wait()

		orderMu.Lock()
		defer orderMu.Unlock()
		want := []string{"ack:a1", "pong:77", "ack:a2", "ack:a3"}
		if fmt.Sprint(writtenOrder) != fmt.Sprint(want) {
			t.Fatalf("write order=%v, want %v", writtenOrder, want)
		}
	})

	t.Run("Close aborts promptly when ctx expires on blocked write", func(t *testing.T) {
		clientPipe, serverPipe := net.Pipe()
		defer serverPipe.Close()

		releaseServer := make(chan struct{})
		var serverWG sync.WaitGroup
		serverWG.Add(1)
		go func() {
			defer serverWG.Done()
			if acceptMockHandshake(t, serverPipe, "sess-close-timeout") == nil {
				return
			}
			// Never read from serverPipe so client write blocks on net.Pipe().
			<-releaseServer
		}()

		var watchWrites atomic.Bool
		writeEntered := make(chan struct{})
		var enteredOnce sync.Once
		wrapped := &blockingWriteConn{
			Conn: clientPipe,
			onWrite: func() {
				if watchWrites.Load() {
					enteredOnce.Do(func() { close(writeEntered) })
				}
			},
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		sess, err := Dial(ctx, "pipe:0", "tok",
			WithInsecure(),
			WithWriteTimeout(2*time.Second),
			WithDialContext(func(context.Context, string, string) (net.Conn, error) {
				return wrapped, nil
			}),
		)
		if err != nil {
			close(releaseServer)
			t.Fatal(err)
		}
		watchWrites.Store(true)
		ackDone := make(chan error, 1)
		go func() { ackDone <- sess.Ack(ctx, "stuck", "e") }()
		<-writeEntered

		closeCtx, closeCancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer closeCancel()
		if err := sess.Close(closeCtx); !errors.Is(err, context.DeadlineExceeded) {
			close(releaseServer)
			t.Fatalf("want DeadlineExceeded on stalled Close, got %v", err)
		}
		if err := <-ackDone; !errors.Is(err, ErrClosed) {
			close(releaseServer)
			t.Fatalf("aborted Ack should wrap ErrClosed, got %v", err)
		}
		close(releaseServer)
		_ = serverPipe.Close()
		serverWG.Wait()
	})
}

type blockingWriteConn struct {
	net.Conn
	onWrite func()
}

func (c *blockingWriteConn) Write(p []byte) (int, error) {
	if c.onWrite != nil {
		c.onWrite()
	}
	return c.Conn.Write(p)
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
