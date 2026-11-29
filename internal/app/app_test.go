package app

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/config"
	"github.com/tomasmaciej/ackrelay/internal/security/ticket"
)

func devConfig(t *testing.T) config.Config {
	t.Helper()
	c := config.Defaults()
	c.GRPC.Addr = "127.0.0.1:0"
	c.HTTP.Addr = "127.0.0.1:0"
	c.TCP.Addr = "127.0.0.1:0"
	c.GRPC.Insecure = true
	c.HTTP.Insecure = true
	c.TCP.Insecure = true
	c.TCPEnabled = true
	c.ServiceToken = strings.Repeat("a", 32)
	c.Keys = ticket.KeySet{ActiveID: "primary", Keys: map[string][]byte{"primary": make([]byte, 32)}}
	c.ShutdownTimeout = 3 * time.Second
	return c
}
func TestRunLifecycle(t *testing.T) {
	c := devConfig(t)
	c.AdminAddr = "127.0.0.1:0"
	bound := make(chan string, 1)
	calls := 0
	listen := func(network, addr string) (net.Listener, error) {
		l, err := net.Listen(network, addr)
		calls++
		if err == nil && calls == 4 {
			bound <- l.Addr().String()
		}
		return l, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx, c, slog.New(slog.NewTextHandler(io.Discard, nil)), listen) }()
	var adminAddr string
	select {
	case adminAddr = <-bound:
	case err := <-done:
		t.Fatalf("startup: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("bind timeout")
	}
	client := &http.Client{Timeout: 200 * time.Millisecond}
	defer client.CloseIdleConnections()
	deadline := time.Now().Add(5 * time.Second)
	for {
		select {
		case e := <-done:
			t.Fatalf("unexpected exit: %v", e)
		default:
		}
		r, e := client.Get("http://" + adminAddr + "/readyz")
		if e == nil {
			r.Body.Close()
			if r.StatusCode == 204 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("not ready")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, path := range []string{"/healthz", "/metrics"} {
		r, e := client.Get("http://" + adminAddr + path)
		if e != nil {
			t.Fatal(e)
		}
		r.Body.Close()
		if path == "/healthz" && r.StatusCode != 204 || path == "/metrics" && r.StatusCode != 200 {
			t.Fatalf("%s: %d", path, r.StatusCode)
		}
	}
	cancel()
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown timed out")
	}
}
func TestBindFailure(t *testing.T) {
	c := devConfig(t)
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	c.GRPC.Addr = l.Addr().String()
	if e := Run(context.Background(), c, slog.New(slog.NewTextHandler(io.Discard, nil))); e == nil {
		t.Fatal("expected bind failure")
	}
}

func TestRun_BindFailureClosesPreviouslyBoundListeners(t *testing.T) {
	c := devConfig(t)
	var listeners []net.Listener
	injected := errors.New("bind failed")
	listen := func(network, addr string) (net.Listener, error) {
		if len(listeners) == 2 {
			return nil, injected
		}
		l, err := net.Listen(network, addr)
		if err == nil {
			listeners = append(listeners, l)
			t.Cleanup(func() { _ = l.Close() })
		}
		return l, err
	}
	err := run(context.Background(), c, slog.New(slog.NewTextHandler(io.Discard, nil)), listen)
	if !errors.Is(err, injected) {
		t.Fatalf("got %v", err)
	}
	assertListenersClosed(t, listeners)
}

func TestRun_CancelledBeforeStartup(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := run(ctx, devConfig(t), nil, func(string, string) (net.Listener, error) { t.Fatal("unexpected bind"); return nil, nil })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

func TestRunImmediateListenerFailure(t *testing.T) {
	c := devConfig(t)
	c.AdminAddr = "127.0.0.1:0"
	boom := errors.New("listener failed after bind")
	var bound []net.Listener
	listen := func(network, addr string) (net.Listener, error) {
		l, err := net.Listen(network, addr)
		if err != nil {
			return nil, err
		}
		bound = append(bound, l)
		t.Cleanup(func() { _ = l.Close() })
		if len(bound) == 1 {
			return &immediatelyFailingListener{Listener: l, err: boom}, nil
		}
		return l, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := run(ctx, c, slog.New(slog.NewTextHandler(io.Discard, nil)), listen); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	assertListenersClosed(t, bound)
}

type immediatelyFailingListener struct {
	net.Listener
	err error
}

func (l *immediatelyFailingListener) Accept() (net.Conn, error) { return nil, l.err }

// Check the original sockets: a released port may already belong to another listener.
func assertListenersClosed(t *testing.T, listeners []net.Listener) {
	t.Helper()
	for _, l := range listeners {
		tcp, ok := l.(*net.TCPListener)
		if !ok {
			t.Fatalf("expected TCP listener, got %T", l)
		}
		if err := tcp.SetDeadline(time.Now()); !errors.Is(err, net.ErrClosed) {
			t.Errorf("listener %s not confirmed closed: SetDeadline returned %v", tcp.Addr(), err)
		}
	}
}
