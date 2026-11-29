package connection

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func waitListener(t *testing.T, l *LimitedListener, f func(ListenerStats) bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		s := l.Stats()
		if f(s) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal(s)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestPreSessionAdmissionAndRecovery(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultSourceConfig()
	cfg.MaxPending = 1
	l, err := LimitListenerWithSources(raw, 4, 2, 0, 0, cfg, nil)
	if err != nil {
		raw.Close()
		t.Fatal(err)
	}
	defer l.Abort()
	_ = dialForTest(t, l)
	a, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	_ = dialForTest(t, l)
	if c, err := l.accept(); err != nil || c != nil {
		t.Fatal(c, err)
	}
	if s := l.Stats(); s.Pending != 1 || s.SourcePendingRejected != 1 {
		t.Fatal(s)
	}
	MarkEstablished(tls.Server(a, &tls.Config{}))
	MarkEstablished(a)
	_ = dialForTest(t, l)
	b, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	a.Close()
	if s := l.Stats(); s.Pending != 0 || s.Active != 0 || s.PendingClosed != 1 {
		t.Fatal(s)
	}
}

func TestPreAuthHTTPAndTLSRecoverAfterTimeout(t *testing.T) {
	for _, secure := range []bool{false, true} {
		name := "HTTP"
		if secure {
			name = "TLS"
		}
		t.Run(name, func(t *testing.T) {
			ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
			cfg := DefaultSourceConfig()
			cfg.MaxPending = 1
			l, err := LimitListenerWithSources(ts.Listener, 4, 2, 0, 0, cfg, nil)
			if err != nil {
				ts.Listener.Close()
				t.Fatal(err)
			}
			ts.Listener = l
			ts.Config.ReadHeaderTimeout = 300 * time.Millisecond
			ts.Config.SetKeepAlivesEnabled(false)
			if secure {
				ts.StartTLS()
			} else {
				ts.Start()
			}
			defer ts.Close()
			defer l.Abort()
			c := dialForTest(t, l)
			if !secure {
				if _, err = c.Write([]byte("GET / HTTP/1.1\r\nHost:")); err != nil {
					t.Fatal(err)
				}
			}
			waitListener(t, l, func(s ListenerStats) bool { return s.Pending == 1 })
			extra := dialForTest(t, l)
			defer extra.Close()
			waitListener(t, l, func(s ListenerStats) bool { return s.SourcePendingRejected == 1 })
			waitListener(t, l, func(s ListenerStats) bool { return s.Pending == 0 && s.PendingClosed == 1 })
			resp, err := ts.Client().Get(ts.URL)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 204 {
				t.Fatal(resp.StatusCode)
			}
			waitListener(t, l, func(s ListenerStats) bool { return s.Active == 0 })
		})
	}
}

func TestPreAuthConnectionChurnReleasesCapacity(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultSourceConfig()
	cfg.MaxConnections = 2
	cfg.MaxPending = 1
	cfg.Burst = 1000
	l, err := LimitListenerWithSources(raw, 4, 2, 0, 0, cfg, nil)
	if err != nil {
		raw.Close()
		t.Fatal(err)
	}
	defer l.Abort()
	for round := 0; round < 4; round++ {
		first := dialForTest(t, l)
		active, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 16; i++ {
			c := dialForTest(t, l)
			v, e := l.accept()
			c.Close()
			if e != nil || v != nil {
				if v != nil {
					v.Close()
				}
				t.Fatalf("pre-auth capacity exceeded: %v", e)
			}
		}
		if s := l.Stats(); s.Active != 1 || s.Pending != 1 || s.SourcePendingRejected != uint64((round+1)*16) {
			t.Fatal(s)
		}
		first.Close()
		active.Close()
		if s := l.Stats(); s.Active != 0 || s.Pending != 0 || s.TrackedSources != 1 {
			t.Fatal(s)
		}
	}
}

func TestEstablishedTLSReadPacesUnderGlobalPressure(t *testing.T) {
	// Use the standard library's trusted test certificate, not an insecure TLS client.
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	serverTLS := fixture.TLS.Clone()
	serverTLS.MinVersion = tls.VersionTLS13
	clientTLS := fixture.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	clientTLS.MinVersion = tls.VersionTLS13
	clientTLS.ServerName = "127.0.0.1"
	fixture.Close()
	traffic, err := NewTrafficBudget(TrafficConfig{BytesRate: 80, BytesBurst: 1 << 20, ACKRate: 4, ACKBurst: 4, ControlRate: 4, ControlBurst: 4})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l, err := LimitListenerWithSources(raw, 4, 2, 0, 0, DefaultSourceConfig(), traffic)
	if err != nil {
		raw.Close()
		t.Fatal(err)
	}
	defer l.Abort()
	peer := dialForTest(t, l)
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	server := tls.Server(c, serverTLS)
	client := tls.Client(peer, clientTLS)
	until := time.Now().Add(4 * time.Second)
	if err := server.SetDeadline(until); err != nil {
		t.Fatal(err)
	}
	if err := client.SetDeadline(until); err != nil {
		t.Fatal(err)
	}
	handshake := make(chan error, 1)
	go func() { handshake <- server.Handshake() }()
	if err := client.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-handshake; err != nil {
		t.Fatal(err)
	}
	MarkEstablished(server)
	if !traffic.Allow(TrafficBytes, traffic.limits[TrafficBytes][1]) {
		t.Fatal("setup")
	}
	if _, err := client.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(server, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("TLS read %q: %v", buf, err)
	}
	stats := traffic.Snapshot()
	if stats.Paced[TrafficBytes] == 0 || stats.SourceRejected[TrafficBytes] != 0 || stats.Rejected[TrafficBytes] != 0 || l.Stats().Active != 1 {
		t.Fatal(stats, l.Stats())
	}
}
