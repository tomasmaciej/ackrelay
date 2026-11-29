package observability

import (
	"context"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/ack"
	"github.com/tomasmaciej/ackrelay/internal/delivery/connection"
	"github.com/tomasmaciej/ackrelay/internal/dispatch"
	"github.com/tomasmaciej/ackrelay/internal/domain"
	"github.com/tomasmaciej/ackrelay/internal/registry"
	"github.com/tomasmaciej/ackrelay/internal/session"
)

func scrape(m *Metrics, s Sources) string {
	w := httptest.NewRecorder()
	m.Handler(s).ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	return w.Body.String()
}
func expect(t *testing.T, body string, lines ...string) {
	t.Helper()
	for _, l := range lines {
		if !strings.Contains(body, l+"\n") {
			t.Errorf("missing %s", l)
		}
	}
}
func TestMetrics(t *testing.T) {
	m := New()
	m.SessionOpened(domain.TransportTCP)
	m.SessionOpened(domain.TransportTCP)
	m.SessionClosed(domain.TransportTCP, domain.CloseSlowConsumer)
	m.DeliveryCompleted(domain.DeliveryModeRequireAck, domain.DeliveryStatusAcknowledged)
	m.PublishCompleted(domain.DeliveryModeRequireAck, 5*time.Millisecond, true)
	m.PublishCompleted(domain.DeliveryModeRequireAck, 2*time.Second, false)
	expect(t, scrape(m, Sources{}), `ackrelay_active_sessions{transport="tcp"} 1`, `ackrelay_sessions_closed_total{transport="tcp",reason="slow_consumer"} 1`, `ackrelay_deliveries_total{mode="require_ack",status="acknowledged"} 1`, `ackrelay_publishes_total{mode="require_ack",policy_satisfied="true"} 1`, `ackrelay_publish_duration_seconds_bucket{mode="require_ack",le="0.005"} 1`, `ackrelay_publish_duration_seconds_bucket{mode="require_ack",le="+Inf"} 2`, `ackrelay_publish_duration_seconds_count{mode="require_ack"} 2`, `ackrelay_publish_duration_seconds_sum{mode="require_ack"} 2.005000000`)
}
func TestUnknownAndHTTP(t *testing.T) {
	m := New()
	m.SessionOpened("secret-user")
	m.SessionClosed("secret-user", "secret-reason")
	m.PublishCompleted(255, -time.Second, false)
	m.DeliveryCompleted(255, 255)
	b := scrape(m, Sources{})
	if strings.Contains(b, "secret-") {
		t.Fatal("unbounded label")
	}
	expect(t, b, `ackrelay_sessions_closed_total{transport="unknown",reason="unknown"} 1`, `ackrelay_deliveries_total{mode="unknown",status="unknown"} 1`, `ackrelay_publish_duration_seconds_sum{mode="unknown"} 0.000000000`)
	for _, method := range []string{"GET", "HEAD", "POST"} {
		w := httptest.NewRecorder()
		m.Handler(Sources{}).ServeHTTP(w, httptest.NewRequest(method, "/metrics", nil))
		if method == "POST" {
			if w.Code != 405 || w.Header().Get("Allow") != "GET, HEAD" {
				t.Fatal(w.Code)
			}
		} else if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Type"), "version=0.0.4") || (method == "HEAD" && w.Body.Len() != 0) {
			t.Fatal(method, w.Code)
		}
	}
}
func TestConcurrent(t *testing.T) {
	m := New()
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				m.SessionOpened(domain.TransportWebSocket)
				m.PublishCompleted(domain.DeliveryModeBestEffort, time.Millisecond, true)
				m.DeliveryCompleted(domain.DeliveryModeBestEffort, domain.DeliveryStatusQueued)
				m.SessionClosed(domain.TransportWebSocket, domain.CloseNormal)
			}
		}()
	}
	for i := 0; i < 20; i++ {
		scrape(m, Sources{})
	}
	wg.Wait()
	expect(t, scrape(m, Sources{}), `ackrelay_active_sessions{transport="websocket"} 0`, `ackrelay_publish_duration_seconds_count{mode="best_effort"} 2000`, `ackrelay_deliveries_total{mode="best_effort",status="queued"} 2000`)
}
func TestIntegration(t *testing.T) {
	m := New()
	a, e := ack.NewTracker(ack.DefaultConfig())
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	r, e := registry.New(registry.DefaultConfig(), a, m)
	if e != nil {
		t.Fatal(e)
	}
	p, e := dispatch.NewPublishService(r, a, dispatch.DefaultConfig(), m)
	if e != nil {
		t.Fatal(e)
	}
	s, e := session.New(domain.SessionInfo{ID: "s1", UserID: "u1", Transport: domain.TransportTCP, ConnectedAt: time.Now()}, session.DefaultConfig())
	if e != nil {
		t.Fatal(e)
	}
	if e = r.Register(s); e != nil {
		t.Fatal(e)
	}
	sources := Sources{Registry: r, Tracker: a, Dispatch: p}
	_, e = p.Publish(context.Background(), domain.PublishRequest{Event: domain.Event{ID: "e1", Type: "demo"}, Targets: []domain.Target{{UserID: "u1"}}, Mode: domain.DeliveryModeBestEffort})
	if e != nil {
		t.Fatal(e)
	}
	expect(t, scrape(m, sources), `ackrelay_registry_connections 1`, `ackrelay_registry_connections_by_phase{phase="committed"} 1`, `ackrelay_registry_users 1`, `ackrelay_registry_devices 0`, `ackrelay_ack_attempts 0`, `ackrelay_ack_pending_sessions 0`, `ackrelay_active_publishes 0`, `ackrelay_deliveries_total{mode="best_effort",status="queued"} 1`)
	r.CloseAll()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if e = r.Wait(ctx); e != nil {
		t.Fatal(e)
	}
	expect(t, scrape(m, sources), `ackrelay_registry_connections 0`, `ackrelay_active_sessions{transport="tcp"} 0`)
}

func TestOperationalPublishErrorsAndRejectedACKs(t *testing.T) {
	m := New()
	a, err := ack.NewTracker(ack.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	r, err := registry.New(registry.DefaultConfig(), a, m)
	if err != nil {
		t.Fatal(err)
	}
	defer r.CloseAll()
	p, err := dispatch.NewPublishService(r, a, dispatch.DefaultConfig(), m)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	_, err = p.Publish(context.Background(), domain.PublishRequest{Mode: domain.DeliveryModeRequireAck})
	if err == nil {
		t.Fatal("invalid publish accepted")
	}
	_, err = p.Publish(context.Background(), domain.PublishRequest{Mode: domain.DeliveryModeRequireAck, Event: domain.Event{ID: "e", Type: "demo"}, Targets: []domain.Target{{UserID: "offline"}}})
	if err != nil {
		t.Fatal(err)
	}
	if a.Ack(domain.Acknowledgement{DeliveryID: "missing", SessionID: "s", EventID: "e"}) {
		t.Fatal("unknown ACK accepted")
	}
	expect(t, scrape(m, Sources{Tracker: a}), `ackrelay_publish_errors_total{mode="require_ack"} 1`, `ackrelay_publishes_total{mode="require_ack",policy_satisfied="false"} 2`, `ackrelay_acks_rejected_total 1`)
}

func TestResourceMetrics(t *testing.T) {
	m := New()
	budget, err := session.NewBudget(256)
	if err != nil {
		t.Fatal(err)
	}
	cfg := session.DefaultConfig()
	cfg.QueueSize = 1
	cfg.Budget = budget
	s, err := session.New(domain.SessionInfo{ID: "s", UserID: "u", Transport: domain.TransportTCP}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close(domain.CloseNormal)
	if s.Enqueue(domain.Delivery{ID: "d", Event: domain.Event{ID: "e", Type: "t"}}) {
		t.Fatal("budget exceeded")
	}
	sources := Sources{Egress: budget, WebSocket: func() connection.GateStats {
		return connection.GateStats{Active: 2, Handshakes: 1, RejectedCapacity: 3, RejectedShutdown: 4}
	}, Listeners: map[string]func() connection.ListenerStats{"websocket": func() connection.ListenerStats {
		return connection.ListenerStats{Active: 2, Limit: 10, RateRejected: 5}
	}}}
	expect(t, scrape(m, sources), "ackrelay_egress_reserved_bytes 128", "ackrelay_egress_limit_bytes 256", "ackrelay_egress_rejected_total 1", `ackrelay_active_handshakes{transport="websocket"} 1`, `ackrelay_admission_rejected_total{transport="websocket",reason="capacity"} 3`, `ackrelay_listener_connection_limit{endpoint="websocket"} 10`, `ackrelay_listener_rate_rejected_total{endpoint="websocket"} 5`)
	s.Close(domain.CloseNormal)
	expect(t, scrape(m, sources), "ackrelay_egress_reserved_bytes 0")
}

func TestAdmissionMetrics(t *testing.T) {
	b, err := connection.NewTrafficBudget(connection.TrafficConfig{BytesRate: 2, BytesBurst: 3, ACKRate: 1, ACKBurst: 1, ControlRate: 1, ControlBurst: 1})
	if err != nil {
		t.Fatal(err)
	}
	if !b.Allow(connection.TrafficControl, 1) || b.Allow(connection.TrafficControl, 2) {
		t.Fatal("traffic admission")
	}
	b.RejectLocal(connection.TrafficACK)
	a, err := connection.NewRPCAdmission(2, connection.DefaultRPCLimits())
	if err != nil {
		t.Fatal(err)
	}
	a.RejectAuth(connection.RPCPublish)
	s := Sources{RPC: a.Snapshot, Traffic: b, Listeners: map[string]func() connection.ListenerStats{"websocket": func() connection.ListenerStats {
		return connection.ListenerStats{Pending: 1, PendingLimit: 2, PendingClosed: 3, SourcePendingRejected: 4, TrackedSources: 5}
	}}, WebSocket: func() connection.GateStats {
		var x connection.GateStats
		x.HandshakeResults[connection.HandshakeAuth] = 2
		return x
	}}
	expect(t, scrape(New(), s), `ackrelay_rpc_limit{method="publish"} 1`, `ackrelay_rpc_rejected_total{method="publish",reason="auth"} 1`, `ackrelay_ingress_units_total{class="control"} 1`, `ackrelay_ingress_rejected_total{class="control",scope="global"} 1`, `ackrelay_ingress_rejected_total{class="ack",scope="connection"} 1`, `ackrelay_listener_pending_closed_total{endpoint="websocket"} 3`, `ackrelay_listener_rejected_total{endpoint="websocket",reason="source_pending"} 4`, `ackrelay_listener_tracked_sources{endpoint="websocket"} 5`, `ackrelay_handshake_results_total{transport="websocket",result="auth"} 2`)
}

func TestTransportIOAndPartialErrorMetrics(t *testing.T) {
	m := New()
	m.ObserveIO(domain.TransportTCP, connection.IOWrite, 10*time.Millisecond, nil)
	m.ObserveIO(domain.TransportTCP, connection.IOPing, time.Second, context.DeadlineExceeded)
	m.PublishPartialFailure(domain.DeliveryModeRequireAck)
	expect(t, scrape(m, Sources{}), `ackrelay_transport_io_total{transport="tcp",operation="write",result="success"} 1`, `ackrelay_transport_io_total{transport="tcp",operation="ping",result="timeout"} 1`, `ackrelay_transport_io_duration_seconds_count{transport="tcp",operation="ping"} 1`, `ackrelay_transport_io_duration_seconds_sum{transport="tcp",operation="ping"} 1.000000000`, `ackrelay_publish_partial_errors_total{mode="require_ack"} 1`)
}

func TestMetricFamiliesAreContiguous(t *testing.T) {
	a, err := connection.NewRPCAdmission(4, connection.DefaultRPCLimits())
	if err != nil {
		t.Fatal(err)
	}
	b, err := connection.NewTrafficBudget(connection.DefaultTrafficConfig())
	if err != nil {
		t.Fatal(err)
	}
	gate := func() connection.GateStats { return connection.GateStats{} }
	listener := func() connection.ListenerStats { return connection.ListenerStats{} }
	sources := Sources{RPC: a.Snapshot, Traffic: b, WebSocket: gate, TCP: gate, Listeners: map[string]func() connection.ListenerStats{"websocket": listener, "tcp": listener, "grpc": listener, "admin": listener}}
	body := scrape(New(), sources)
	var family, kind string
	seen := make(map[string]bool)
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "# TYPE ") {
			fields := strings.Fields(line)
			if len(fields) != 4 {
				t.Fatal(line)
			}
			family, kind = fields[2], fields[3]
			if seen[family] {
				t.Fatal("duplicate family", family)
			}
			seen[family] = true
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		pos := strings.IndexAny(line, "{ \t")
		if pos < 0 {
			t.Fatal(line)
		}
		name := line[:pos]
		if name != family && !(kind == "histogram" && (name == family+"_bucket" || name == family+"_sum" || name == family+"_count")) {
			t.Fatalf("sample %q outside family %q", name, family)
		}
	}
}

func TestCapacityAndPreparedSessionMetricContracts(t *testing.T) {
	m := New()
	m.SessionOpened(domain.TransportTCP)
	m.SessionClosed(domain.TransportTCP, domain.CloseCapacity)
	traffic, err := connection.NewTrafficBudget(connection.DefaultTrafficConfig())
	if err != nil {
		t.Fatal(err)
	}
	body := scrape(m, Sources{Traffic: traffic})
	expect(t, body, `ackrelay_sessions_closed_total{transport="tcp",reason="capacity"} 1`, `ackrelay_ingress_paced_reads_total{class="bytes"} 0`, `ackrelay_ingress_paced_reads_total{class="preauth_bytes"} 0`)
	if !strings.Contains(body, "including prepared sessions before Ready") {
		t.Fatal("ambiguous session metric")
	}
}
