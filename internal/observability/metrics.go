// Package observability exposes bounded-cardinality Prometheus text metrics.
package observability

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/ack"
	"github.com/tomasmaciej/ackrelay/internal/delivery/connection"
	"github.com/tomasmaciej/ackrelay/internal/dispatch"
	"github.com/tomasmaciej/ackrelay/internal/domain"
	"github.com/tomasmaciej/ackrelay/internal/registry"
	"github.com/tomasmaciej/ackrelay/internal/security/ticket"
	"github.com/tomasmaciej/ackrelay/internal/session"
)

var transports = [...]string{"unknown", "websocket", "tcp"}
var modes = [...]string{"unknown", "best_effort", "require_ack"}
var statuses = [...]string{"unknown", "queued", "acknowledged", "offline", "rejected", "ack_timeout", "disconnected"}
var reasons = [...]string{"unknown", "normal", "slow_consumer", "replaced", "administrative", "shutdown", "protocol_error", "transport_error", "heartbeat_timeout", "capacity"}
var bounds = [...]float64{.001, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30}

// Sources are optional live resource gauges. Configure once, before serving.
type Sources struct {
	Registry       interface{ Stats() registry.Stats }
	Tracker        interface{ Stats() ack.Stats }
	Dispatch       interface{ Stats() dispatch.Stats }
	Egress         *session.Budget
	Tickets        *ticket.Manager
	WebSocket, TCP func() connection.GateStats
	WSAuth         func() connection.WSAuthStats
	Listeners      map[string]func() connection.ListenerStats
	RPC            func() connection.RPCStats
	Traffic        *connection.TrafficBudget
}

type histogram struct {
	mu      sync.Mutex
	bins    [14]uint64
	seconds float64
}
type Metrics struct {
	opened            [3]atomic.Uint64
	closed            [3][len(reasons)]atomic.Uint64
	active            [3]atomic.Int64
	deliveries        [3][7]atomic.Uint64
	publishes         [3][2]atomic.Uint64
	publishErrors     [3]atomic.Uint64
	partialErrors     [3]atomic.Uint64
	ioDurations       [3][connection.IOOperationCount]histogram
	ioResults         [3][connection.IOOperationCount][3]atomic.Uint64
	durations         [3]histogram
	reloads           [2]atomic.Uint64
	lastReloadSuccess atomic.Uint64
	lastReloadUnix    atomic.Int64
}

var _ domain.Observer = (*Metrics)(nil)

func New() *Metrics { return &Metrics{} }
func transport(t domain.Transport) int {
	switch t {
	case domain.TransportWebSocket:
		return 1
	case domain.TransportTCP:
		return 2
	}
	return 0
}
func mode(m domain.DeliveryMode) int {
	if m == domain.DeliveryModeBestEffort {
		return 1
	}
	if m == domain.DeliveryModeRequireAck {
		return 2
	}
	return 0
}
func status(s domain.DeliveryStatus) int {
	switch s {
	case domain.DeliveryStatusQueued:
		return 1
	case domain.DeliveryStatusAcknowledged:
		return 2
	case domain.DeliveryStatusOffline:
		return 3
	case domain.DeliveryStatusRejected:
		return 4
	case domain.DeliveryStatusAckTimeout:
		return 5
	case domain.DeliveryStatusDisconnected:
		return 6
	}
	return 0
}
func reason(r domain.CloseReason) int {
	for i, v := range reasons {
		if string(r) == v {
			return i
		}
	}
	return 0
}
func (m *Metrics) SessionOpened(t domain.Transport) {
	i := transport(t)
	m.opened[i].Add(1)
	m.active[i].Add(1)
}
func (m *Metrics) SessionClosed(t domain.Transport, r domain.CloseReason) {
	i := transport(t)
	m.closed[i][reason(r)].Add(1)
	m.active[i].Add(-1)
}
func (m *Metrics) DeliveryCompleted(d domain.DeliveryMode, s domain.DeliveryStatus) {
	m.deliveries[mode(d)][status(s)].Add(1)
}

// PublishFailed counts operational errors separately; PublishCompleted still records all calls.
func (m *Metrics) PublishFailed(d domain.DeliveryMode) { m.publishErrors[mode(d)].Add(1) }

func (m *Metrics) PublishPartialFailure(d domain.DeliveryMode) { m.partialErrors[mode(d)].Add(1) }

// ReloadCompleted records the outcome and timestamp of a live credential or TLS reload.
func (m *Metrics) ReloadCompleted(ok bool) {
	m.lastReloadUnix.Store(time.Now().Unix())
	if ok {
		m.reloads[1].Add(1)
		m.lastReloadSuccess.Store(1)
		return
	}
	m.reloads[0].Add(1)
	m.lastReloadSuccess.Store(0)
}

// ObserveIO records only bounded labels, never an error string or payload.
func (m *Metrics) ObserveIO(t domain.Transport, op connection.IOOperation, elapsed time.Duration, err error) {
	if op >= connection.IOOperationCount {
		return
	}
	result := 0
	if err != nil {
		result = 1
		var ne net.Error
		if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
			result = 2
		}
	}
	i := transport(t)
	m.ioResults[i][op][result].Add(1)
	m.ioDurations[i][op].observe(elapsed)
}

func (m *Metrics) PublishCompleted(d domain.DeliveryMode, elapsed time.Duration, satisfied bool) {
	i := mode(d)
	j := 0
	if satisfied {
		j = 1
	}
	m.publishes[i][j].Add(1)
	m.durations[i].observe(elapsed)
}

func (h *histogram) observe(elapsed time.Duration) {
	if elapsed < 0 {
		elapsed = 0
	}
	b := len(bounds)
	for k, v := range bounds {
		if elapsed.Seconds() <= v {
			b = k
			break
		}
	}
	h.mu.Lock()
	h.seconds += elapsed.Seconds()
	h.bins[b]++
	h.mu.Unlock()
}
func (m *Metrics) Handler(sources Sources) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", 405)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodHead {
			return
		}
		m.write(w, sources)
	})
}
func (m *Metrics) write(w io.Writer, sources Sources) {
	p := func(f string, a ...any) { fmt.Fprintf(w, f, a...) }
	meta := func(n, t, h string) { p("# HELP ackrelay_%s %s\n# TYPE ackrelay_%s %s\n", n, h, n, t) }
	meta("sessions_opened_total", "counter", "Sessions made routable, including prepared sessions before Ready.")
	for i, t := range transports {
		p("ackrelay_sessions_opened_total{transport=%q} %d\n", t, m.opened[i].Load())
	}
	meta("sessions_closed_total", "counter", "Registered sessions closed by reason.")
	for i, t := range transports {
		for j, r := range reasons {
			p("ackrelay_sessions_closed_total{transport=%q,reason=%q} %d\n", t, r, m.closed[i][j].Load())
		}
	}
	meta("active_sessions", "gauge", "Sessions opened minus observed closures by transport.")
	for i, t := range transports {
		p("ackrelay_active_sessions{transport=%q} %d\n", t, m.active[i].Load())
	}
	meta("deliveries_total", "counter", "Recipient delivery outcomes, not individual network writes.")
	for i, d := range modes {
		for j, s := range statuses {
			p("ackrelay_deliveries_total{mode=%q,status=%q} %d\n", d, s, m.deliveries[i][j].Load())
		}
	}
	meta("publishes_total", "counter", "Completed publish calls by policy result; false includes operation errors.")
	for i, d := range modes {
		for j, s := range []string{"false", "true"} {
			p("ackrelay_publishes_total{mode=%q,policy_satisfied=%q} %d\n", d, s, m.publishes[i][j].Load())
		}
	}
	meta("publish_errors_total", "counter", "Publish calls ending with an operational error.")
	for i, d := range modes {
		p("ackrelay_publish_errors_total{mode=%q} %d\n", d, m.publishErrors[i].Load())
	}
	meta("publish_partial_errors_total", "counter", "Publish errors after at least one successful enqueue.")
	for i, d := range modes {
		p("ackrelay_publish_partial_errors_total{mode=%q} %d\n", d, m.partialErrors[i].Load())
	}
	meta("reloads_total", "counter", "Live TLS and credential reload attempts by outcome.")
	p("ackrelay_reloads_total{outcome=\"success\"} %d\n", m.reloads[1].Load())
	p("ackrelay_reloads_total{outcome=\"error\"} %d\n", m.reloads[0].Load())
	meta("last_reload_success", "gauge", "Whether the last live reload succeeded (1) or failed or has not run (0).")
	p("ackrelay_last_reload_success %d\n", m.lastReloadSuccess.Load())
	meta("last_reload_timestamp_seconds", "gauge", "Unix timestamp in seconds of the last live reload attempt, or 0 if none.")
	p("ackrelay_last_reload_timestamp_seconds %d\n", m.lastReloadUnix.Load())
	meta("transport_io_total", "counter", "Completed transport writes and heartbeat operations by outcome.")
	for i, t := range transports {
		for op := connection.IOWrite; op < connection.IOOperationCount; op++ {
			for k, result := range []string{"success", "error", "timeout"} {
				p("ackrelay_transport_io_total{transport=%q,operation=%q,result=%q} %d\n", t, op.String(), result, m.ioResults[i][op][k].Load())
			}
		}
	}
	meta("transport_io_duration_seconds", "histogram", "Elapsed transport write or heartbeat duration in seconds.")
	for i, t := range transports {
		for op := connection.IOWrite; op < connection.IOOperationCount; op++ {
			h := &m.ioDurations[i][op]
			h.mu.Lock()
			bins, seconds := h.bins, h.seconds
			h.mu.Unlock()
			var total uint64
			for j, b := range bounds {
				total += bins[j]
				p("ackrelay_transport_io_duration_seconds_bucket{transport=%q,operation=%q,le=%q} %d\n", t, op.String(), fmt.Sprint(b), total)
			}
			total += bins[len(bounds)]
			p("ackrelay_transport_io_duration_seconds_bucket{transport=%q,operation=%q,le=\"+Inf\"} %d\nackrelay_transport_io_duration_seconds_count{transport=%q,operation=%q} %d\nackrelay_transport_io_duration_seconds_sum{transport=%q,operation=%q} %.9f\n", t, op.String(), total, t, op.String(), total, t, op.String(), seconds)
		}
	}
	meta("publish_duration_seconds", "histogram", "Elapsed publish call duration in seconds.")
	for i, d := range modes {
		h := &m.durations[i]
		h.mu.Lock()
		bins, seconds := h.bins, h.seconds
		h.mu.Unlock()
		var total uint64
		for j, b := range bounds {
			total += bins[j]
			p("ackrelay_publish_duration_seconds_bucket{mode=%q,le=%q} %d\n", d, fmt.Sprint(b), total)
		}
		total += bins[len(bounds)]
		p("ackrelay_publish_duration_seconds_bucket{mode=%q,le=\"+Inf\"} %d\nackrelay_publish_duration_seconds_count{mode=%q} %d\nackrelay_publish_duration_seconds_sum{mode=%q} %.9f\n", d, total, d, total, d, seconds)
	}
	gauge := func(n, h string, v int) { meta(n, "gauge", h); p("ackrelay_%s %d\n", n, v) }
	if sources.Registry != nil {
		s := sources.Registry.Stats()
		gauge("registry_connections", "Indexed prepared and committed connections.", s.ActiveConnections)
		meta("registry_connections_by_phase", "gauge", "Registry entries by lifecycle phase, not proof of network readiness.")
		p("ackrelay_registry_connections_by_phase{phase=\"reserved\"} %d\n", s.ReservedConnections)
		p("ackrelay_registry_connections_by_phase{phase=\"prepared\"} %d\n", s.PreparedConnections)
		p("ackrelay_registry_connections_by_phase{phase=\"committed\"} %d\n", s.CommittedConnections)
		gauge("registry_users", "Indexed users.", s.Users)
		gauge("registry_devices", "Indexed devices.", s.Devices)
	}
	if sources.Tracker != nil {
		s := sources.Tracker.Stats()
		gauge("ack_attempts", "Active ACK attempts.", s.ActiveAttempts)
		gauge("ack_pending_sessions", "Reserved ACK session slots.", s.PendingSessions)
		meta("acks_rejected_total", "counter", "ACKs rejected by the tracker, including late ACKs.")
		p("ackrelay_acks_rejected_total %d\n", s.RejectedACKs)
		meta("acks_accepted_total", "counter", "Unique eligible ACK observations, including provisional ACKs.")
		p("ackrelay_acks_accepted_total %d\n", s.AcceptedACKs)
		meta("acks_duplicate_total", "counter", "Duplicate eligible ACK observations.")
		p("ackrelay_acks_duplicate_total %d\n", s.DuplicateACKs)
		meta("acks_rejected_by_reason_total", "counter", "Tracker ACK rejections by bounded reason.")
		for i, n := range s.RejectionReasons {
			p("ackrelay_acks_rejected_by_reason_total{reason=%q} %d\n", ack.ACKRejection(i).String(), n)
		}
	}
	if sources.Egress != nil {
		s := sources.Egress.Stats()
		meta("egress_reserved_bytes", "gauge", "Reserved logical egress bytes including in-flight deliveries.")
		p("ackrelay_egress_reserved_bytes %d\n", s.UsedBytes)
		meta("egress_limit_bytes", "gauge", "Configured egress reservation limit.")
		p("ackrelay_egress_limit_bytes %d\n", s.LimitBytes)
		meta("egress_pool_reserved_bytes", "gauge", "Reserved bytes per independent egress pool.")
		p("ackrelay_egress_pool_reserved_bytes{pool=\"ring\"} %d\n", s.RingUsedBytes)
		p("ackrelay_egress_pool_reserved_bytes{pool=\"delivery\"} %d\n", s.DeliveryUsedBytes)
		meta("egress_pool_limit_bytes", "gauge", "Configured byte limit per independent egress pool.")
		p("ackrelay_egress_pool_limit_bytes{pool=\"ring\"} %d\n", s.RingLimitBytes)
		p("ackrelay_egress_pool_limit_bytes{pool=\"delivery\"} %d\n", s.DeliveryLimitBytes)
		meta("egress_rejected_total", "counter", "Egress reservations rejected at global capacity.")
		p("ackrelay_egress_rejected_total %d\n", s.Rejected)
		meta("egress_queued_messages", "gauge", "Queued deliveries.")
		p("ackrelay_egress_queued_messages %d\n", s.QueuedMessages)
		meta("egress_queued_bytes", "gauge", "Queued logical delivery bytes, excluding in-flight messages.")
		p("ackrelay_egress_queued_bytes %d\n", s.QueuedBytes)
		meta("egress_in_flight_messages", "gauge", "Deliveries currently held by writers.")
		p("ackrelay_egress_in_flight_messages %d\n", s.InFlight)
	}
	if sources.Tickets != nil {
		s := sources.Tickets.Stats()
		gauge("ticket_replay_entries", "Retained consumed ticket nonces (purged lazily).", s.Consumed)
		gauge("ticket_revocation_entries", "Retained active ticket revocation watermarks (purged lazily).", s.Revocations)
		gauge("ticket_retired_keys", "Retired signing key IDs.", s.Retired)
		meta("ticket_verified_total", "counter", "Successful ticket verifications.")
		p("ackrelay_ticket_verified_total %d\n", s.Verified)
		meta("ticket_rejected_total", "counter", "Failed ticket checks or verifications by reason.")
		for _, v := range []struct {
			name string
			n    uint64
		}{{"invalid", s.RejectedInvalid}, {"expired", s.RejectedExpired}, {"replay", s.RejectedReplay}, {"revoked", s.RejectedRevoked}, {"capacity", s.RejectedCapacity}} {
			p("ackrelay_ticket_rejected_total{reason=%q} %d\n", v.name, v.n)
		}
	}
	// Snapshot once per source and keep each metric family contiguous in text exposition.
	if sources.WebSocket != nil || sources.TCP != nil {
		type entry struct {
			name  string
			stats connection.GateStats
		}
		var entries []entry
		for _, x := range []struct {
			name     string
			snapshot func() connection.GateStats
		}{{"websocket", sources.WebSocket}, {"tcp", sources.TCP}} {
			if x.snapshot != nil {
				entries = append(entries, entry{x.name, x.snapshot()})
			}
		}
		meta("admitted_connections", "gauge", "Admitted sessions and handshakes.")
		for _, x := range entries {
			p("ackrelay_admitted_connections{transport=%q} %d\n", x.name, x.stats.Active)
		}
		meta("active_handshakes", "gauge", "In-progress client handshakes.")
		for _, x := range entries {
			p("ackrelay_active_handshakes{transport=%q} %d\n", x.name, x.stats.Handshakes)
		}
		meta("admission_rejected_total", "counter", "Rejected admissions by reason.")
		for _, x := range entries {
			p("ackrelay_admission_rejected_total{transport=%q,reason=\"capacity\"} %d\n", x.name, x.stats.RejectedCapacity)
			p("ackrelay_admission_rejected_total{transport=%q,reason=\"shutdown\"} %d\n", x.name, x.stats.RejectedShutdown)
		}
		meta("handshake_results_total", "counter", "Admitted handshakes by final stage or readiness.")
		for _, x := range entries {
			for i, n := range x.stats.HandshakeResults {
				p("ackrelay_handshake_results_total{transport=%q,result=%q} %d\n", x.name, connection.HandshakeResult(i).String(), n)
			}
		}
	}
	if sources.WSAuth != nil {
		s := sources.WSAuth()
		meta("ws_auth_total", "counter", "Authenticated WebSocket handshakes by credential delivery method.")
		p("ackrelay_ws_auth_total{method=\"query\"} %d\n", s.Query)
		p("ackrelay_ws_auth_total{method=\"hello\"} %d\n", s.Hello)
	}
	if len(sources.Listeners) > 0 {
		type entry struct {
			name  string
			stats connection.ListenerStats
		}
		var entries []entry
		for _, name := range []string{"grpc", "websocket", "tcp", "admin"} {
			if f := sources.Listeners[name]; f != nil {
				entries = append(entries, entry{name, f()})
			}
		}
		for _, family := range []struct {
			name, kind, help string
			value            func(connection.ListenerStats) uint64
		}{
			{"listener_connections", "gauge", "Accepted sockets including pre-authentication connections.", func(s connection.ListenerStats) uint64 { return uint64(s.Active) }},
			{"listener_connection_limit", "gauge", "Accepted socket limit.", func(s connection.ListenerStats) uint64 { return uint64(s.Limit) }},
			{"listener_rate_rejected_total", "counter", "Sockets closed by inbound byte rate limiter.", func(s connection.ListenerStats) uint64 { return s.RateRejected }},
			{"listener_accepted_total", "counter", "Sockets admitted before protocol handshakes.", func(s connection.ListenerStats) uint64 { return s.Accepted }},
			{"listener_pending", "gauge", "Sockets awaiting session establishment.", func(s connection.ListenerStats) uint64 { return uint64(s.Pending) }},
			{"listener_pending_closed_total", "counter", "Admitted sockets closed before session establishment.", func(s connection.ListenerStats) uint64 { return s.PendingClosed }},
			{"listener_pending_limit", "gauge", "Pre-session socket limit; zero if not applied.", func(s connection.ListenerStats) uint64 { return uint64(s.PendingLimit) }},
			{"listener_tracked_sources", "gauge", "Bounded direct peer source entries.", func(s connection.ListenerStats) uint64 { return uint64(s.TrackedSources) }},
		} {
			meta(family.name, family.kind, family.help)
			for _, x := range entries {
				p("ackrelay_%s{endpoint=%q} %d\n", family.name, x.name, family.value(x.stats))
			}
		}
		meta("listener_rejected_total", "counter", "Sockets rejected before TLS or HTTP parsing.")
		for _, x := range entries {
			s := x.stats
			for _, r := range []struct {
				name string
				n    uint64
			}{{"pending", s.PendingRejected}, {"source_pending", s.SourcePendingRejected}, {"source_capacity", s.SourceCapacityRejected}, {"source_rate", s.SourceRateRejected}, {"source_table", s.SourceTableRejected}, {"source_invalid", s.SourceInvalidRejected}} {
				p("ackrelay_listener_rejected_total{endpoint=%q,reason=%q} %d\n", x.name, r.name, r.n)
			}
		}
	}
	if sources.RPC != nil {
		s := sources.RPC()
		meta("rpc_active", "gauge", "Admitted RPCs before body decoding through completion.")
		p("ackrelay_rpc_active{method=\"all\"} %d\n", s.Active)
		for i, v := range s.Methods {
			p("ackrelay_rpc_active{method=%q} %d\n", connection.RPCMethod(i).String(), v.Active)
		}
		meta("rpc_limit", "gauge", "Effective RPC admission limits.")
		p("ackrelay_rpc_limit{method=\"all\"} %d\n", s.Limit)
		for i, v := range s.Methods {
			p("ackrelay_rpc_limit{method=%q} %d\n", connection.RPCMethod(i).String(), v.Limit)
		}
		meta("rpc_admin_reserved_slots", "gauge", "RPC slots reserved for Health and Disconnect.")
		p("ackrelay_rpc_admin_reserved_slots %d\n", s.AdminReserve)
		meta("rpc_accepted_total", "counter", "Admitted authenticated RPCs.")
		for i, v := range s.Methods {
			p("ackrelay_rpc_accepted_total{method=%q} %d\n", connection.RPCMethod(i).String(), v.Accepted)
		}
		meta("rpc_rejected_total", "counter", "RPCs rejected before body processing.")
		for i, v := range s.Methods {
			m := connection.RPCMethod(i).String()
			p("ackrelay_rpc_rejected_total{method=%q,reason=\"auth\"} %d\n", m, v.AuthRejected)
			p("ackrelay_rpc_rejected_total{method=%q,reason=\"capacity\"} %d\n", m, v.CapacityRejected)
			p("ackrelay_rpc_rejected_total{method=%q,reason=\"unknown\"} %d\n", m, v.UnknownRejected)
		}
		meta("rpc_completed_total", "counter", "Admitted RPC processing completed by outcome; not proof of peer receipt.")
		for i, v := range s.Methods {
			m := connection.RPCMethod(i).String()
			p("ackrelay_rpc_completed_total{method=%q,outcome=\"success\"} %d\n", m, v.Completed-v.Failed)
			p("ackrelay_rpc_completed_total{method=%q,outcome=\"error\"} %d\n", m, v.Failed)
		}
		meta("rpc_cancelled_before_start_total", "counter", "Admitted streams cancelled before processing.")
		for i, v := range s.Methods {
			p("ackrelay_rpc_cancelled_before_start_total{method=%q} %d\n", connection.RPCMethod(i).String(), v.CancelledBeforeStart)
		}
	}
	if sources.Traffic != nil {
		s := sources.Traffic.Snapshot()
		meta("ingress_units_total", "counter", "Accounted raw bytes or reserved ACK/unsolicited control work by class.")
		for i, n := range s.Allowed {
			p("ackrelay_ingress_units_total{class=%q} %d\n", connection.TrafficClass(i).String(), n)
		}
		meta("ingress_paced_reads_total", "counter", "Raw reads paced while waiting for available traffic capacity.")
		for i, n := range s.Paced {
			if i == int(connection.TrafficBytes) || i == int(connection.TrafficPreAuthBytes) {
				p("ackrelay_ingress_paced_reads_total{class=%q} %d\n", connection.TrafficClass(i).String(), n)
			}
		}
		meta("ingress_rejected_total", "counter", "Ingress rate limit rejections by class and scope.")
		for i, n := range s.Rejected {
			class := connection.TrafficClass(i).String()
			p("ackrelay_ingress_rejected_total{class=%q,scope=\"global\"} %d\n", class, n)
			p("ackrelay_ingress_rejected_total{class=%q,scope=\"connection\"} %d\n", class, s.LocalRejected[i])
			p("ackrelay_ingress_rejected_total{class=%q,scope=\"source\"} %d\n", class, s.SourceRejected[i])
		}
	}
	if sources.Dispatch != nil {
		s := sources.Dispatch.Stats()
		gauge("active_publishes", "In-flight admitted publications.", s.ActivePublishes)
	}
}
