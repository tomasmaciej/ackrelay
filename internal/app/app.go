package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/ack"
	"github.com/tomasmaciej/ackrelay/internal/config"
	"github.com/tomasmaciej/ackrelay/internal/delivery/connection"
	rpc "github.com/tomasmaciej/ackrelay/internal/delivery/grpc"
	tcp "github.com/tomasmaciej/ackrelay/internal/delivery/tcp"
	ws "github.com/tomasmaciej/ackrelay/internal/delivery/websocket"
	"github.com/tomasmaciej/ackrelay/internal/dispatch"
	"github.com/tomasmaciej/ackrelay/internal/domain"
	"github.com/tomasmaciej/ackrelay/internal/observability"
	"github.com/tomasmaciej/ackrelay/internal/registry"
	"github.com/tomasmaciej/ackrelay/internal/security/ticket"
	"github.com/tomasmaciej/ackrelay/internal/session"

	g "google.golang.org/grpc"
)

// Run binds every configured endpoint before announcing readiness. It drains
// publications and closes transports on cancellation or unexpected listener exit.
func Run(ctx context.Context, c config.Config, log *slog.Logger) error {
	return RunWithOptions(ctx, c, log, Options{})
}

// RunWithOptions runs the gateway with optional runtime hooks such as live reload.
func RunWithOptions(ctx context.Context, c config.Config, log *slog.Logger, opts Options) error {
	var lc net.ListenConfig
	return runWithOptions(ctx, c, log, func(network, addr string) (net.Listener, error) { return lc.Listen(ctx, network, addr) }, opts)
}

func run(ctx context.Context, c config.Config, log *slog.Logger, listen func(string, string) (net.Listener, error)) error {
	return runWithOptions(ctx, c, log, listen, Options{})
}

func runWithOptions(ctx context.Context, c config.Config, log *slog.Logger, listen func(string, string) (net.Listener, error), opts Options) (runErr error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.Validate(); err != nil {
		return err
	}
	if log == nil {
		log = slog.Default()
	}
	var drainStarted time.Time
	defer func() {
		if !drainStarted.IsZero() {
			log.Info("gateway stopped", "clean", runErr == nil, "duration", time.Since(drainStarted))
		}
	}()
	metrics := observability.New()
	budget, err := session.NewBudgetWithRingLimit(int64(c.EgressBudgetBytes), int64(c.RingBudgetBytes()))
	if err != nil {
		return err
	}
	traffic, err := connection.NewTrafficBudget(c.Traffic)
	if err != nil {
		return err
	}
	c.WebSocket.Traffic = traffic
	c.Native.Traffic = traffic
	c.WebSocket.IOObserver = metrics
	c.Native.IOObserver = metrics
	c.WebSocket.Session.Budget = budget
	c.Native.Session.Budget = budget
	c.Registry.MaxIDBytes = c.Publish.Limits.MaxIDBytes
	c.WebSocket.Session.MaxIDBytes = c.Publish.Limits.MaxIDBytes
	c.Native.Session.MaxIDBytes = c.Publish.Limits.MaxIDBytes
	tracker, err := ack.NewTracker(c.ACK)
	if err != nil {
		return err
	}
	defer tracker.Close()
	reg, err := registry.New(c.Registry, tracker, metrics)
	if err != nil {
		return err
	}
	defer reg.CloseAll()
	service, err := dispatch.NewPublishService(reg, tracker, c.Publish, metrics)
	if err != nil {
		return err
	}
	defer service.Close()
	tickets, err := ticket.NewManager(c.Ticket, c.Keys)
	if err != nil {
		return err
	}
	service.SetTicketRevoker(tickets)
	const (
		starting = iota
		serving
		notReady
	)
	var state atomic.Uint32
	health := func() domain.Health {
		return domain.Health{Ready: state.Load() == serving, ActiveConnections: uint32(reg.Stats().ActiveConnections)}
	}
	var tlsEndpoints []tlsEndpoint
	gtls, grpcCert, err := c.GRPC.TLSReloaderWithALPN("h2")
	if err != nil {
		return fmt.Errorf("gRPC TLS: %w", err)
	}
	if grpcCert != nil {
		// Always wire GetConfigForClient on TLS gRPC so client CAs can be enabled
		// or rotated on reload without restarting the listener.
		gtls.GetConfigForClient = grpcCert.GetConfigForClient
		tlsEndpoints = append(tlsEndpoints, tlsEndpoint{
			name:          "grpc",
			reloader:      grpcCert,
			allowClientCA: true,
			selectEP:      func(cfg config.Config) config.Endpoint { return cfg.GRPC },
			baseEP:        func(b reloadBaseline) endpointBaseline { return b.grpc },
		})
	}
	var rpcStats func() connection.RPCStats
	var prepareTokens func([]string) (func(), error)
	gs, err := rpc.New(rpc.Config{ServiceToken: c.ServiceToken, ServiceTokens: c.ServiceTokens, MaxRecvBytes: c.GRPCMaxRecvBytes, MaxSendBytes: c.GRPCMaxSendBytes, MaxConcurrentRPCs: c.GRPCMaxConcurrentRPCs, MaxConcurrentStreams: c.GRPCMaxConcurrentStreams, MethodLimits: c.RPCMethods, RPCMaxDuration: c.GRPCRPCMaxDuration, Connection: c.GRPCConnection, AdmissionStats: &rpcStats, PrepareTokens: &prepareTokens, TLS: gtls, Insecure: c.GRPC.Insecure}, service, tickets, health)
	if err != nil {
		return err
	}
	defer gs.Stop()
	var wh *ws.Handler
	var ts *tcp.Server
	type runner struct {
		name  string
		l     *connection.LimitedListener
		serve func() error
	}
	var runners []runner
	defer func() {
		for _, r := range runners {
			r.l.Abort()
		}
	}()
	bind := func(name, addr string, maxConnections, maxPending, rate, burst int, source connection.SourceConfig, traffic *connection.TrafficBudget, serve func(net.Listener) error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		l, e := listen("tcp", addr)
		if e != nil {
			return fmt.Errorf("%s listen: %w", name, e)
		}
		limited, e := connection.LimitListenerWithSources(l, maxConnections, maxPending, rate, burst, source, traffic)
		if e != nil {
			l.Close()
			return fmt.Errorf("%s admission: %w", name, e)
		}
		runners = append(runners, runner{name: name, l: limited, serve: func() error { return serve(limited) }})
		return nil
	}
	if err = bind("grpc", c.GRPC.Addr, c.GRPCMaxConnections, 0, 0, 0, c.GRPCSources, nil, gs.Serve); err != nil {
		return err
	}
	newHTTP := func(h http.Handler) *http.Server {
		return &http.Server{Handler: h, ReadHeaderTimeout: c.HTTPHeaderTimeout, ReadTimeout: c.HTTPHeaderTimeout, WriteTimeout: c.HTTPHeaderTimeout, IdleTimeout: c.HTTPIdleTimeout, MaxHeaderBytes: c.HTTPMaxHeaderBytes, ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn)}
	}
	var public *http.Server
	if c.WebSocketEnabled {
		wh, err = ws.New(ws.Config{
			Connection:               c.WebSocket,
			MaxMessageBytes:          c.WSMaxMessageBytes,
			MaxOutboundMessageBytes:  c.WSMaxOutboundMessageBytes,
			MaxHandshakeMessageBytes: max(c.WSMaxMessageBytes, int64(c.Ticket.MaxTokenBytes)+256),
			OriginPatterns:           c.Origins,
			DisableQueryTicket:       !c.WSAllowQueryTicket,
		}, reg, tracker, tickets)
		if err != nil {
			return err
		}
		defer wh.Close()
		mux := http.NewServeMux()
		mux.Handle("GET /ws", wh)
		public = newHTTP(mux)
		public.ConnContext = connection.WithSocket
		// This endpoint only serves upgrades; failed HTTP requests must not retain pre-session slots.
		public.SetKeepAlivesEnabled(false)
		// The public WebSocket endpoint uses HTTP/1.1 upgrade, not HTTP/2 streams.
		public.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
		defer public.Close()
		var httpCert *config.CertReloader
		public.TLSConfig, httpCert, err = c.HTTP.TLSReloader()
		if err != nil {
			return fmt.Errorf("HTTP TLS: %w", err)
		}
		if httpCert != nil {
			tlsEndpoints = append(tlsEndpoints, tlsEndpoint{
				name:     "http",
				reloader: httpCert,
				selectEP: func(cfg config.Config) config.Endpoint { return cfg.HTTP },
				baseEP:   func(b reloadBaseline) endpointBaseline { return b.http },
			})
		}
		if err = bind("websocket", c.HTTP.Addr, c.WebSocket.MaxConnections, c.WebSocket.MaxHandshakes, c.WebSocket.MaxInboundBytesPerSecond, c.WebSocket.InboundByteBurst, c.WSSources, traffic, func(l net.Listener) error {
			if c.HTTP.Insecure {
				return public.Serve(l)
			}
			return public.ServeTLS(l, "", "")
		}); err != nil {
			return err
		}
	}
	if c.TCPEnabled {
		tc, tcpCert, e := c.TCP.TLSReloader()
		if e != nil {
			return fmt.Errorf("TCP TLS: %w", e)
		}
		if tcpCert != nil {
			tlsEndpoints = append(tlsEndpoints, tlsEndpoint{
				name:     "tcp",
				reloader: tcpCert,
				selectEP: func(cfg config.Config) config.Endpoint { return cfg.TCP },
				baseEP:   func(b reloadBaseline) endpointBaseline { return b.tcp },
			})
		}
		ts, err = tcp.New(tcp.Config{Connection: c.Native, MaxFrameBytes: c.TCPMaxFrameBytes, MaxInboundFrameBytes: c.TCPMaxInboundFrameBytes, MaxHandshakeFrameBytes: uint32(c.Ticket.MaxTokenBytes + 64), TLS: tc, Insecure: c.TCP.Insecure}, reg, tracker, tickets)
		if err != nil {
			return err
		}
		defer ts.Close()
		if err = bind("tcp", c.TCP.Addr, c.Native.MaxConnections, c.Native.MaxHandshakes, c.Native.MaxInboundBytesPerSecond, c.Native.InboundByteBurst, c.TCPSources, traffic, ts.Serve); err != nil {
			return err
		}
	}
	adminMux := http.NewServeMux()
	adminMux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	adminMux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if state.Load() != serving {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	sources := observability.Sources{Registry: reg, Tracker: tracker, Dispatch: service, Egress: budget, Tickets: tickets, RPC: rpcStats, Traffic: traffic, Listeners: make(map[string]func() connection.ListenerStats)}
	if wh != nil {
		sources.WebSocket = wh.AdmissionStats
		sources.WSAuth = wh.AuthStats
	}
	if ts != nil {
		sources.TCP = ts.AdmissionStats
	}
	if c.MetricsEnabled {
		adminMux.Handle("GET /metrics", metrics.Handler(sources))
	}
	admin := newHTTP(adminMux)
	defer admin.Close()
	adminSource := connection.DefaultSourceConfig()
	adminSource.Enabled = false
	if err = bind("admin", c.AdminAddr, 32, 0, 0, 0, adminSource, nil, admin.Serve); err != nil {
		return err
	}
	for _, r := range runners {
		sources.Listeners[r.name] = r.l.Stats
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	reloader := &gatewayReloader{
		baseline:      newReloadBaseline(c),
		loadConfig:    opts.LoadConfig,
		tlsEndpoints:  tlsEndpoints,
		tickets:       tickets,
		prepareTokens: prepareTokens,
		metrics:       metrics,
		log:           log,
	}
	results := make(chan error, len(runners))
	var stopping atomic.Bool
	for _, r := range runners {
		log.Info("listener bound", "transport", r.name, "address", r.l.Addr().String())
		go func(r runner) {
			e := r.serve()
			state.Store(notReady)
			if stopping.Load() && (e == nil || errors.Is(e, net.ErrClosed) || errors.Is(e, http.ErrServerClosed) || errors.Is(e, g.ErrServerStopped)) {
				results <- nil
				return
			}
			results <- fmt.Errorf("%s listener stopped: %w", r.name, eOrStopped(e))
		}(r)
	}
	if ctx.Err() == nil && state.CompareAndSwap(starting, serving) {
		log.Info("gateway ready", "grpc_mtls", c.GRPC.ClientCAFile != "")
	}
	bgCtx, cancelBg := context.WithCancel(context.Background())
	defer cancelBg()

	// Periodically purge expired ticket replay and revocation entries so gauges
	// stay accurate even during idle periods.
	purgeInterval := min(max(c.Ticket.DefaultTTL, time.Second), time.Minute)
	purgeDone := make(chan struct{})
	go func() {
		defer close(purgeDone)
		ticker := time.NewTicker(purgeInterval)
		defer ticker.Stop()
		for {
			select {
			case <-bgCtx.Done():
				return
			case <-ticker.C:
				tickets.PurgeExpired()
			}
		}
	}()

	// Run reloads asynchronously on a dedicated coalescing worker so slow
	// filesystem I/O never delays SIGTERM handling or listener failure detection.
	var reloadDone chan struct{}
	if opts.Reload != nil {
		reloadDone = make(chan struct{})
		go func() {
			defer close(reloadDone)
			for {
				select {
				case <-bgCtx.Done():
					return
				case _, ok := <-opts.Reload:
					if !ok {
						return
					}
					if bgCtx.Err() != nil || ctx.Err() != nil {
						return
					}
					res, reloadErr := reloader.Reload(bgCtx)
					if reloadErr != nil && (bgCtx.Err() != nil || ctx.Err() != nil) {
						return
					}
					if reloadErr != nil {
						log.Error("gateway reload failed", "error", reloadErr)
					} else if opts.LoadConfig != nil {
						log.Info("gateway reloaded", "grpc_mtls", res.grpcMTLS, "service_tokens", res.serviceTokens, "active_ticket_key", res.activeTicketKey)
					} else {
						log.Info("gateway reloaded", "grpc_mtls", res.grpcMTLS)
					}
					if opts.OnReload != nil {
						opts.OnReload(reloadErr)
					}
				}
			}
		}()
	}

	var cause error
	select {
	case <-ctx.Done():
	case cause = <-results:
	}
	cancelBg()
	drainStarted = time.Now()
	stopping.Store(true)
	state.Store(notReady)
	// The cooperative budget includes stopping admission, not only waiting.
	stopCtx, cancel := context.WithDeadline(context.Background(), drainStarted.Add(c.ShutdownTimeout))
	defer cancel()
	// Force-close raw sockets before the total shutdown deadline, including
	// hijacked WebSocket connections invisible to http.Server.Shutdown.
	abortCtx, cancelAbort := context.WithDeadline(stopCtx, drainStarted.Add(c.ShutdownTimeout-min(2*time.Second, c.ShutdownTimeout/4)))
	defer cancelAbort()
	abortDone := make(chan struct{})
	stopAbort := context.AfterFunc(abortCtx, func() {
		defer close(abortDone)
		log.Warn("gateway forcing transport shutdown")
		for _, r := range runners {
			r.l.Abort()
		}
	})
	defer func() {
		if !stopAbort() {
			_ = waitDone(stopCtx, abortDone)
		}
	}()
	log.Info("gateway draining")
	service.Close()
	reg.StopAdmission()
	if wh != nil {
		wh.StopAdmission()
	}
	if ts != nil {
		ts.StopAdmission()
	}
	// Keep established sessions alive while outstanding publishes await ACKs.
	grpcDone := make(chan struct{})
	go func() { gs.GracefulStop(); close(grpcDone) }()
	drainCtx, stopDrain := context.WithDeadline(stopCtx, drainStarted.Add(publicationDrainBudget(c.ShutdownTimeout)))
	drainErr := service.Wait(drainCtx)
	stopDrain()
	// Close registry first to reject new sessions; close transport gates to abort handshakes.
	reg.CloseAll()
	if wh != nil {
		wh.Close()
	}
	if ts != nil {
		ts.Close()
	}
	tracker.Close()
	if public != nil {
		if e := public.Shutdown(stopCtx); e != nil {
			_ = public.Close()
			drainErr = errors.Join(drainErr, e)
		}
	}
	if wh != nil {
		drainErr = errors.Join(drainErr, wh.Wait(stopCtx))
	}
	if ts != nil {
		drainErr = errors.Join(drainErr, ts.Wait(stopCtx))
	}
	drainErr = errors.Join(drainErr, reg.Wait(stopCtx))
	// A forced tracker close wakes publishes still waiting for ACKs.
	drainErr = errors.Join(drainErr, service.Wait(stopCtx))
	if err := waitDone(stopCtx, grpcDone); err != nil {
		gs.Stop()
		drainErr = errors.Join(drainErr, err)
	}
	if e := admin.Shutdown(stopCtx); e != nil {
		_ = admin.Close()
		drainErr = errors.Join(drainErr, e)
	}
	drainErr = errors.Join(drainErr, waitDone(stopCtx, purgeDone))
	if reloadDone != nil {
		reloadWaitCtx, cancelReloadWait := context.WithTimeout(stopCtx, 250*time.Millisecond)
		_ = waitDone(reloadWaitCtx, reloadDone)
		cancelReloadWait()
	}
	// Join listener goroutines within the remaining shutdown budget. The first
	// result, if any, was already consumed as the shutdown cause.
	remaining := len(runners)
	if cause != nil {
		remaining--
	}
	drainErr = errors.Join(drainErr, waitListeners(stopCtx, results, remaining))
	if err := errors.Join(cause, drainErr); err != nil {
		log.Warn("gateway shutdown incomplete or listener failed", "error", err)
	}
	return errors.Join(cause, drainErr)
}
func eOrStopped(e error) error {
	if e == nil {
		return errors.New("unexpected listener exit")
	}
	return e
}
