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

const (
	stateStarting uint32 = iota
	stateServing
	stateNotReady
)

type listenerRunner struct {
	name  string
	l     *connection.LimitedListener
	serve func() error
}

type gateway struct {
	cfg    config.Config
	log    *slog.Logger
	listen func(string, string) (net.Listener, error)
	opts   Options

	metrics *observability.Metrics
	budget  *session.Budget
	traffic *connection.TrafficBudget
	tracker *ack.Tracker
	reg     *registry.Registry
	service *dispatch.PublishService
	tickets *ticket.Manager

	gs           *rpc.Server
	wh           *ws.Handler
	public       *http.Server
	ts           *tcp.Server
	admin        *http.Server
	tlsEndpoints []tlsEndpoint
	runners      []listenerRunner

	state        atomic.Uint32
	stopping     atomic.Bool
	drainStarted time.Time
}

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
	gw := &gateway{
		cfg:    c,
		log:    log,
		listen: listen,
		opts:   opts,
	}
	defer func() {
		if !gw.drainStarted.IsZero() {
			gw.log.Info("gateway stopped", "clean", runErr == nil, "duration", time.Since(gw.drainStarted))
		}
	}()
	defer gw.cleanup()

	if err := gw.initCore(); err != nil {
		return err
	}
	if err := gw.bindTransports(ctx); err != nil {
		return err
	}
	if err := gw.bindAdmin(ctx); err != nil {
		return err
	}
	return gw.serve(ctx)
}

func (gw *gateway) initCore() error {
	c := &gw.cfg
	gw.metrics = observability.New()
	var err error
	gw.budget, err = session.NewBudgetWithRingLimit(int64(c.EgressBudgetBytes), int64(c.RingBudgetBytes()))
	if err != nil {
		return err
	}
	gw.traffic, err = connection.NewTrafficBudget(c.Traffic)
	if err != nil {
		return err
	}
	c.WebSocket.Traffic = gw.traffic
	c.Native.Traffic = gw.traffic
	c.WebSocket.IOObserver = gw.metrics
	c.Native.IOObserver = gw.metrics
	c.WebSocket.Session.Budget = gw.budget
	c.Native.Session.Budget = gw.budget
	c.Registry.MaxIDBytes = c.Publish.Limits.MaxIDBytes
	c.WebSocket.Session.MaxIDBytes = c.Publish.Limits.MaxIDBytes
	c.Native.Session.MaxIDBytes = c.Publish.Limits.MaxIDBytes

	gw.tracker, err = ack.NewTracker(c.ACK)
	if err != nil {
		return err
	}
	gw.reg, err = registry.New(c.Registry, gw.tracker, gw.metrics)
	if err != nil {
		return err
	}
	gw.service, err = dispatch.NewPublishService(gw.reg, gw.tracker, c.Publish, gw.metrics)
	if err != nil {
		return err
	}
	gw.tickets, err = ticket.NewManager(c.Ticket, c.Keys)
	if err != nil {
		return err
	}
	gw.service.SetTicketRevoker(gw.tickets)
	return nil
}

func (gw *gateway) health() domain.Health {
	return domain.Health{
		Ready:             gw.state.Load() == stateServing,
		ActiveConnections: uint32(gw.reg.Stats().ActiveConnections),
	}
}

func (gw *gateway) newHTTPServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: gw.cfg.HTTPHeaderTimeout,
		ReadTimeout:       gw.cfg.HTTPHeaderTimeout,
		WriteTimeout:      gw.cfg.HTTPHeaderTimeout,
		IdleTimeout:       gw.cfg.HTTPIdleTimeout,
		MaxHeaderBytes:    gw.cfg.HTTPMaxHeaderBytes,
		ErrorLog:          slog.NewLogLogger(gw.log.Handler(), slog.LevelWarn),
	}
}

func (gw *gateway) bind(
	ctx context.Context,
	name, addr string,
	maxConnections, maxPending, rate, burst int,
	source connection.SourceConfig,
	traffic *connection.TrafficBudget,
	serve func(net.Listener) error,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	l, err := gw.listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("%s listen: %w", name, err)
	}
	limited, err := connection.LimitListenerWithSources(l, maxConnections, maxPending, rate, burst, source, traffic)
	if err != nil {
		l.Close()
		return fmt.Errorf("%s admission: %w", name, err)
	}
	gw.runners = append(gw.runners, listenerRunner{
		name:  name,
		l:     limited,
		serve: func() error { return serve(limited) },
	})
	return nil
}

func (gw *gateway) bindTransports(ctx context.Context) error {
	c := gw.cfg
	gtls, grpcCert, err := c.GRPC.TLSReloaderWithALPN("h2")
	if err != nil {
		return fmt.Errorf("gRPC TLS: %w", err)
	}
	if grpcCert != nil {
		// Always wire GetConfigForClient on TLS gRPC so client CAs can be enabled
		// or rotated on reload without restarting the listener.
		gtls.GetConfigForClient = grpcCert.GetConfigForClient
		gw.tlsEndpoints = append(gw.tlsEndpoints, tlsEndpoint{
			name:          "grpc",
			reloader:      grpcCert,
			allowClientCA: true,
			selectEP:      func(cfg config.Config) config.Endpoint { return cfg.GRPC },
			baseEP:        func(b reloadBaseline) endpointBaseline { return b.grpc },
		})
	}
	gw.gs, err = rpc.New(rpc.Config{
		ServiceToken:         c.ServiceToken,
		ServiceTokens:        c.ServiceTokens,
		MaxRecvBytes:         c.GRPCMaxRecvBytes,
		MaxSendBytes:         c.GRPCMaxSendBytes,
		MaxConcurrentRPCs:    c.GRPCMaxConcurrentRPCs,
		MaxConcurrentStreams: c.GRPCMaxConcurrentStreams,
		MethodLimits:         c.RPCMethods,
		RPCMaxDuration:       c.GRPCRPCMaxDuration,
		Connection:           c.GRPCConnection,
		TLS:                  gtls,
		Insecure:             c.GRPC.Insecure,
	}, gw.service, gw.tickets, gw.health)
	if err != nil {
		return err
	}
	if err := gw.bind(ctx, "grpc", c.GRPC.Addr, c.GRPCMaxConnections, 0, 0, 0, c.GRPCSources, nil, gw.gs.Serve); err != nil {
		return err
	}

	if c.WebSocketEnabled {
		gw.wh, err = ws.New(ws.Config{
			Connection:               c.WebSocket,
			MaxMessageBytes:          c.WSMaxMessageBytes,
			MaxOutboundMessageBytes:  c.WSMaxOutboundMessageBytes,
			MaxHandshakeMessageBytes: max(c.WSMaxMessageBytes, int64(c.Ticket.MaxTokenBytes)+256),
			OriginPatterns:           c.Origins,
			DisableQueryTicket:       !c.WSAllowQueryTicket,
		}, gw.reg, gw.tracker, gw.tickets)
		if err != nil {
			return err
		}
		mux := http.NewServeMux()
		mux.Handle("GET /ws", gw.wh)
		gw.public = gw.newHTTPServer(mux)
		gw.public.ConnContext = connection.WithSocket
		// This endpoint only serves upgrades; failed HTTP requests must not retain pre-session slots.
		gw.public.SetKeepAlivesEnabled(false)
		// The public WebSocket endpoint uses HTTP/1.1 upgrade, not HTTP/2 streams.
		gw.public.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
		var httpCert *config.CertReloader
		gw.public.TLSConfig, httpCert, err = c.HTTP.TLSReloader()
		if err != nil {
			return fmt.Errorf("HTTP TLS: %w", err)
		}
		if httpCert != nil {
			gw.tlsEndpoints = append(gw.tlsEndpoints, tlsEndpoint{
				name:     "http",
				reloader: httpCert,
				selectEP: func(cfg config.Config) config.Endpoint { return cfg.HTTP },
				baseEP:   func(b reloadBaseline) endpointBaseline { return b.http },
			})
		}
		if err := gw.bind(ctx, "websocket", c.HTTP.Addr, c.WebSocket.MaxConnections, c.WebSocket.MaxHandshakes, c.WebSocket.MaxInboundBytesPerSecond, c.WebSocket.InboundByteBurst, c.WSSources, gw.traffic, func(l net.Listener) error {
			if c.HTTP.Insecure {
				return gw.public.Serve(l)
			}
			return gw.public.ServeTLS(l, "", "")
		}); err != nil {
			return err
		}
	}

	if c.TCPEnabled {
		tc, tcpCert, err := c.TCP.TLSReloader()
		if err != nil {
			return fmt.Errorf("TCP TLS: %w", err)
		}
		if tcpCert != nil {
			gw.tlsEndpoints = append(gw.tlsEndpoints, tlsEndpoint{
				name:     "tcp",
				reloader: tcpCert,
				selectEP: func(cfg config.Config) config.Endpoint { return cfg.TCP },
				baseEP:   func(b reloadBaseline) endpointBaseline { return b.tcp },
			})
		}
		gw.ts, err = tcp.New(tcp.Config{
			Connection:             c.Native,
			MaxFrameBytes:          c.TCPMaxFrameBytes,
			MaxInboundFrameBytes:   c.TCPMaxInboundFrameBytes,
			MaxHandshakeFrameBytes: uint32(c.Ticket.MaxTokenBytes + 64),
			TLS:                    tc,
			Insecure:               c.TCP.Insecure,
		}, gw.reg, gw.tracker, gw.tickets)
		if err != nil {
			return err
		}
		if err := gw.bind(ctx, "tcp", c.TCP.Addr, c.Native.MaxConnections, c.Native.MaxHandshakes, c.Native.MaxInboundBytesPerSecond, c.Native.InboundByteBurst, c.TCPSources, gw.traffic, gw.ts.Serve); err != nil {
			return err
		}
	}
	return nil
}

func (gw *gateway) bindAdmin(ctx context.Context) error {
	adminMux := http.NewServeMux()
	adminMux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	adminMux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if gw.state.Load() != stateServing {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	sources := observability.Sources{
		Registry:  gw.reg,
		Tracker:   gw.tracker,
		Dispatch:  gw.service,
		Egress:    gw.budget,
		Tickets:   gw.tickets,
		RPC:       gw.gs.AdmissionStats,
		Traffic:   gw.traffic,
		Listeners: make(map[string]func() connection.ListenerStats),
	}
	if gw.wh != nil {
		sources.WebSocket = gw.wh.AdmissionStats
		sources.WSAuth = gw.wh.AuthStats
	}
	if gw.ts != nil {
		sources.TCP = gw.ts.AdmissionStats
	}
	if gw.cfg.MetricsEnabled {
		adminMux.Handle("GET /metrics", gw.metrics.Handler(sources))
	}
	gw.admin = gw.newHTTPServer(adminMux)
	adminSource := connection.DefaultSourceConfig()
	adminSource.Enabled = false
	if err := gw.bind(ctx, "admin", gw.cfg.AdminAddr, 32, 0, 0, 0, adminSource, nil, gw.admin.Serve); err != nil {
		return err
	}
	for _, r := range gw.runners {
		sources.Listeners[r.name] = r.l.Stats
	}
	return nil
}

func (gw *gateway) startPurgeWorker(bgCtx context.Context) <-chan struct{} {
	// Periodically purge expired ticket replay and revocation entries so gauges
	// stay accurate even during idle periods.
	purgeInterval := min(max(gw.cfg.Ticket.DefaultTTL, time.Second), time.Minute)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(purgeInterval)
		defer ticker.Stop()
		for {
			select {
			case <-bgCtx.Done():
				return
			case <-ticker.C:
				gw.tickets.PurgeExpired()
			}
		}
	}()
	return done
}

func (gw *gateway) startReloadWorker(ctx, bgCtx context.Context, reloader *gatewayReloader) <-chan struct{} {
	if gw.opts.Reload == nil {
		return nil
	}
	// Run reloads asynchronously on a dedicated coalescing worker so slow
	// filesystem I/O never delays SIGTERM handling or listener failure detection.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-bgCtx.Done():
				return
			case _, ok := <-gw.opts.Reload:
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
					gw.log.Error("gateway reload failed", "error", reloadErr)
				} else if gw.opts.LoadConfig != nil {
					gw.log.Info("gateway reloaded", "grpc_mtls", res.grpcMTLS, "service_tokens", res.serviceTokens, "active_ticket_key", res.activeTicketKey)
				} else {
					gw.log.Info("gateway reloaded", "grpc_mtls", res.grpcMTLS)
				}
				if gw.opts.OnReload != nil {
					gw.opts.OnReload(reloadErr)
				}
			}
		}
	}()
	return done
}

func (gw *gateway) serve(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	reloader := &gatewayReloader{
		baseline:      newReloadBaseline(gw.cfg),
		loadConfig:    gw.opts.LoadConfig,
		tlsEndpoints:  gw.tlsEndpoints,
		tickets:       gw.tickets,
		prepareTokens: gw.gs.PrepareTokens,
		metrics:       gw.metrics,
		log:           gw.log,
	}
	results := make(chan error, len(gw.runners))
	for _, r := range gw.runners {
		gw.log.Info("listener bound", "transport", r.name, "address", r.l.Addr().String())
		go func(r listenerRunner) {
			e := r.serve()
			gw.state.Store(stateNotReady)
			if gw.stopping.Load() && (e == nil || errors.Is(e, net.ErrClosed) || errors.Is(e, http.ErrServerClosed) || errors.Is(e, g.ErrServerStopped)) {
				results <- nil
				return
			}
			results <- fmt.Errorf("%s listener stopped: %w", r.name, eOrStopped(e))
		}(r)
	}
	if ctx.Err() == nil && gw.state.CompareAndSwap(stateStarting, stateServing) {
		gw.log.Info("gateway ready", "grpc_mtls", gw.cfg.GRPC.ClientCAFile != "")
	}

	bgCtx, cancelBg := context.WithCancel(context.Background())
	defer cancelBg()
	purgeDone := gw.startPurgeWorker(bgCtx)
	reloadDone := gw.startReloadWorker(ctx, bgCtx, reloader)

	var cause error
	select {
	case <-ctx.Done():
	case cause = <-results:
	}
	cancelBg()
	return gw.shutdown(cause, results, purgeDone, reloadDone)
}

func (gw *gateway) shutdown(cause error, results <-chan error, purgeDone, reloadDone <-chan struct{}) error {
	gw.drainStarted = time.Now()
	gw.stopping.Store(true)
	gw.state.Store(stateNotReady)
	// The cooperative budget includes stopping admission, not only waiting.
	stopCtx, cancel := context.WithDeadline(context.Background(), gw.drainStarted.Add(gw.cfg.ShutdownTimeout))
	defer cancel()
	// Force-close raw sockets before the total shutdown deadline, including
	// hijacked WebSocket connections invisible to http.Server.Shutdown.
	abortCtx, cancelAbort := context.WithDeadline(stopCtx, gw.drainStarted.Add(gw.cfg.ShutdownTimeout-min(2*time.Second, gw.cfg.ShutdownTimeout/4)))
	defer cancelAbort()
	abortDone := make(chan struct{})
	stopAbort := context.AfterFunc(abortCtx, func() {
		defer close(abortDone)
		gw.log.Warn("gateway forcing transport shutdown")
		for _, r := range gw.runners {
			r.l.Abort()
		}
	})
	defer func() {
		if !stopAbort() {
			_ = waitDone(stopCtx, abortDone)
		}
	}()
	gw.log.Info("gateway draining")
	gw.service.Close()
	gw.reg.StopAdmission()
	if gw.wh != nil {
		gw.wh.StopAdmission()
	}
	if gw.ts != nil {
		gw.ts.StopAdmission()
	}
	// Keep established sessions alive while outstanding publishes await ACKs.
	grpcDone := make(chan struct{})
	go func() { gw.gs.GracefulStop(); close(grpcDone) }()
	drainCtx, stopDrain := context.WithDeadline(stopCtx, gw.drainStarted.Add(publicationDrainBudget(gw.cfg.ShutdownTimeout)))
	drainErr := gw.service.Wait(drainCtx)
	stopDrain()
	// Close registry first to reject new sessions; close transport gates to abort handshakes.
	gw.reg.CloseAll()
	if gw.wh != nil {
		gw.wh.Close()
	}
	if gw.ts != nil {
		gw.ts.Close()
	}
	gw.tracker.Close()
	if gw.public != nil {
		if e := gw.public.Shutdown(stopCtx); e != nil {
			_ = gw.public.Close()
			drainErr = errors.Join(drainErr, e)
		}
	}
	if gw.wh != nil {
		drainErr = errors.Join(drainErr, gw.wh.Wait(stopCtx))
	}
	if gw.ts != nil {
		drainErr = errors.Join(drainErr, gw.ts.Wait(stopCtx))
	}
	drainErr = errors.Join(drainErr, gw.reg.Wait(stopCtx))
	// A forced tracker close wakes publishes still waiting for ACKs.
	drainErr = errors.Join(drainErr, gw.service.Wait(stopCtx))
	if err := waitDone(stopCtx, grpcDone); err != nil {
		gw.gs.Stop()
		drainErr = errors.Join(drainErr, err)
	}
	if e := gw.admin.Shutdown(stopCtx); e != nil {
		_ = gw.admin.Close()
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
	remaining := len(gw.runners)
	if cause != nil {
		remaining--
	}
	drainErr = errors.Join(drainErr, waitListeners(stopCtx, results, remaining))
	if err := errors.Join(cause, drainErr); err != nil {
		gw.log.Warn("gateway shutdown incomplete or listener failed", "error", err)
	}
	return errors.Join(cause, drainErr)
}

func (gw *gateway) cleanup() {
	if gw.admin != nil {
		_ = gw.admin.Close()
	}
	if gw.ts != nil {
		gw.ts.Close()
	}
	if gw.public != nil {
		_ = gw.public.Close()
	}
	if gw.wh != nil {
		gw.wh.Close()
	}
	for _, r := range gw.runners {
		r.l.Abort()
	}
	if gw.gs != nil {
		gw.gs.Stop()
	}
	if gw.service != nil {
		gw.service.Close()
	}
	if gw.reg != nil {
		gw.reg.CloseAll()
	}
	if gw.tracker != nil {
		gw.tracker.Close()
	}
}

func eOrStopped(e error) error {
	if e == nil {
		return errors.New("unexpected listener exit")
	}
	return e
}
