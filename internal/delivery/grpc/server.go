package grpc

import (
	"crypto/tls"
	"net"
	"slices"
	"time"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	"github.com/tomasmaciej/ackrelay/internal/delivery/connection"
	application "github.com/tomasmaciej/ackrelay/internal/dispatch"
	"github.com/tomasmaciej/ackrelay/internal/domain"
	"github.com/tomasmaciej/ackrelay/internal/security/ticket"

	g "google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
)

// Server wraps the gRPC server alongside its admission stats and live token reloader.
type Server struct {
	srv       *g.Server
	admission *connection.RPCAdmission
	guard     *rpcGuard
}

func requiresClientCAs(auth tls.ClientAuthType) bool {
	return auth == tls.VerifyClientCertIfGiven || auth == tls.RequireAndVerifyClientCert
}

func serverTLSConfig(in *tls.Config) (*tls.Config, error) {
	if in.MinVersion > tls.VersionTLS13 || (in.MaxVersion != 0 && in.MaxVersion < tls.VersionTLS13) {
		return nil, domain.ErrInvalidLimits
	}
	if requiresClientCAs(in.ClientAuth) && in.ClientCAs == nil {
		return nil, domain.ErrInvalidLimits
	}
	tc := in.Clone()
	tc.MinVersion = tls.VersionTLS13
	if orig := tc.GetConfigForClient; orig != nil {
		tc.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			cfg, err := orig(hello)
			if err != nil || cfg == nil {
				return cfg, err
			}
			if cfg.MinVersion > tls.VersionTLS13 || (cfg.MaxVersion != 0 && cfg.MaxVersion < tls.VersionTLS13) {
				return nil, domain.ErrInvalidLimits
			}
			if requiresClientCAs(cfg.ClientAuth) && cfg.ClientCAs == nil {
				return nil, domain.ErrInvalidLimits
			}
			// Fast path: return pre-built immutable TLS 1.3 h2 configs without cloning.
			if cfg.MinVersion == tls.VersionTLS13 && slices.Contains(cfg.NextProtos, "h2") {
				return cfg, nil
			}
			next := cfg.Clone()
			next.MinVersion = tls.VersionTLS13
			if !slices.Contains(next.NextProtos, "h2") {
				next.NextProtos = append(next.NextProtos, "h2")
			}
			return next, nil
		}
	}
	return tc, nil
}

func New(c Config, a *application.PublishService, t *ticket.Manager, h func() domain.Health) (*Server, error) {
	if c.ServiceToken != "" && len(c.ServiceTokens) > 0 {
		return nil, domain.ErrInvalidLimits
	}
	var tokens []string
	if c.ServiceToken != "" {
		tokens = []string{c.ServiceToken}
	} else {
		tokens = c.ServiceTokens
	}
	initialHashes, err := hashServiceTokens(tokens)
	if err != nil || c.MaxRecvBytes <= 0 || c.MaxSendBytes <= 0 || a == nil || t == nil || h == nil || (!c.Insecure && c.TLS == nil) || (c.Insecure && c.TLS != nil) {
		return nil, domain.ErrInvalidLimits
	}
	if c.MaxConcurrentRPCs == 0 {
		c.MaxConcurrentRPCs = DefaultConfig().MaxConcurrentRPCs
	}
	if c.MaxConcurrentStreams == 0 {
		c.MaxConcurrentStreams = DefaultConfig().MaxConcurrentStreams
	}
	if c.MaxConcurrentRPCs < 2 || c.MaxConcurrentRPCs > 4096 || c.MaxConcurrentStreams < 1 || c.MaxConcurrentStreams > 1024 {
		return nil, domain.ErrInvalidLimits
	}
	if c.MethodLimits == (connection.RPCLimits{}) {
		c.MethodLimits = connection.DefaultRPCLimits()
	}
	if c.RPCMaxDuration == 0 {
		c.RPCMaxDuration = DefaultConfig().RPCMaxDuration
	}
	if c.RPCMaxDuration < time.Second || c.RPCMaxDuration > 10*time.Minute {
		return nil, domain.ErrInvalidLimits
	}
	if c.Connection == (connection.RPCConnectionConfig{}) {
		c.Connection = DefaultConfig().Connection
	}
	if err := c.Connection.Validate(c.RPCMaxDuration); err != nil {
		return nil, err
	}
	admission, err := connection.NewRPCAdmission(c.MaxConcurrentRPCs, c.MethodLimits)
	if err != nil {
		return nil, err
	}
	guard := &rpcGuard{admission: admission, timeout: c.RPCMaxDuration}
	guard.hashes.Store(&initialHashes)
	opts := []g.ServerOption{
		g.MaxRecvMsgSize(c.MaxRecvBytes),
		g.MaxSendMsgSize(c.MaxSendBytes),
		g.MaxConcurrentStreams(uint32(min(c.MaxConcurrentRPCs, c.MaxConcurrentStreams))),
		g.MaxHeaderListSize(32 << 10),
		g.ConnectionTimeout(5 * time.Second),
		g.KeepaliveParams(keepalive.ServerParameters{
			MaxConnectionIdle:     c.Connection.IdleTimeout,
			MaxConnectionAge:      c.Connection.MaxAge,
			MaxConnectionAgeGrace: c.Connection.AgeGrace,
			Time:                  c.Connection.KeepaliveInterval,
			Timeout:               c.Connection.KeepaliveTimeout,
		}),
		g.InTapHandle(guard.tap),
		g.StatsHandler(guard),
		g.UnaryInterceptor(guard.unary),
	}

	if c.TLS != nil {
		tc, err := serverTLSConfig(c.TLS)
		if err != nil {
			return nil, err
		}
		opts = append(opts, g.Creds(credentials.NewTLS(tc)))
	}
	srv := g.NewServer(opts...)
	pb.RegisterNotificationGatewayServiceServer(srv, &Service{app: a, tickets: t, health: h})
	return &Server{srv: srv, admission: admission, guard: guard}, nil
}

func (s *Server) Serve(l net.Listener) error { return s.srv.Serve(l) }

func (s *Server) GracefulStop() { s.srv.GracefulStop() }

func (s *Server) Stop() { s.srv.Stop() }

func (s *Server) AdmissionStats() connection.RPCStats { return s.admission.Snapshot() }

// PrepareTokens validates and hashes replacement service tokens. Invoking the
// returned callback atomically activates them without dropping connections.
func (s *Server) PrepareTokens(tokens []string) (func(), error) {
	return s.guard.prepareTokens(tokens)
}
