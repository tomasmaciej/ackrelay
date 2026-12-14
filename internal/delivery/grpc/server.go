package grpc

import (
	"crypto/tls"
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

func requiresClientCAs(auth tls.ClientAuthType) bool {
	return auth == tls.VerifyClientCertIfGiven || auth == tls.RequireAndVerifyClientCert
}

func New(c Config, a *application.PublishService, t *ticket.Manager, h func() domain.Health) (*g.Server, error) {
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
	opts := []g.ServerOption{g.MaxRecvMsgSize(c.MaxRecvBytes), g.MaxSendMsgSize(c.MaxSendBytes), g.MaxConcurrentStreams(uint32(min(c.MaxConcurrentRPCs, c.MaxConcurrentStreams))), g.MaxHeaderListSize(32 << 10), g.ConnectionTimeout(5 * time.Second), g.KeepaliveParams(keepalive.ServerParameters{MaxConnectionIdle: c.Connection.IdleTimeout, MaxConnectionAge: c.Connection.MaxAge, MaxConnectionAgeGrace: c.Connection.AgeGrace, Time: c.Connection.KeepaliveInterval, Timeout: c.Connection.KeepaliveTimeout}), g.InTapHandle(guard.tap), g.StatsHandler(guard), g.UnaryInterceptor(guard.unary)}

	if c.TLS != nil {
		if c.TLS.MinVersion > tls.VersionTLS13 || (c.TLS.MaxVersion != 0 && c.TLS.MaxVersion < tls.VersionTLS13) {
			return nil, domain.ErrInvalidLimits
		}
		if requiresClientCAs(c.TLS.ClientAuth) && c.TLS.ClientCAs == nil {
			return nil, domain.ErrInvalidLimits
		}
		tc := c.TLS.Clone()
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
		opts = append(opts, g.Creds(credentials.NewTLS(tc)))
	}
	srv := g.NewServer(opts...)
	if c.AdmissionStats != nil {
		*c.AdmissionStats = admission.Snapshot
	}
	if c.PrepareTokens != nil {
		*c.PrepareTokens = guard.prepareTokens
	}
	pb.RegisterNotificationGatewayServiceServer(srv, &Service{app: a, tickets: t, health: h})
	return srv, nil
}
