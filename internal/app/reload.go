package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/config"
	"github.com/tomasmaciej/ackrelay/internal/observability"
	"github.com/tomasmaciej/ackrelay/internal/security/ticket"
)

// Options configures optional runtime hooks such as zero-downtime reload.
type Options struct {
	// Reload triggers a live reload of TLS certificates, client CA bundles,
	// ticket keys and gRPC service tokens whenever a signal is received.
	Reload <-chan struct{}
	// LoadConfig loads the latest validated configuration on reload. When nil,
	// TLS materials are reloaded from the initial paths without rotating keys.
	LoadConfig func() (config.Config, error)
	// OnReload, if non-nil, is called after each reload attempt completes.
	OnReload func(error)
}

type endpointBaseline struct {
	addr         string
	insecure     bool
	certFile     string
	keyFile      string
	clientCAFile string
}

// reloadBaseline retains only non-secret startup metadata needed for
// compatibility checks and in-place TLS reloads when LoadConfig is nil.
type reloadBaseline struct {
	grpc, http, tcp    endpointBaseline
	adminAddr          string
	wsEnabled          bool
	tcpEnabled         bool
	wsAllowQueryTicket bool
	metricsEnabled     bool
	logLevel           string
	origins            []string
	shutdownTimeout    time.Duration
	maxIDBytes         int
	ticketMaxIDBytes   int
	egressBudgetBytes  int
}

func newReloadBaseline(c config.Config) reloadBaseline {
	endpoint := func(e config.Endpoint) endpointBaseline {
		return endpointBaseline{
			addr:         e.Addr,
			insecure:     e.Insecure,
			certFile:     e.CertFile,
			keyFile:      e.KeyFile,
			clientCAFile: e.ClientCAFile,
		}
	}
	return reloadBaseline{
		grpc:               endpoint(c.GRPC),
		http:               endpoint(c.HTTP),
		tcp:                endpoint(c.TCP),
		adminAddr:          c.AdminAddr,
		wsEnabled:          c.WebSocketEnabled,
		tcpEnabled:         c.TCPEnabled,
		wsAllowQueryTicket: c.WSAllowQueryTicket,
		metricsEnabled:     c.MetricsEnabled,
		logLevel:           c.LogLevel,
		origins:            slices.Clone(c.Origins),
		shutdownTimeout:    c.ShutdownTimeout,
		maxIDBytes:         c.Publish.Limits.MaxIDBytes,
		ticketMaxIDBytes:   c.Ticket.MaxIDBytes,
		egressBudgetBytes:  c.EgressBudgetBytes,
	}
}

type reloadResult struct {
	grpcMTLS        bool
	serviceTokens   int
	activeTicketKey string
}

type tlsEndpoint struct {
	name          string
	reloader      *config.CertReloader
	allowClientCA bool
	selectEP      func(config.Config) config.Endpoint
	baseEP        func(reloadBaseline) endpointBaseline
}

type tlsMaterial struct {
	cert      *tls.Certificate
	clientCAs *x509.CertPool
}

type gatewayReloader struct {
	mu            sync.Mutex
	baseline      reloadBaseline
	loadConfig    func() (config.Config, error)
	tlsEndpoints  []tlsEndpoint
	tickets       *ticket.Manager
	prepareTokens func([]string) (func(), error)
	metrics       *observability.Metrics
	log           *slog.Logger
}

// Reload validates and applies updated TLS certificates, gRPC client CA bundles,
// gRPC service tokens, and ticket signing keys atomically. If any validation or
// rotation step fails, all previously active credentials and TLS state remain untouched.
func (r *gatewayReloader) Reload(ctx context.Context) (res reloadResult, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err = ctx.Err(); err != nil {
		return reloadResult{}, err
	}
	defer func() {
		if r.metrics != nil && (err == nil || ctx.Err() == nil) {
			r.metrics.ReloadCompleted(err == nil)
		}
	}()

	var loaded config.Config
	hasConfig := r.loadConfig != nil
	if hasConfig {
		var loadErr error
		loaded, loadErr = r.loadConfig()
		if err = ctx.Err(); err != nil {
			return reloadResult{}, err
		}
		if loadErr != nil {
			return reloadResult{}, fmt.Errorf("reload configuration: %w", loadErr)
		}
		if valErr := loaded.Validate(); valErr != nil {
			return reloadResult{}, fmt.Errorf("reload configuration: %w", valErr)
		}
		if compatErr := r.checkCompatibility(loaded); compatErr != nil {
			return reloadResult{}, compatErr
		}
		res.grpcMTLS = loaded.GRPC.ClientCAFile != ""
		res.activeTicketKey = loaded.Keys.ActiveID
	} else {
		res.grpcMTLS = r.baseline.grpc.clientCAFile != ""
	}

	// Phase 1a: Load and validate all TLS certificates and optional client CA pools without mutating state.
	materials := make([]tlsMaterial, len(r.tlsEndpoints))
	for i, ep := range r.tlsEndpoints {
		if err = ctx.Err(); err != nil {
			return reloadResult{}, err
		}
		var certFile, keyFile, clientCAFile string
		if hasConfig {
			target := ep.selectEP(loaded)
			certFile, keyFile, clientCAFile = target.CertFile, target.KeyFile, target.ClientCAFile
		} else {
			base := ep.baseEP(r.baseline)
			certFile, keyFile, clientCAFile = base.certFile, base.keyFile, base.clientCAFile
		}
		cert, certErr := config.LoadCertificate(certFile, keyFile)
		if certErr != nil {
			return reloadResult{}, fmt.Errorf("reload %s TLS: %w", ep.name, certErr)
		}
		var clientCAs *x509.CertPool
		if ep.allowClientCA && clientCAFile != "" {
			pool, caErr := config.LoadClientCAs(clientCAFile)
			if caErr != nil {
				return reloadResult{}, fmt.Errorf("reload %s client CA: %w", ep.name, caErr)
			}
			clientCAs = pool
		}
		materials[i] = tlsMaterial{cert: cert, clientCAs: clientCAs}
	}

	// Phase 1b: Validate and hash gRPC service tokens without mutating state.
	var applyTokens func()
	if hasConfig && r.prepareTokens != nil {
		tokens, tokErr := loaded.EffectiveServiceTokens()
		if tokErr != nil {
			return reloadResult{}, fmt.Errorf("reload gRPC service tokens: %w", tokErr)
		}
		apply, prepErr := r.prepareTokens(tokens)
		if prepErr != nil {
			return reloadResult{}, fmt.Errorf("reload gRPC service tokens: %w", prepErr)
		}
		applyTokens = apply
		res.serviceTokens = len(tokens)
	}

	if err = ctx.Err(); err != nil {
		return reloadResult{}, err
	}

	// Phase 2: Rotate ticket signing keys. If this fails, nothing else has changed.
	if hasConfig && r.tickets != nil {
		if rotErr := r.tickets.Rotate(loaded.Keys); rotErr != nil {
			return reloadResult{}, fmt.Errorf("reload ticket keys: %w", rotErr)
		}
	}

	// Phase 3: Infallible atomic swaps.
	for i, ep := range r.tlsEndpoints {
		ep.reloader.StoreMaterial(materials[i].cert, materials[i].clientCAs)
	}
	if applyTokens != nil {
		applyTokens()
	}
	return res, nil
}

func (r *gatewayReloader) checkCompatibility(next config.Config) error {
	b := r.baseline
	if next.GRPC.Insecure != b.grpc.insecure {
		return fmt.Errorf("reload cannot change gRPC TLS mode; restart required")
	}
	if b.wsEnabled && !next.WebSocketEnabled {
		return fmt.Errorf("reload cannot disable active websocket transport; restart required")
	}
	if b.tcpEnabled && !next.TCPEnabled {
		return fmt.Errorf("reload cannot disable active tcp transport; restart required")
	}
	if b.wsEnabled && next.HTTP.Insecure != b.http.insecure {
		return fmt.Errorf("reload cannot change HTTP TLS mode; restart required")
	}
	if b.tcpEnabled && next.TCP.Insecure != b.tcp.insecure {
		return fmt.Errorf("reload cannot change TCP TLS mode; restart required")
	}
	if r.log != nil && r.staticSettingsChanged(next) {
		r.log.Warn("reload ignored static settings; restart required")
	}
	return nil
}

func (r *gatewayReloader) staticSettingsChanged(next config.Config) bool {
	b := r.baseline
	return next.WebSocketEnabled != b.wsEnabled ||
		next.TCPEnabled != b.tcpEnabled ||
		next.GRPC.Addr != b.grpc.addr ||
		next.HTTP.Addr != b.http.addr ||
		next.TCP.Addr != b.tcp.addr ||
		next.AdminAddr != b.adminAddr ||
		next.WSAllowQueryTicket != b.wsAllowQueryTicket ||
		!slices.Equal(next.Origins, b.origins) ||
		next.LogLevel != b.logLevel ||
		next.MetricsEnabled != b.metricsEnabled ||
		next.ShutdownTimeout != b.shutdownTimeout ||
		next.Publish.Limits.MaxIDBytes != b.maxIDBytes ||
		next.Ticket.MaxIDBytes != b.ticketMaxIDBytes ||
		next.EgressBudgetBytes != b.egressBudgetBytes
}
