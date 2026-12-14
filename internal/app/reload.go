package app

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"sync"

	"github.com/tomasmaciej/ackrelay/internal/config"
	"github.com/tomasmaciej/ackrelay/internal/observability"
	"github.com/tomasmaciej/ackrelay/internal/security/ticket"
)

// Options configures optional runtime hooks such as zero-downtime reload.
type Options struct {
	// Reload triggers a live reload of TLS certificates, ticket keys and gRPC
	// service tokens whenever a signal is received.
	Reload <-chan struct{}
	// LoadConfig loads the latest validated configuration on reload. When nil,
	// TLS certificates are reloaded from the initial paths without rotating keys.
	LoadConfig func() (config.Config, error)
	// OnReload, if non-nil, is called synchronously after each reload attempt.
	OnReload func(error)
}

type tlsEndpoint struct {
	name     string
	reloader *config.CertReloader
	selectEP func(config.Config) config.Endpoint
}

type gatewayReloader struct {
	mu            sync.Mutex
	initial       config.Config
	loadConfig    func() (config.Config, error)
	tlsEndpoints  []tlsEndpoint
	tickets       *ticket.Manager
	prepareTokens func([]string) (func(), error)
	metrics       *observability.Metrics
	log           *slog.Logger
}

// Reload validates and applies updated TLS certificates, gRPC service tokens,
// and ticket signing keys atomically. If any validation or rotation step fails,
// all previously active credentials and certificates remain untouched.
func (r *gatewayReloader) Reload() (err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer func() {
		if r.metrics != nil {
			r.metrics.ReloadCompleted(err == nil)
		}
	}()

	next := r.initial
	if r.loadConfig != nil {
		loaded, loadErr := r.loadConfig()
		if loadErr != nil {
			return fmt.Errorf("reload configuration: %w", loadErr)
		}
		if err := r.checkCompatibility(loaded); err != nil {
			return err
		}
		next = loaded
	}

	// Phase 1a: Load and validate all TLS certificates without mutating state.
	certs := make([]*tls.Certificate, len(r.tlsEndpoints))
	for i, ep := range r.tlsEndpoints {
		target := ep.selectEP(next)
		cert, certErr := config.LoadCertificate(target.CertFile, target.KeyFile)
		if certErr != nil {
			return fmt.Errorf("reload %s TLS: %w", ep.name, certErr)
		}
		certs[i] = cert
	}

	// Phase 1b: Validate and hash gRPC service tokens without mutating state.
	var applyTokens func()
	if r.loadConfig != nil && r.prepareTokens != nil {
		tokens, tokErr := next.EffectiveServiceTokens()
		if tokErr != nil {
			return fmt.Errorf("reload gRPC service tokens: %w", tokErr)
		}
		apply, prepErr := r.prepareTokens(tokens)
		if prepErr != nil {
			return fmt.Errorf("reload gRPC service tokens: %w", prepErr)
		}
		applyTokens = apply
	}

	// Phase 2: Rotate ticket signing keys. If this fails, nothing else has changed.
	if r.loadConfig != nil && r.tickets != nil {
		if rotErr := r.tickets.Rotate(next.Keys); rotErr != nil {
			return fmt.Errorf("reload ticket keys: %w", rotErr)
		}
	}

	// Phase 3: Infallible atomic swaps.
	for i, ep := range r.tlsEndpoints {
		ep.reloader.Store(certs[i])
	}
	if applyTokens != nil {
		applyTokens()
	}
	return nil
}

func (r *gatewayReloader) checkCompatibility(next config.Config) error {
	if next.GRPC.Insecure != r.initial.GRPC.Insecure {
		return fmt.Errorf("reload cannot change gRPC TLS mode; restart required")
	}
	if r.initial.WebSocketEnabled && next.WebSocketEnabled && next.HTTP.Insecure != r.initial.HTTP.Insecure {
		return fmt.Errorf("reload cannot change HTTP TLS mode; restart required")
	}
	if r.initial.TCPEnabled && next.TCPEnabled && next.TCP.Insecure != r.initial.TCP.Insecure {
		return fmt.Errorf("reload cannot change TCP TLS mode; restart required")
	}
	if r.log != nil && (next.WebSocketEnabled != r.initial.WebSocketEnabled ||
		next.TCPEnabled != r.initial.TCPEnabled ||
		next.GRPC.Addr != r.initial.GRPC.Addr ||
		next.HTTP.Addr != r.initial.HTTP.Addr ||
		next.TCP.Addr != r.initial.TCP.Addr ||
		next.AdminAddr != r.initial.AdminAddr) {
		r.log.Warn("reload ignored static listener settings; restart required")
	}
	return nil
}
