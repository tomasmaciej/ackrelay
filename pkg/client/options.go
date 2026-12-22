package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"time"

	"google.golang.org/grpc"
)

// Option configures a Client constructed with NewWithOptions.
type Option func(*clientOptions) error

type clientOptions struct {
	cfg            Config
	limits         MessageLimits
	defaultTimeout time.Duration
	dialOpts       []grpc.DialOption

	hasServiceToken  bool
	hasTokenProvider bool
	hasCustomTLS     bool
	hasRootCA        bool
	hasMTLS          bool
}

// WithServiceToken configures a static gRPC service token.
// Cannot be combined with WithTokenProvider.
func WithServiceToken(token string) Option {
	return func(o *clientOptions) error {
		if o.hasTokenProvider {
			return errors.New("cannot combine WithServiceToken with WithTokenProvider")
		}
		o.hasServiceToken = true
		o.cfg.ServiceToken = token
		return nil
	}
}

// WithTokenProvider configures a dynamic per-RPC token provider for live
// service token rotation without reconnecting. Cannot be combined with WithServiceToken.
func WithTokenProvider(provider TokenProvider) Option {
	return func(o *clientOptions) error {
		if provider == nil {
			return errors.New("token provider must not be nil")
		}
		if o.hasServiceToken {
			return errors.New("cannot combine WithTokenProvider with WithServiceToken")
		}
		o.hasTokenProvider = true
		o.cfg.TokenProvider = provider
		return nil
	}
}

// WithTLSConfig configures a custom TLS 1.3 configuration.
// The provided tls.Config is cloned and never mutated.
func WithTLSConfig(tlsCfg *tls.Config) Option {
	return func(o *clientOptions) error {
		if tlsCfg == nil {
			return errors.New("TLS config must not be nil")
		}
		if o.hasRootCA || o.hasMTLS {
			return errors.New("WithTLSConfig cannot be combined with WithRootCA or WithMTLS")
		}
		o.hasCustomTLS = true
		o.cfg.TLS = tlsCfg.Clone()
		return nil
	}
}

// WithRootCA loads a PEM CA bundle from caFile and configures verified TLS 1.3
// trusting that CA bundle.
func WithRootCA(caFile string) Option {
	return func(o *clientOptions) error {
		if o.hasCustomTLS || o.hasMTLS {
			return errors.New("WithRootCA cannot be combined with WithTLSConfig or WithMTLS")
		}
		pool, err := loadRootCAs(caFile)
		if err != nil {
			return err
		}
		o.hasRootCA = true
		o.cfg.TLS = &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    pool,
		}
		return nil
	}
}

// WithMTLS loads a client certificate and private key for gRPC mutual TLS 1.3.
// If caFile is non-empty, it is strictly parsed as the server trust root;
// when empty, the system root certificate pool is used.
func WithMTLS(certFile, keyFile, caFile string) Option {
	return func(o *clientOptions) error {
		if o.hasCustomTLS || o.hasRootCA {
			return errors.New("WithMTLS cannot be combined with WithTLSConfig or WithRootCA")
		}
		cert, err := loadClientCertificate(certFile, keyFile)
		if err != nil {
			return err
		}
		var roots *x509.CertPool
		if caFile != "" {
			roots, err = loadRootCAs(caFile)
			if err != nil {
				return err
			}
		}
		o.hasMTLS = true
		o.cfg.TLS = &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{*cert},
			RootCAs:      roots,
		}
		return nil
	}
}

// WithInsecure disables TLS for local development environments only.
// Cannot be combined with TLS options.
func WithInsecure() Option {
	return func(o *clientOptions) error {
		o.cfg.Insecure = true
		return nil
	}
}

// WithMessageLimits configures default inbound and outbound RPC message size limits.
func WithMessageLimits(limits MessageLimits) Option {
	return func(o *clientOptions) error {
		o.limits = limits
		return nil
	}
}

// WithTimeout configures a default per-RPC timeout applied only when the
// caller's context does not already carry a deadline. It runs before custom
// unary interceptors supplied via WithDialOptions so observability interceptors
// observe the effective deadline.
func WithTimeout(d time.Duration) Option {
	return func(o *clientOptions) error {
		if d <= 0 {
			return errors.New("timeout must be positive")
		}
		o.defaultTimeout = d
		return nil
	}
}

// WithDialOptions appends custom gRPC dial options such as dialers, keepalive
// parameters, or observability interceptors. Transport security, service token
// authentication, and configured message limits remain enforced by Client.
func WithDialOptions(opts ...grpc.DialOption) Option {
	return func(o *clientOptions) error {
		for _, opt := range opts {
			if opt == nil {
				return errors.New("dial option must not be nil")
			}
			o.dialOpts = append(o.dialOpts, opt)
		}
		return nil
	}
}

func defaultTimeoutInterceptor(timeout time.Duration) grpc.UnaryClientInterceptor {
	return func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		if ctx != nil {
			if _, ok := ctx.Deadline(); !ok {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, timeout)
				defer cancel()
			}
		}
		return invoker(ctx, method, req, reply, cc, opts...)
	}
}
