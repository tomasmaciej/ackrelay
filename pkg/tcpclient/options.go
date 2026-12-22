package tcpclient

import (
	"context"
	"crypto/tls"
	"errors"
	"math"
	"net"
	"time"

	frame "github.com/tomasmaciej/ackrelay/pkg/protocol/tcp"
)

const (
	defaultDialTimeout      = 5 * time.Second
	defaultHandshakeTimeout = 5 * time.Second
	defaultWriteTimeout     = 5 * time.Second
	defaultReadTimeout      = 60 * time.Second
	defaultCloseTimeout     = 5 * time.Second
	defaultDeliveryBuffer   = 64
	defaultMaxPendingWrites = 256
	minMaxFrameBytes        = 1024
	maxMaxFrameBytes        = 16 << 20
	maxBufferSize           = 65536
)

// BackoffConfig configures exponential reconnect backoff with jitter.
type BackoffConfig struct {
	// Initial is the base delay for the first reconnect attempt.
	Initial time.Duration
	// Max caps the backoff delay.
	Max time.Duration
	// Multiplier scales the delay on each consecutive failure (must be >= 1.0).
	Multiplier float64
	// Jitter randomizes the delay downward in [base*(1-Jitter), base].
	// Must be in [0, 1].
	Jitter float64
	// MaxRetries limits consecutive failed attempts before Client.Run gives up.
	// Zero retries indefinitely until the run context is cancelled.
	MaxRetries int
	// ResetAfter is the minimum healthy session duration required before a
	// disconnect resets the consecutive failure counter back to the first
	// backoff step. Zero defaults to Max.
	ResetAfter time.Duration
}

// DefaultBackoffConfig returns production-oriented reconnect backoff settings.
func DefaultBackoffConfig() BackoffConfig {
	return BackoffConfig{
		Initial:    250 * time.Millisecond,
		Max:        30 * time.Second,
		Multiplier: 2.0,
		Jitter:     0.25,
		ResetAfter: 30 * time.Second,
	}
}

// Validate checks that backoff bounds are well-formed.
func (b BackoffConfig) Validate() error {
	switch {
	case b.Initial <= 0:
		return errors.New("backoff initial delay must be positive")
	case b.Max < b.Initial:
		return errors.New("backoff max delay must be >= initial delay")
	case math.IsNaN(b.Multiplier) || math.IsInf(b.Multiplier, 0) || b.Multiplier < 1.0:
		return errors.New("backoff multiplier must be >= 1.0")
	case math.IsNaN(b.Jitter) || math.IsInf(b.Jitter, 0) || b.Jitter < 0 || b.Jitter > 1.0:
		return errors.New("backoff jitter must be in [0, 1]")
	case b.MaxRetries < 0:
		return errors.New("backoff max retries must be >= 0")
	case b.ResetAfter < 0:
		return errors.New("backoff reset threshold must be >= 0")
	}
	return nil
}

func (b BackoffConfig) resetThreshold() time.Duration {
	if b.ResetAfter > 0 {
		return b.ResetAfter
	}
	return b.Max
}

// Option configures a Session (via Dial) or a managed Client (via New).
type Option func(*options) error

type options struct {
	tlsConfig        *tls.Config
	insecure         bool
	hasCustomTLS     bool
	hasRootCA        bool
	dialTimeout      time.Duration
	handshakeTimeout time.Duration
	writeTimeout     time.Duration
	readTimeout      time.Duration
	closeTimeout     time.Duration
	maxFrameBytes    uint32
	deliveryBuffer   int
	maxPendingWrites int
	dialContext      func(ctx context.Context, network, addr string) (net.Conn, error)

	reconnect        bool
	backoff          BackoffConfig
	onConnect        func(sessionID string)
	onDisconnect     func(sessionID string, err error)
	onReconnectError func(attempt int, err error, nextDelay time.Duration)
}

func defaultOptions() options {
	return options{
		dialTimeout:      defaultDialTimeout,
		handshakeTimeout: defaultHandshakeTimeout,
		writeTimeout:     defaultWriteTimeout,
		readTimeout:      defaultReadTimeout,
		closeTimeout:     defaultCloseTimeout,
		maxFrameBytes:    frame.DefaultMaxFrameBytes,
		deliveryBuffer:   defaultDeliveryBuffer,
		maxPendingWrites: defaultMaxPendingWrites,
		backoff:          DefaultBackoffConfig(),
	}
}

func applyOptions(opts []Option) (options, error) {
	cfg := defaultOptions()
	for _, opt := range opts {
		if opt == nil {
			return options{}, errors.New("tcpclient: option must not be nil")
		}
		if err := opt(&cfg); err != nil {
			return options{}, err
		}
	}
	if err := cfg.validate(); err != nil {
		return options{}, err
	}
	return cfg, nil
}

func (o options) validate() error {
	switch {
	case o.insecure && o.tlsConfig != nil:
		return errors.New("tcpclient: plaintext conflicts with TLS configuration")
	case o.tlsConfig != nil && (o.tlsConfig.InsecureSkipVerify || (o.tlsConfig.MaxVersion != 0 && o.tlsConfig.MaxVersion < tls.VersionTLS13) || o.tlsConfig.MinVersion > tls.VersionTLS13):
		return errors.New("tcpclient: verified TLS 1.3 required")
	case o.dialTimeout <= 0:
		return errors.New("tcpclient: dial timeout must be positive")
	case o.handshakeTimeout <= 0:
		return errors.New("tcpclient: handshake timeout must be positive")
	case o.writeTimeout <= 0:
		return errors.New("tcpclient: write timeout must be positive")
	case o.readTimeout < 0:
		return errors.New("tcpclient: read timeout must be >= 0")
	case o.closeTimeout <= 0:
		return errors.New("tcpclient: close timeout must be positive")
	case o.maxFrameBytes < minMaxFrameBytes || o.maxFrameBytes > maxMaxFrameBytes:
		return errors.New("tcpclient: max frame bytes must be in [1024, 16777216]")
	case o.deliveryBuffer < 1 || o.deliveryBuffer > maxBufferSize:
		return errors.New("tcpclient: delivery buffer must be in [1, 65536]")
	case o.maxPendingWrites < 1 || o.maxPendingWrites > maxBufferSize:
		return errors.New("tcpclient: max pending writes must be in [1, 65536]")
	}
	if o.reconnect {
		if err := o.backoff.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// WithTLSConfig configures a custom verified TLS 1.3 configuration.
// The provided tls.Config is cloned and never mutated.
func WithTLSConfig(tlsCfg *tls.Config) Option {
	return func(o *options) error {
		if tlsCfg == nil {
			return errors.New("tcpclient: TLS config must not be nil")
		}
		if o.hasRootCA {
			return errors.New("tcpclient: WithTLSConfig cannot be combined with WithRootCA")
		}
		o.hasCustomTLS = true
		o.tlsConfig = tlsCfg.Clone()
		return nil
	}
}

// WithRootCA loads a PEM CA bundle from caFile and configures verified TLS 1.3
// trusting that CA bundle.
func WithRootCA(caFile string) Option {
	return func(o *options) error {
		if o.hasCustomTLS {
			return errors.New("tcpclient: WithRootCA cannot be combined with WithTLSConfig")
		}
		pool, err := loadRootCAs(caFile)
		if err != nil {
			return err
		}
		o.hasRootCA = true
		o.tlsConfig = &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    pool,
		}
		return nil
	}
}

// WithInsecure disables TLS for local development environments only.
// Cannot be combined with TLS options.
func WithInsecure() Option {
	return func(o *options) error {
		o.insecure = true
		return nil
	}
}

// WithDialTimeout sets the TCP connection dial timeout (default 5s).
func WithDialTimeout(d time.Duration) Option {
	return func(o *options) error {
		o.dialTimeout = d
		return nil
	}
}

// WithHandshakeTimeout sets the combined TLS and ClientHello/Ready handshake
// timeout (default 5s).
func WithHandshakeTimeout(d time.Duration) Option {
	return func(o *options) error {
		o.handshakeTimeout = d
		return nil
	}
}

// WithWriteTimeout sets the per-frame socket write deadline (default 5s).
func WithWriteTimeout(d time.Duration) Option {
	return func(o *options) error {
		o.writeTimeout = d
		return nil
	}
}

// WithReadTimeout sets the per-frame socket read deadline used to detect
// silent or half-open connections (default 60s). Zero disables read deadlines.
func WithReadTimeout(d time.Duration) Option {
	return func(o *options) error {
		o.readTimeout = d
		return nil
	}
}

// WithCloseTimeout sets the graceful shutdown budget used by Client.Run when
// closing an active session on cancellation or handler failure (default 5s).
func WithCloseTimeout(d time.Duration) Option {
	return func(o *options) error {
		o.closeTimeout = d
		return nil
	}
}

// WithMaxFrameBytes sets the maximum protobuf frame payload size in bytes
// (default tcp.DefaultMaxFrameBytes). Align with gateway TCP_MAX_FRAME_BYTES.
func WithMaxFrameBytes(n uint32) Option {
	return func(o *options) error {
		o.maxFrameBytes = n
		return nil
	}
}

// WithDeliveryBuffer sets the bounded channel capacity for incoming deliveries
// (default 64). When full, the read loop applies TCP backpressure.
func WithDeliveryBuffer(n int) Option {
	return func(o *options) error {
		o.deliveryBuffer = n
		return nil
	}
}

// WithMaxPendingWrites sets the maximum number of queued outbound ACK writes
// (default 256). Exceeding this bound returns ErrWriteQueueFull.
func WithMaxPendingWrites(n int) Option {
	return func(o *options) error {
		o.maxPendingWrites = n
		return nil
	}
}

// WithDialContext overrides the underlying network dialer used for TCP connections.
func WithDialContext(fn func(ctx context.Context, network, addr string) (net.Conn, error)) Option {
	return func(o *options) error {
		if fn == nil {
			return errors.New("tcpclient: dial function must not be nil")
		}
		o.dialContext = fn
		return nil
	}
}

// WithReconnect enables automatic reconnection in Client.Run using the supplied
// exponential backoff configuration.
func WithReconnect(cfg BackoffConfig) Option {
	return func(o *options) error {
		o.reconnect = true
		o.backoff = cfg
		return nil
	}
}

// WithDefaultReconnect enables automatic reconnection in Client.Run using
// DefaultBackoffConfig.
func WithDefaultReconnect() Option {
	return WithReconnect(DefaultBackoffConfig())
}

// WithOnConnect registers a hook invoked after each successful Ready handshake
// in Client.Run.
func WithOnConnect(fn func(sessionID string)) Option {
	return func(o *options) error {
		o.onConnect = fn
		return nil
	}
}

// WithOnDisconnect registers a hook invoked when an established session ends
// in Client.Run.
func WithOnDisconnect(fn func(sessionID string, err error)) Option {
	return func(o *options) error {
		o.onDisconnect = fn
		return nil
	}
}

// WithOnReconnectError registers a hook invoked when a reconnect attempt fails
// and a backoff delay is scheduled in Client.Run.
func WithOnReconnectError(fn func(attempt int, err error, nextDelay time.Duration)) Option {
	return func(o *options) error {
		o.onReconnectError = fn
		return nil
	}
}
