package connection

import (
	"fmt"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
	"github.com/tomasmaciej/ackrelay/internal/session"
)

// Config holds connection limits and timeouts. Use DefaultConfig as a base and
// Validate (called by NewGate) before use.
type Config struct {
	// MaxConnections bounds established plus in-handshake connections.
	MaxConnections int
	// MaxHandshakes bounds connections that have been admitted but have not yet
	// finished their handshake. It is only meaningful when it is lower than
	// MaxConnections.
	MaxHandshakes int

	HandshakeTimeout  time.Duration
	WriteTimeout      time.Duration
	HeartbeatInterval time.Duration
	HeartbeatTimeout  time.Duration

	// MaxAcksPerSecond and AckBurst bound application ACKs.
	MaxAcksPerSecond                             int
	AckBurst                                     int
	MaxInboundBytesPerSecond                     int
	InboundByteBurst                             int
	MaxControlFramesPerSecond, ControlFrameBurst int
	Traffic                                      *TrafficBudget
	Peer                                         *TrafficPeer // Per-connection runtime source scope; not a file setting.
	IOObserver                                   IOObserver
	Session                                      session.Config
}

// DefaultConfig returns production-oriented defaults.
func DefaultConfig() Config {
	return Config{
		MaxConnections:           10000,
		MaxHandshakes:            128,
		HandshakeTimeout:         5 * time.Second,
		WriteTimeout:             5 * time.Second,
		HeartbeatInterval:        20 * time.Second,
		HeartbeatTimeout:         10 * time.Second,
		MaxAcksPerSecond:         10000,
		AckBurst:                 1024,
		MaxInboundBytesPerSecond: 1 << 20, InboundByteBurst: 2 << 20,
		MaxControlFramesPerSecond: 32, ControlFrameBurst: 64,
		Session: session.DefaultConfig(),
	}
}

// Validate reports the first invalid field. Errors wrap domain.ErrInvalidLimits.
func (c Config) Validate() error {
	switch {
	case c.MaxConnections <= 0 || c.MaxConnections > 100000:
		return invalid("MaxConnections")
	case c.MaxHandshakes <= 0 || c.MaxHandshakes > 4096:
		return invalid("MaxHandshakes")
	case c.MaxHandshakes > c.MaxConnections:
		return fmt.Errorf("%w: MaxHandshakes exceeds MaxConnections", domain.ErrInvalidLimits)
	case c.MaxInboundBytesPerSecond <= 0 || c.MaxInboundBytesPerSecond > 64<<20 || c.InboundByteBurst <= 0 || c.InboundByteBurst > 64<<20:
		return invalid("inbound byte rate/burst (maximum 64 MiB)")
	case c.MaxControlFramesPerSecond < 1 || c.MaxControlFramesPerSecond > 100000 || c.ControlFrameBurst < 1 || c.ControlFrameBurst > 100000:
		return invalid("control frame rate/burst")
	case c.HandshakeTimeout <= 0:
		return invalid("HandshakeTimeout")
	}
	if err := c.Session.Validate(); err != nil {
		return err
	}
	return c.validateRuntime()
}

// validateRuntime checks the subset of fields that Run depends on.
func (c Config) validateRuntime() error {
	switch {
	case c.MaxAcksPerSecond <= 0 || c.AckBurst <= 0 || c.MaxAcksPerSecond > 100000 || c.AckBurst > 100000:
		return fmt.Errorf("%w: ACK rate and burst must be in [1,100000]", domain.ErrInvalidLimits)
	case c.WriteTimeout <= 0:
		return invalid("WriteTimeout")
	case c.HeartbeatInterval <= 0:
		return invalid("HeartbeatInterval")
	case c.HeartbeatTimeout <= 0:
		return invalid("HeartbeatTimeout")
	}
	return nil
}

func invalid(field string) error {
	return fmt.Errorf("%w: %s must be > 0", domain.ErrInvalidLimits, field)
}
