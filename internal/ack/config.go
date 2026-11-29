package ack

import (
	"fmt"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

type Config struct {
	MaxAttempts           int
	MaxSessionsPerAttempt int
	// MaxPendingSessions bounds reserved attempt-session pairs.
	MaxPendingSessions int
	MaxIDBytes         int
	MaxTimeout         time.Duration
}

func DefaultConfig() Config {
	return Config{
		MaxAttempts:           1024,
		MaxSessionsPerAttempt: 10000,
		MaxPendingSessions:    100000,
		MaxIDBytes:            128,
		MaxTimeout:            30 * time.Second,
	}
}

func (c Config) Validate() error {
	switch {
	case c.MaxAttempts <= 0 || c.MaxAttempts > 4096:
		return fmt.Errorf("%w: MaxAttempts must be positive", domain.ErrInvalidLimits)
	case c.MaxSessionsPerAttempt <= 0 || c.MaxSessionsPerAttempt > 100000:
		return fmt.Errorf("%w: MaxSessionsPerAttempt must be positive", domain.ErrInvalidLimits)
	case c.MaxPendingSessions <= 0 || c.MaxPendingSessions > 1000000:
		return fmt.Errorf("%w: MaxPendingSessions must be positive", domain.ErrInvalidLimits)
	case c.MaxIDBytes < 32 || c.MaxIDBytes > 4096:
		return fmt.Errorf("%w: MaxIDBytes must be positive", domain.ErrInvalidLimits)
	case c.MaxTimeout <= 0:
		return fmt.Errorf("%w: MaxTimeout must be positive", domain.ErrInvalidLimits)
	}
	return nil
}
