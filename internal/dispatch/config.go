package dispatch

import (
	"fmt"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

type PublishConfig struct {
	Limits                 domain.Limits
	DefaultAckTimeout      time.Duration
	MaxConcurrentPublishes int
	MaxCandidates          int
	MaxTargetMatches       int
}

func DefaultConfig() PublishConfig {
	return PublishConfig{
		Limits:                 domain.DefaultLimits(),
		DefaultAckTimeout:      5 * time.Second,
		MaxConcurrentPublishes: 128,
		MaxCandidates:          10000,
		MaxTargetMatches:       100000,
	}
}

func (c PublishConfig) Validate() error {
	if err := c.Limits.Validate(); err != nil {
		return fmt.Errorf("publish limits: %w", err)
	}
	switch {
	case c.Limits.MaxPayloadBytes > 16<<20 || c.Limits.MaxTargets > 10000 || c.Limits.MaxEventTypeBytes > 4096:
		return fmt.Errorf("%w: publish resource envelope", domain.ErrInvalidLimits)
	case c.Limits.MaxIDBytes < 32 || c.Limits.MaxIDBytes > domain.DefaultLimits().MaxIDBytes:
		return fmt.Errorf("%w: Limits.MaxIDBytes outside supported range", domain.ErrInvalidLimits)
	case c.DefaultAckTimeout <= 0 || c.DefaultAckTimeout > c.Limits.MaxAckTimeout:
		return fmt.Errorf("%w: DefaultAckTimeout outside supported range", domain.ErrInvalidLimits)
	case c.MaxConcurrentPublishes <= 0 || c.MaxConcurrentPublishes > 1024:
		return fmt.Errorf("%w: MaxConcurrentPublishes outside supported range", domain.ErrInvalidLimits)
	case int64(c.Limits.MaxPayloadBytes)*int64(c.MaxConcurrentPublishes) > 256<<20:
		return fmt.Errorf("%w: concurrent publish payload envelope", domain.ErrInvalidLimits)
	case c.MaxCandidates <= 0 || c.MaxCandidates > 100000:
		return fmt.Errorf("%w: MaxCandidates outside supported range", domain.ErrInvalidLimits)
	case c.MaxTargetMatches <= 0 || c.MaxTargetMatches > 1000000 || int64(c.MaxTargetMatches)*int64(c.MaxConcurrentPublishes) > 20000000:
		return fmt.Errorf("%w: MaxTargetMatches outside supported resource envelope", domain.ErrInvalidLimits)
	}
	return nil
}
