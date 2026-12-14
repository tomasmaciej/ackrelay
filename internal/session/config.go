package session

import (
	"fmt"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

type Config struct {
	QueueSize int
	// MaxQueuedBytes limits queued delivery data, not total session memory.
	MaxQueuedBytes int
	// MaxIDBytes bounds session, user, device and client-kind identifiers.
	// Zero selects domain.DefaultLimits().MaxIDBytes.
	MaxIDBytes int
	// Budget is injected by app and shared by both transports.
	Budget *Budget
}

func DefaultConfig() Config {
	return Config{
		QueueSize:      64,
		MaxQueuedBytes: 4 << 20,
		MaxIDBytes:     domain.DefaultLimits().MaxIDBytes,
	}
}

func (c Config) Validate() error {
	if c.QueueSize <= 0 || c.QueueSize > 1024 {
		return fmt.Errorf("%w: Session.QueueSize must be in [1,1024]", domain.ErrInvalidLimits)
	}
	if c.MaxQueuedBytes <= 0 || c.MaxQueuedBytes > 64<<20 {
		return fmt.Errorf("%w: Session.MaxQueuedBytes must be in [1,64 MiB]", domain.ErrInvalidLimits)
	}
	if c.MaxIDBytes < 0 || c.MaxIDBytes > 4096 {
		return fmt.Errorf("%w: Session.MaxIDBytes must be in [0,4096]", domain.ErrInvalidLimits)
	}
	return nil
}

func (c Config) limits() domain.Limits {
	l := domain.DefaultLimits()
	if c.MaxIDBytes > 0 {
		l.MaxIDBytes = c.MaxIDBytes
	}
	return l
}
