package ack

import (
	"errors"
	"testing"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func TestConfig_RejectsInvalidLimits(t *testing.T) {
	for _, tc := range []struct {
		name       string
		invalidate func(*Config)
	}{
		{"attempts", func(c *Config) { c.MaxAttempts = 0 }},
		{"sessions per attempt", func(c *Config) { c.MaxSessionsPerAttempt = 0 }},
		{"pending sessions", func(c *Config) { c.MaxPendingSessions = 0 }},
		{"identifier bytes", func(c *Config) { c.MaxIDBytes = 0 }},
		{"timeout", func(c *Config) { c.MaxTimeout = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			tc.invalidate(&cfg)
			if _, err := NewTracker(cfg); !errors.Is(err, domain.ErrInvalidLimits) {
				t.Fatalf("want invalid limits, got %v", err)
			}
		})
	}
}
