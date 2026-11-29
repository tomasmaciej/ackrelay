package registry

import (
	"errors"
	"testing"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func TestConfig_RejectsInvalidLimits(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Config)
	}{
		{"connections", func(c *Config) { c.MaxConnections = 0 }},
		{"per user", func(c *Config) { c.MaxPerUser = 0 }},
		{"default page", func(c *Config) { c.DefaultPageSize = 0 }},
		{"maximum page", func(c *Config) { c.MaxPageSize = c.DefaultPageSize - 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			tc.change(&cfg)
			if _, err := New(cfg, nil, nil); !errors.Is(err, domain.ErrInvalidLimits) {
				t.Fatal(err)
			}
		})
	}
}
