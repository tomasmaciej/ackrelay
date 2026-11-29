package connection

import (
	"errors"
	"testing"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func TestConfig_Validate(t *testing.T) {
	if err := DefaultConfig().Validate(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*Config)
	}{
		{"connections", func(c *Config) { c.MaxConnections = 0 }},
		{"handshakes", func(c *Config) { c.MaxHandshakes = 0 }},
		{"handshake capacity", func(c *Config) { c.MaxHandshakes = c.MaxConnections + 1 }},
		{"handshake timeout", func(c *Config) { c.HandshakeTimeout = 0 }},
		{"write timeout", func(c *Config) { c.WriteTimeout = 0 }},
		{"heartbeat interval", func(c *Config) { c.HeartbeatInterval = 0 }},
		{"heartbeat timeout", func(c *Config) { c.HeartbeatTimeout = 0 }},
		{"queue size", func(c *Config) { c.Session.QueueSize = 0 }},
		{"queue bytes", func(c *Config) { c.Session.MaxQueuedBytes = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			tc.change(&cfg)
			if !errors.Is(cfg.Validate(), domain.ErrInvalidLimits) {
				t.Fatal("invalid config accepted")
			}
		})
	}
}
