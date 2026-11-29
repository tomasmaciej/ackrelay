package dispatch

import (
	"errors"
	"testing"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func TestPublishConfig_Validate(t *testing.T) {
	if err := DefaultConfig().Validate(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*PublishConfig)
	}{
		{"limits", func(c *PublishConfig) { c.Limits.MaxTargets = 0 }},
		{"id minimum", func(c *PublishConfig) { c.Limits.MaxIDBytes = 31 }},
		{"id maximum", func(c *PublishConfig) { c.Limits.MaxIDBytes = domain.DefaultLimits().MaxIDBytes + 1 }},
		{"zero timeout", func(c *PublishConfig) { c.DefaultAckTimeout = 0 }},
		{"excess timeout", func(c *PublishConfig) { c.DefaultAckTimeout = c.Limits.MaxAckTimeout + time.Nanosecond }},
		{"concurrency", func(c *PublishConfig) { c.MaxConcurrentPublishes = 0 }},
		{"candidates", func(c *PublishConfig) { c.MaxCandidates = 0 }},
		{"matches", func(c *PublishConfig) { c.MaxTargetMatches = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := DefaultConfig()
			tc.change(&c)
			if err := c.Validate(); !errors.Is(err, domain.ErrInvalidLimits) {
				t.Fatal(err)
			}
		})
	}
}
