package domain

import "time"

// Limits defines the resource bounds used when validating publication requests.
// String and payload lengths are measured in bytes, not Unicode code points.
type Limits struct {
	MaxIDBytes        int
	MaxEventTypeBytes int
	MaxPayloadBytes   int
	MaxTargets        int
	MaxAckTimeout     time.Duration
}

func DefaultLimits() Limits {
	return Limits{
		MaxIDBytes:        128,
		MaxEventTypeBytes: 128,
		MaxPayloadBytes:   64 * 1024,
		MaxTargets:        1000,
		MaxAckTimeout:     30 * time.Second,
	}
}
