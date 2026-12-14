package ticket

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

type Config struct {
	DefaultTTL, MaxTTL, ClockSkew                                   time.Duration
	MaxTokenBytes, MaxIDBytes, MaxConsumed, MaxRevocations, MaxKeys int
	AllowReuse                                                      bool // Explicit opt-out of single-use credentials.
}

func DefaultConfig() Config {
	return Config{
		DefaultTTL:     30 * time.Second,
		MaxTTL:         5 * time.Minute,
		ClockSkew:      2 * time.Second,
		MaxTokenBytes:  8192,
		MaxIDBytes:     128,
		MaxConsumed:    100000,
		MaxRevocations: 100000,
		MaxKeys:        8,
	}
}

type KeySet struct {
	ActiveID string
	Keys     map[string][]byte
}

func (c Config) Validate() error {
	var field string
	switch {
	case c.DefaultTTL < time.Second || c.DefaultTTL%time.Second != 0:
		field = "DefaultTTL"
	case c.MaxTTL < c.DefaultTTL || c.MaxTTL > 24*time.Hour || c.MaxTTL%time.Second != 0:
		field = "MaxTTL"
	case c.ClockSkew < 0 || c.ClockSkew > time.Minute:
		field = "ClockSkew"
	case c.MaxIDBytes <= 0 || c.MaxIDBytes > 4096:
		field = "MaxIDBytes"
	case c.MaxTokenBytes > 65536 || c.MaxTokenBytes < minimumTokenCapacity(c.MaxIDBytes):
		field = "MaxTokenBytes"
	case c.MaxConsumed <= 0 || c.MaxConsumed > 1000000:
		field = "MaxConsumed"
	case c.MaxRevocations <= 0 || c.MaxRevocations > 1000000:
		field = "MaxRevocations"
	case c.MaxKeys <= 0 || c.MaxKeys > 64:
		field = "MaxKeys"
	default:
		return nil
	}
	return fmt.Errorf("%w: ticket.%s", domain.ErrInvalidLimits, field)
}

// minimumTokenCapacity covers all permitted identities, key IDs and RFC3339Nano timestamps.
func minimumTokenCapacity(maxID int) int {
	text := strings.Repeat("<", maxID) // JSON escapes each byte to six bytes.
	key := strings.Repeat("k", 64)
	stamp := time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)
	c := domain.TicketClaims{Version: Version, KeyID: key, UserID: text, DeviceID: text, ClientKind: domain.ClientKind(text), Transport: domain.TransportWebSocket, IssuedAt: stamp, ExpiresAt: stamp, Nonce: strings.Repeat("n", 32)}
	raw, err := json.Marshal(c)
	if err != nil {
		panic(err)
	} // all fields above are valid by construction
	return len("v1.") + len(key) + 1 + encoding.EncodedLen(len(raw)) + 1 + encoding.EncodedLen(32)
}

func (k KeySet) Validate(max int) error {
	if len(k.Keys) == 0 || len(k.Keys) > max || !validKeyID(k.ActiveID) {
		return fmt.Errorf("invalid ticket key set")
	}
	for id, key := range k.Keys {
		if !validKeyID(id) || len(key) < 32 || len(key) > 1024 {
			return fmt.Errorf("invalid ticket key")
		}
	}
	if _, ok := k.Keys[k.ActiveID]; !ok {
		return fmt.Errorf("active ticket key missing")
	}
	return nil
}
