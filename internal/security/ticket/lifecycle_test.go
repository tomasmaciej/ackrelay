package ticket

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func TestTicketsBoundToManagerLifetime(t *testing.T) {
	a, b := manager(t, DefaultConfig()), manager(t, DefaultConfig())
	token := mint(t, a)
	verify(t, b, token, domain.ErrTicketInvalid)
	verify(t, a, token, nil)
	verify(t, b, token, domain.ErrTicketInvalid)
	verify(t, a, token, domain.ErrTicketReplay)
	if b.Stats().RejectedInvalid != 2 || a.Stats().Verified != 1 || a.Stats().RejectedReplay != 1 {
		t.Fatal(a.Stats(), b.Stats())
	}
}
func TestClockAdvancesThroughRollback(t *testing.T) {
	cfg := DefaultConfig()
	cfg.AllowReuse = true
	m := manager(t, cfg)
	start := time.Date(2026, 1, 1, 12, 0, 0, 999000000, time.UTC)
	wall, elapsed := start, time.Duration(0)
	m.now = func() time.Time { return wall }
	m.elapsed = func() time.Duration { return elapsed }
	token, claims, err := m.Mint("u", domain.TransportTCP, "", "", time.Second)
	if err != nil || !claims.ExpiresAt.Equal(start.Add(time.Second)) {
		t.Fatal(claims, err)
	}
	elapsed = 999 * time.Millisecond
	wall = start.Add(-time.Hour)
	verify(t, m, token, nil)
	elapsed = time.Second
	wall = wall.Add(time.Millisecond)
	verify(t, m, token, domain.ErrTicketExpired)
	elapsed = 2 * time.Second
	wall = start.Add(-2 * time.Hour)
	verify(t, m, token, domain.ErrTicketExpired)
}
func TestTicketSizeCapacityCoversWorstCase(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxTokenBytes = 256
	if _, err := NewManager(cfg, keys()); !errors.Is(err, domain.ErrInvalidLimits) {
		t.Fatal(err)
	}
	cfg.MaxTokenBytes = minimumTokenCapacity(cfg.MaxIDBytes)
	key := strings.Repeat("k", 64)
	ks := KeySet{ActiveID: key, Keys: map[string][]byte{key: make([]byte, 32)}}
	m, err := NewManager(cfg, ks)
	if err != nil {
		t.Fatal(err)
	}
	identity := strings.Repeat("<", cfg.MaxIDBytes)
	token, _, err := m.Mint(identity, domain.TransportWebSocket, domain.ClientKind(identity), identity, cfg.MaxTTL)
	if err != nil || len(token) > cfg.MaxTokenBytes {
		t.Fatal(len(token), err)
	}
	if _, err := m.Verify(token, domain.TransportWebSocket); err != nil {
		t.Fatal(err)
	}
	cfg.MaxTokenBytes--
	if err := cfg.Validate(); !errors.Is(err, domain.ErrInvalidLimits) {
		t.Fatal(err)
	}
}
func TestRetiredKeyHistoryFailsClosedAtCapacity(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxKeys = 1
	m := manager(t, cfg)
	now := time.Unix(100000, 0)
	m.now = func() time.Time { return now }
	m.elapsed = func() time.Duration { return 0 }
	for i := 0; i < maxRetiredKeys; i++ {
		id := fmt.Sprintf("k%d", i)
		if err := m.Rotate(KeySet{ActiveID: id, Keys: map[string][]byte{id: make([]byte, 32)}}); err != nil {
			t.Fatal(i, err)
		}
	}
	token := mint(t, m)
	next := KeySet{ActiveID: "next", Keys: map[string][]byte{"next": make([]byte, 32)}}
	if err := m.Rotate(next); !errors.Is(err, domain.ErrCapacity) {
		t.Fatal(err)
	}
	verify(t, m, token, nil)
	now = now.Add(cfg.MaxTTL + cfg.ClockSkew)
	if err := m.Rotate(next); err != nil {
		t.Fatal(err)
	}
}
