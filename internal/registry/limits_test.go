package registry

import (
	"errors"
	"strings"
	"testing"

	"github.com/tomasmaciej/ackrelay/internal/domain"
	"github.com/tomasmaciej/ackrelay/internal/session"
)

func TestRegistryEnforcesConfiguredMaxIDBytes(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxIDBytes = 32
	r, err := New(cfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stop(t, r)

	validID := strings.Repeat("a", 32)
	tooLong := strings.Repeat("a", 33)

	sValid := makeS(t, validID, validID, validID)
	if err := r.Register(sValid); err != nil {
		t.Fatalf("boundary register failed: %v", err)
	}

	sTooLong, err := session.New(domain.SessionInfo{
		ID:        "s2",
		UserID:    tooLong,
		Transport: domain.TransportTCP,
	}, session.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer sTooLong.Close(domain.CloseNormal)
	if err := r.Register(sTooLong); !errors.Is(err, domain.ErrInvalidRecipients) {
		t.Fatalf("oversized session accepted by registry: %v", err)
	}

	badTarget := domain.Target{UserID: tooLong}
	if _, err := r.Resolve(badTarget); !errors.Is(err, domain.ErrInvalidRecipients) {
		t.Fatalf("Resolve accepted oversized target: %v", err)
	}
	if _, err := r.ResolveMany([]domain.Target{badTarget}, 10); !errors.Is(err, domain.ErrInvalidRecipients) {
		t.Fatalf("ResolveMany accepted oversized target: %v", err)
	}
	if _, err := r.Disconnect(badTarget); !errors.Is(err, domain.ErrInvalidRecipients) {
		t.Fatalf("Disconnect accepted oversized target: %v", err)
	}
	if _, err := r.Presence(domain.PresenceRequest{Target: badTarget}); !errors.Is(err, domain.ErrInvalidRecipients) {
		t.Fatalf("Presence accepted oversized target: %v", err)
	}

	// Page token cursor exceeding configured MaxIDBytes is rejected.
	badCursor, err := encodePageToken(domain.Target{UserID: validID}, tooLong)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Presence(domain.PresenceRequest{Target: domain.Target{UserID: validID}, PageToken: badCursor}); !errors.Is(err, domain.ErrInvalidPageToken) {
		t.Fatalf("Presence accepted oversized cursor: %v", err)
	}

	for _, bad := range []int{-1, 4097} {
		c := DefaultConfig()
		c.MaxIDBytes = bad
		if _, err := New(c, nil, nil); !errors.Is(err, domain.ErrInvalidLimits) {
			t.Fatalf("invalid MaxIDBytes=%d accepted: %v", bad, err)
		}
	}
}
