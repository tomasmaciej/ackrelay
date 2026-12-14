package session

import (
	"errors"
	"strings"
	"testing"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func TestSessionEnforcesConfiguredMaxIDBytes(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxIDBytes = 32

	okInfo := domain.SessionInfo{
		ID:         strings.Repeat("s", 32),
		UserID:     strings.Repeat("u", 32),
		DeviceID:   strings.Repeat("d", 32),
		ClientKind: domain.ClientKind(strings.Repeat("k", 32)),
		Transport:  domain.TransportTCP,
	}
	s, err := New(okInfo, cfg)
	if err != nil {
		t.Fatalf("boundary session rejected: %v", err)
	}
	s.Close(domain.CloseNormal)

	tooLongUser := okInfo
	tooLongUser.UserID = strings.Repeat("u", 33)
	if _, err := New(tooLongUser, cfg); !errors.Is(err, domain.ErrInvalidRecipients) {
		t.Fatalf("oversized user accepted: %v", err)
	}

	tooLongKind := okInfo
	tooLongKind.ClientKind = domain.ClientKind(strings.Repeat("k", 33))
	if _, err := New(tooLongKind, cfg); !errors.Is(err, domain.ErrInvalidClientKind) {
		t.Fatalf("oversized client kind accepted: %v", err)
	}

	for _, bad := range []int{-1, 4097} {
		c := DefaultConfig()
		c.MaxIDBytes = bad
		if err := c.Validate(); !errors.Is(err, domain.ErrInvalidLimits) {
			t.Fatalf("invalid MaxIDBytes=%d accepted: %v", bad, err)
		}
	}
}
