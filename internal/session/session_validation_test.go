package session

import (
	"errors"
	"testing"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func TestNew_RejectsInvalidSessionConfiguration(t *testing.T) {
	i := domain.SessionInfo{ID: "s", UserID: "u", Transport: domain.TransportTCP}
	if _, e := New(i, Config{}); !errors.Is(e, domain.ErrInvalidLimits) {
		t.Fatal(e)
	}
	bad := i
	bad.ID = ""
	if _, e := New(bad, DefaultConfig()); !errors.Is(e, domain.ErrInvalidRecipients) {
		t.Fatal(e)
	}
	bad = i
	bad.Transport = "unknown"
	if _, e := New(bad, DefaultConfig()); !errors.Is(e, domain.ErrInvalidTransport) {
		t.Fatal(e)
	}
}
