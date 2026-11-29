package registry

import (
	"errors"
	"strings"
	"testing"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func TestPageToken_MaximumEscapedIdentifiers(t *testing.T) {
	id := strings.Repeat("<", domain.DefaultLimits().MaxIDBytes)
	target := domain.Target{UserID: id, DeviceID: id}
	token, err := encodePageToken(target, id)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodePageToken(token, target)
	if err != nil || got.Target != target || got.After != id {
		t.Fatalf("cursor: %+v %v", got, err)
	}
}

func TestPresence_RejectsInvalidPageTokens(t *testing.T) {
	r, err := New(DefaultConfig(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stop(t, r)
	for _, token := range []string{"!", "e30", strings.Repeat("a", maxPageTokenBytes+1)} {
		_, err := r.Presence(domain.PresenceRequest{Target: domain.Target{UserID: "u"}, PageToken: token})
		if !errors.Is(err, domain.ErrInvalidPageToken) {
			t.Fatalf("want invalid page token, got %v", err)
		}
	}
}
