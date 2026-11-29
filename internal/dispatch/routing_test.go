package dispatch

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func TestRouting_OverlapsAndOrder(t *testing.T) {
	s, _, r := setup(t, DefaultConfig())
	add(t, r, "z", "mobile")
	add(t, r, "a", "desktop")
	route, err := s.resolve(context.Background(), []domain.Target{{UserID: "u", SessionID: "z"}, {UserID: "u"}, {UserID: "u", DeviceID: "mobile"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := route.sessionIDs(); !reflect.DeepEqual(got, []string{"a", "z"}) {
		t.Fatal(got)
	}
	want := [][]string{{"z"}, {"a", "z"}, {"z"}}
	for i, members := range route.members {
		var ids []string
		for _, n := range members {
			ids = append(ids, route.candidates[n].id)
		}
		if !reflect.DeepEqual(ids, want[i]) {
			t.Fatal(ids, want[i])
		}
	}
}

func TestRouting_TargetMatchLimitBeforeEnqueue(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxTargetMatches = 2
	s, _, r := setup(t, cfg)
	a := add(t, r, "a", "desktop")
	b := add(t, r, "b", "mobile")
	req := request(domain.DeliveryModeBestEffort)
	req.Targets = append(req.Targets, domain.Target{UserID: "u", DeviceID: "mobile"})
	if _, err := s.Publish(context.Background(), req); !errors.Is(err, domain.ErrCapacity) {
		t.Fatal(err)
	}
	if n, _ := a.Pending(); n != 0 {
		t.Fatal("partial enqueue")
	}
	if n, _ := b.Pending(); n != 0 {
		t.Fatal("partial enqueue")
	}
}
