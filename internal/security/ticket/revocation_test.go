package ticket

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func TestRevokeUserAndDeviceScopingUnderFrozenClock(t *testing.T) {
	m := manager(t, DefaultConfig())
	frozen := time.Unix(200000, 0).UTC()
	m.now = func() time.Time { return frozen }
	m.elapsed = func() time.Duration { return 0 }

	// Mint tickets for u1 (dev1, dev2, no-device) and u2 (dev1) at the exact same clock instant.
	u1Dev1, _, err := m.Mint("u1", domain.TransportTCP, "", "dev1", 0)
	if err != nil {
		t.Fatal(err)
	}
	u1Dev2, _, err := m.Mint("u1", domain.TransportWebSocket, "", "dev2", 0)
	if err != nil {
		t.Fatal(err)
	}
	u1Any, _, err := m.Mint("u1", domain.TransportTCP, "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	u2Dev1, _, err := m.Mint("u2", domain.TransportTCP, "", "dev1", 0)
	if err != nil {
		t.Fatal(err)
	}

	// Device-scoped revoke only affects (u1, dev1).
	if err := m.Revoke("u1", "dev1"); err != nil {
		t.Fatal(err)
	}
	if err := m.Check(u1Dev1, domain.TransportTCP); !errors.Is(err, domain.ErrTicketRevoked) {
		t.Fatalf("Check revoked device ticket: %v", err)
	}
	verify(t, m, u1Dev1, domain.ErrTicketRevoked)
	// Revoked tickets must not consume replay capacity.
	if s := m.Stats(); s.Consumed != 0 || s.Revocations != 1 || s.RejectedRevoked != 2 {
		t.Fatalf("unexpected stats after device revoke: %+v", s)
	}

	// Fresh ticket for (u1, dev1) minted immediately after Revoke at the same wall clock is valid.
	u1Dev1Fresh, _, err := m.Mint("u1", domain.TransportTCP, "", "dev1", 0)
	if err != nil {
		t.Fatal(err)
	}
	verify(t, m, u1Dev1Fresh, nil)
	// Other devices and users remain valid.
	verify(t, m, u1Any, nil)
	verify(t, m, u2Dev1, nil)
	if _, err := m.Verify(u1Dev2, domain.TransportWebSocket); err != nil {
		t.Fatalf("unrelated device affected: %v", err)
	}

	// User-wide revoke invalidates all previously minted tickets for u1 regardless of device.
	u1BeforeA, _, err := m.Mint("u1", domain.TransportTCP, "", "devA", 0)
	if err != nil {
		t.Fatal(err)
	}
	u1BeforeEmpty, _, err := m.Mint("u1", domain.TransportWebSocket, "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Revoke("u1", ""); err != nil {
		t.Fatal(err)
	}
	verify(t, m, u1BeforeA, domain.ErrTicketRevoked)
	if _, err := m.Verify(u1BeforeEmpty, domain.TransportWebSocket); !errors.Is(err, domain.ErrTicketRevoked) {
		t.Fatalf("user-wide revoke missed device-less ticket: %v", err)
	}
	u1After, _, err := m.Mint("u1", domain.TransportTCP, "", "devA", 0)
	if err != nil {
		t.Fatal(err)
	}
	verify(t, m, u1After, nil)
}

func TestRevokeAppliesWithAllowReuseAndCheckNotRevoked(t *testing.T) {
	cfg := DefaultConfig()
	cfg.AllowReuse = true
	m := manager(t, cfg)
	token, claims, err := m.Mint("u", domain.TransportTCP, "", "d", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.CheckNotRevoked(claims); err != nil {
		t.Fatalf("CheckNotRevoked before revoke: %v", err)
	}
	if err := m.Revoke("u", "d"); err != nil {
		t.Fatal(err)
	}
	verify(t, m, token, domain.ErrTicketRevoked)
	if err := m.CheckNotRevoked(claims); !errors.Is(err, domain.ErrTicketRevoked) {
		t.Fatalf("CheckNotRevoked after revoke: %v", err)
	}
}

func TestRevokeCapacityExpiryAndRollback(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxRevocations = 2
	m := manager(t, cfg)
	now := time.Unix(300000, 0).UTC()
	m.now = func() time.Time { return now }
	m.elapsed = func() time.Duration { return 0 }

	t1, _, err := m.Mint("u1", domain.TransportTCP, "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Revoke("u1", ""); err != nil {
		t.Fatal(err)
	}
	if err := m.Revoke("u2", ""); err != nil {
		t.Fatal(err)
	}
	// Updating an existing entry succeeds even at capacity.
	if err := m.Revoke("u1", ""); err != nil {
		t.Fatalf("updating existing revocation failed at capacity: %v", err)
	}
	// Adding a new entry fails closed without evicting active revocations.
	if err := m.Revoke("u3", ""); !errors.Is(err, domain.ErrCapacity) {
		t.Fatalf("want ErrCapacity, got %v", err)
	}
	verify(t, m, t1, domain.ErrTicketRevoked)

	// Clock rollback cannot resurrect revoked tickets or expire entries prematurely.
	now = now.Add(-time.Hour)
	verify(t, m, t1, domain.ErrTicketRevoked)
	if err := m.Revoke("u3", ""); !errors.Is(err, domain.ErrCapacity) {
		t.Fatalf("rollback evicted revocation: %v", err)
	}

	// Advance past MaxTTL + ClockSkew: entries purge and capacity recovers; t1 is now expired.
	now = time.Unix(300000, 0).UTC().Add(cfg.MaxTTL + cfg.ClockSkew + time.Second)
	if purged := m.PurgeExpired(); purged != 2 {
		t.Fatalf("purged=%d, want 2", purged)
	}
	if m.Stats().Revocations != 0 {
		t.Fatalf("revocations not cleared: %+v", m.Stats())
	}
	verify(t, m, t1, domain.ErrTicketExpired)
	if err := m.Revoke("u3", ""); err != nil {
		t.Fatalf("revoke after purge: %v", err)
	}
}

func TestRevokeRejectsInvalidIdentifiers(t *testing.T) {
	m := manager(t, DefaultConfig())
	for _, tc := range []struct{ user, device string }{
		{"", ""},
		{"u\n", ""},
		{strings.Repeat("a", 129), ""},
		{"u", "d\x00"},
		{"u", strings.Repeat("d", 129)},
	} {
		if err := m.Revoke(tc.user, tc.device); !errors.Is(err, domain.ErrInvalidRecipients) {
			t.Fatalf("(%q,%q): got %v", tc.user, tc.device, err)
		}
	}
}

func TestRevokeConcurrentAccess(t *testing.T) {
	m := manager(t, DefaultConfig())
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		user := fmt.Sprintf("user-%d", i%3)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				tok, claims, err := m.Mint(user, domain.TransportTCP, "", "dev", 0)
				if err != nil {
					t.Error(err)
					return
				}
				_ = m.Check(tok, domain.TransportTCP)
				_, _ = m.Verify(tok, domain.TransportTCP)
				_ = m.CheckNotRevoked(claims)
				if j%10 == 0 {
					if err := m.Revoke(user, ""); err != nil {
						t.Error(err)
						return
					}
				}
			}
		}()
	}
	wg.Wait()
}
