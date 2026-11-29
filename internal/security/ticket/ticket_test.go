package ticket

import (
	"bytes"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func keys() KeySet {
	return KeySet{ActiveID: "a", Keys: map[string][]byte{"a": bytes.Repeat([]byte{1}, 32)}}
}
func manager(t *testing.T, c Config) *Manager {
	t.Helper()
	m, e := NewManager(c, keys())
	if e != nil {
		t.Fatal(e)
	}
	return m
}
func mint(t *testing.T, m *Manager) string {
	t.Helper()
	s, _, e := m.Mint("user", domain.TransportTCP, "desktop", "device", 0)
	if e != nil {
		t.Fatal(e)
	}
	return s
}
func verify(t *testing.T, m *Manager, s string, want error) {
	t.Helper()
	_, e := m.Verify(s, domain.TransportTCP)
	if !errors.Is(e, want) {
		t.Fatalf("got %v want %v", e, want)
	}
}
func TestMintVerify(t *testing.T) {
	m := manager(t, DefaultConfig())
	s := mint(t, m)
	if _, e := m.Verify(s, domain.TransportWebSocket); !errors.Is(e, domain.ErrTicketInvalid) {
		t.Fatal(e)
	}
	c, e := m.Verify(s, domain.TransportTCP)
	if e != nil || c.UserID != "user" || c.DeviceID != "device" || c.ClientKind != "desktop" || c.Version != Version || c.KeyID != "a" {
		t.Fatalf("%+v %v", c, e)
	}
	verify(t, m, s, domain.ErrTicketReplay)
}
func TestConcurrentConsume(t *testing.T) {
	m := manager(t, DefaultConfig())
	s := mint(t, m)
	var ok atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, e := m.Verify(s, domain.TransportTCP)
			if e == nil {
				ok.Add(1)
			} else if !errors.Is(e, domain.ErrTicketReplay) {
				t.Error(e)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 1 {
		t.Fatal(ok.Load())
	}
}
func TestCapacityExpiryRollback(t *testing.T) {
	c := DefaultConfig()
	c.MaxConsumed = 1
	m := manager(t, c)
	now := time.Unix(100000, 0)
	m.now = func() time.Time { return now }
	m.elapsed = func() time.Duration { return 0 }
	a, b := mint(t, m), mint(t, m)
	verify(t, m, a, nil)
	verify(t, m, b, domain.ErrCapacity)
	verify(t, m, a, domain.ErrTicketReplay)
	now = now.Add(c.DefaultTTL)
	if m.PurgeExpired() != 1 {
		t.Fatal("purge")
	}
	verify(t, m, a, domain.ErrTicketExpired)
	now = now.Add(-c.DefaultTTL)
	verify(t, m, a, domain.ErrTicketExpired)
	verify(t, m, mint(t, m), nil)
}
func TestRotate(t *testing.T) {
	m := manager(t, DefaultConfig())
	a := mint(t, m)
	k := keys()
	k.Keys["b"] = bytes.Repeat([]byte{2}, 32)
	k.ActiveID = "b"
	if e := m.Rotate(k); e != nil {
		t.Fatal(e)
	}
	k.Keys["b"][0] = 99
	b := mint(t, m)
	verify(t, m, a, nil)
	verify(t, m, b, nil)
	old := keys()
	old.Keys["b"] = bytes.Repeat([]byte{2}, 32)
	old.ActiveID = "b"
	delete(old.Keys, "a")
	if e := m.Rotate(old); e != nil {
		t.Fatal(e)
	}
	verify(t, m, a, domain.ErrTicketInvalid)
	old.Keys["b"][0] = 3
	if m.Rotate(old) == nil {
		t.Fatal("key ID reused")
	}
}
func TestTamperingAndMalformed(t *testing.T) {
	m := manager(t, DefaultConfig())
	s := mint(t, m)
	p := strings.Split(s, ".")
	for _, bad := range []string{"", s + ".", "v2." + strings.Join(p[1:], "."), "v1.unknown." + strings.Join(p[2:], "."), strings.Join(p[:3], ".") + "." + strings.Repeat("A", 43), strings.Repeat("x", 9000), s + "\n"} {
		verify(t, m, bad, domain.ErrTicketInvalid)
	}
	verify(t, m, s, nil)
}
func TestInvalidMint(t *testing.T) {
	m := manager(t, DefaultConfig())
	for _, ttl := range []time.Duration{-1, time.Millisecond, 10 * time.Minute} {
		if _, _, e := m.Mint("u", domain.TransportTCP, "", "", ttl); e == nil {
			t.Fatal(ttl)
		}
	}
	for _, u := range []string{"", "a\n", strings.Repeat("a", 129), string([]byte{255})} {
		if _, _, e := m.Mint(u, domain.TransportTCP, "", "", 0); e == nil {
			t.Fatal("invalid user")
		}
	}
	if _, _, e := m.Mint("u", "unknown", "", "", 0); e == nil {
		t.Fatal("transport")
	}
}
func TestReuse(t *testing.T) {
	c := DefaultConfig()
	c.AllowReuse = true
	m := manager(t, c)
	s := mint(t, m)
	verify(t, m, s, nil)
	verify(t, m, s, nil)
}
func TestFutureTicket(t *testing.T) {
	a, b := manager(t, DefaultConfig()), manager(t, DefaultConfig())
	now := time.Unix(100000, 0)
	b.epoch = a.epoch // isolate the timestamp check from instance binding
	a.now = func() time.Time { return now.Add(time.Minute) }
	b.now = func() time.Time { return now }
	verify(t, b, mint(t, a), domain.ErrTicketInvalid)
}
func TestConfig(t *testing.T) {
	c := DefaultConfig()
	c.DefaultTTL = time.Millisecond
	if _, e := NewManager(c, keys()); e == nil {
		t.Fatal("TTL")
	}
	if _, e := NewManager(DefaultConfig(), KeySet{}); e == nil {
		t.Fatal("keys")
	}
}
func FuzzVerify(f *testing.F) {
	cfg := DefaultConfig()
	cfg.AllowReuse = true
	m, err := NewManager(cfg, keys())
	if err != nil {
		f.Fatal(err)
	}
	m.now = func() time.Time { return time.Unix(100000, 0) }
	m.elapsed = func() time.Duration { return 0 }
	m.epoch = [32]byte{1} // deterministic test-only epoch shared by fuzz workers
	valid, claims, err := m.Mint("user", domain.TransportTCP, "desktop", "device", 0)
	if err != nil {
		f.Fatal(err)
	}
	f.Add("")
	f.Add("v1.a.A.A")
	f.Add(valid)
	f.Add(valid + ".")
	f.Fuzz(func(t *testing.T, s string) {
		c, err := m.Verify(s, domain.TransportTCP)
		if err != nil {
			if c != (domain.TicketClaims{}) {
				t.Fatal("claims returned for invalid token")
			}
			return
		}
		// Fuzz workers mint their own seed, with an independent random nonce.
		c.Nonce = claims.Nonce
		if c != claims {
			t.Fatal("unexpected authenticated claims")
		}
	})
}

func TestCheckDoesNotConsumeAndVerifyRemainsAtomic(t *testing.T) {
	m := manager(t, DefaultConfig())
	token := mint(t, m)
	for i := 0; i < 2; i++ {
		if err := m.Check(token, domain.TransportTCP); err != nil {
			t.Fatal(err)
		}
	}
	if len(m.replay.used) != 0 {
		t.Fatal("Check consumed ticket")
	}
	verify(t, m, token, nil)
	if err := m.Check(token, domain.TransportTCP); !errors.Is(err, domain.ErrTicketReplay) {
		t.Fatalf("Check after Verify: %v", err)
	}
	verify(t, m, token, domain.ErrTicketReplay)
}

func TestRotateRejectsRetiredKeyDuringValidityWindow(t *testing.T) {
	cfg := DefaultConfig()
	m := manager(t, cfg)
	now := time.Unix(100000, 0)
	m.now = func() time.Time { return now }
	m.elapsed = func() time.Duration { return 0 }
	token := mint(t, m)
	next := KeySet{ActiveID: "b", Keys: map[string][]byte{"b": bytes.Repeat([]byte{2}, 32)}}
	if err := m.Rotate(next); err != nil {
		t.Fatal(err)
	}
	if err := m.Rotate(keys()); err == nil {
		t.Fatal("retired key reactivated")
	}
	verify(t, m, token, domain.ErrTicketInvalid)
	now = now.Add(cfg.MaxTTL + cfg.ClockSkew)
	if err := m.Rotate(keys()); err != nil {
		t.Fatal(err)
	}
	verify(t, m, token, domain.ErrTicketExpired)
}

func TestCheckDoesNotReserveReplayCapacity(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxConsumed = 1
	m := manager(t, cfg)
	a, b := mint(t, m), mint(t, m)
	if err := m.Check(a, domain.TransportTCP); err != nil {
		t.Fatal(err)
	}
	verify(t, m, b, nil)
	if err := m.Check(a, domain.TransportTCP); !errors.Is(err, domain.ErrCapacity) {
		t.Fatal(err)
	}
}
