package connection

import (
	"errors"
	"testing"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func TestAckLimiterBurstAndRefill(t *testing.T) {
	now := time.Unix(1000, 0)
	l := newAckLimiter(2, 3, now)
	for i := 0; i < 3; i++ {
		if !l.allow(now) {
			t.Fatal("burst prematurely rejected")
		}
	}
	if l.allow(now) || l.allow(now.Add(250*time.Millisecond)) {
		t.Fatal("extra token admitted")
	}
	if !l.allow(now.Add(500*time.Millisecond)) || l.allow(now.Add(500*time.Millisecond)) {
		t.Fatal("incorrect refill")
	}
	later := now.Add(time.Hour)
	for i := 0; i < 3; i++ {
		if !l.allow(later) {
			t.Fatal("burst was not restored")
		}
	}
	if l.allow(later) || l.allow(now) {
		t.Fatal("burst exceeded or clock moved backwards")
	}
}

func TestAckLimiterDisabledAndInvalidConfig(t *testing.T) {
	now := time.Unix(1000, 0)
	l := newAckLimiter(0, 0, now)
	for i := 0; i < 10000; i++ {
		if !l.allow(now) {
			t.Fatal("disabled limiter rejected ACK")
		}
	}
	c := DefaultConfig()
	c.AckBurst = 0
	if !errors.Is(c.Validate(), domain.ErrInvalidLimits) {
		t.Fatal("inconsistent ACK rate accepted")
	}
	c.MaxAcksPerSecond = 0
	if !errors.Is(c.Validate(), domain.ErrInvalidLimits) {
		t.Fatal("disabled limiter accepted")
	}
}

func TestAckRateRuntimeContract(t *testing.T) {
	for _, tc := range []struct {
		rate, burst int
		valid       bool
	}{{0, 0, false}, {0, 1, false}, {1, 0, false}, {-1, 1, false}, {1, -1, false}, {1, 1, true}, {100001, 1, false}} {
		c := DefaultConfig()
		c.MaxAcksPerSecond, c.AckBurst = tc.rate, tc.burst
		if got := c.Validate() == nil; got != tc.valid {
			t.Errorf("rate=%d burst=%d valid=%v", tc.rate, tc.burst, got)
		}
	}
}
