package connection

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func TestRPCReservedAdministrativeSlots(t *testing.T) {
	if _, err := NewRPCAdmission(1, DefaultRPCLimits()); err == nil {
		t.Fatal("no reserved admin capacity")
	}
	for _, total := range []int{2, 4, 256} {
		t.Run(map[int]string{2: "minimum", 4: "small", 256: "default"}[total], func(t *testing.T) {
			a, err := NewRPCAdmission(total, DefaultRPCLimits())
			if err != nil {
				t.Fatal(err)
			}
			var leases []*RPCLease
			acquire := func(m RPCMethod) bool {
				ctx, cancel := context.WithCancel(context.Background())
				l, err := a.Acquire(ctx, m, cancel)
				if err != nil {
					cancel()
					if !errors.Is(err, domain.ErrCapacity) {
						t.Fatal(err)
					}
					return false
				}
				if !l.Begin() {
					t.Fatal("lease not started")
				}
				leases = append(leases, l)
				return true
			}
			for _, m := range []RPCMethod{RPCPublish, RPCMintTicket, RPCPresence} {
				for acquire(m) {
				}
			}
			if a.Snapshot().Active > total-a.Snapshot().AdminReserve {
				t.Fatal(a.Snapshot())
			}
			if !acquire(RPCHealth) {
				t.Fatal("no health reserve")
			}
			if total >= 3 && !acquire(RPCDisconnect) {
				t.Fatal("no disconnect reserve")
			}
			for _, l := range leases {
				l.End(false)
			}
			if a.Snapshot().Active != 0 {
				t.Fatal(a.Snapshot())
			}
		})
	}
}
func TestTrafficIsolationAndSeparatePreAuthPool(t *testing.T) {
	b, err := NewTrafficBudget(TrafficConfig{BytesRate: 800, BytesBurst: 800, ACKRate: 1, ACKBurst: 4, ControlRate: 1, ControlBurst: 4, SourceSharePercent: 25})
	if err != nil {
		t.Fatal(err)
	}
	p, q := b.newPeer(time.Now()), b.newPeer(time.Now())
	if !b.AllowPeer(p, TrafficACK, 1) || b.AllowPeer(p, TrafficACK, 1) || !b.AllowPeer(q, TrafficACK, 1) {
		t.Fatal("source exhaustion affected independent source")
	}
	if !b.Allow(TrafficPreAuthBytes, 100) || b.Allow(TrafficPreAuthBytes, 101) || !b.Allow(TrafficBytes, 700) {
		t.Fatal("pre-auth exhausted established capacity")
	}
	s := b.Snapshot()
	if s.SourceRejected[TrafficACK] != 1 || s.Rejected[TrafficACK] != 0 {
		t.Fatal(s)
	}
}
func TestRefilledIdleSourceCanBeReclaimed(t *testing.T) {
	cfg := DefaultSourceConfig()
	cfg.MaxSources = 1
	cfg.Rate = 1
	cfg.Burst = 2
	table := newSourceTable(cfg)
	now := time.Unix(100, 0)
	addr := func(ip string) net.Addr { return &net.TCPAddr{IP: net.ParseIP(ip)} }
	a, r := table.acquire(addr("192.0.2.1"), now, true)
	if r != sourceAllowed {
		t.Fatal(r)
	}
	table.release(a, true, now)
	if _, r := table.acquire(addr("192.0.2.2"), now, true); r != sourceTableFull {
		t.Fatal("depleted entry evicted", r)
	}
	b, r := table.acquire(addr("192.0.2.2"), now.Add(2*time.Second), true)
	if r != sourceAllowed || len(table.entries) != 1 {
		t.Fatal(r, len(table.entries))
	}
	table.release(b, true, now.Add(2*time.Second))
}
func TestPacedReadHonorsDeadlineAndClose(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	c := &limitedConn{Conn: a, closedCh: make(chan struct{}), deadlineChanged: make(chan struct{})}
	if err := c.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := c.waitReadReservation(time.Now().Add(time.Second)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	close(c.closedCh)
	if err := c.waitReadReservation(time.Now().Add(time.Second)); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}
