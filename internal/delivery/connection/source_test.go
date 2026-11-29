package connection

import (
	"net"
	"testing"
	"time"
)

func TestSourceTableCapacityRateAndExpiry(t *testing.T) {
	cfg := DefaultSourceConfig()
	cfg.MaxConnections, cfg.MaxPending, cfg.Rate, cfg.Burst, cfg.MaxSources = 2, 1, 1, 4, 2
	table := newSourceTable(cfg)
	now := time.Unix(100, 0)
	addr := func(ip string) net.Addr { return &net.TCPAddr{IP: net.ParseIP(ip), Port: 1234} }
	first, reason := table.acquire(addr("192.0.2.1"), now, true)
	if reason != sourceAllowed {
		t.Fatal(reason)
	}
	if _, r := table.acquire(addr("::ffff:192.0.2.1"), now, true); r != sourcePending {
		t.Fatal(r)
	}
	second, r := table.acquire(addr("192.0.2.1"), now, false)
	if r != sourceAllowed || first != second {
		t.Fatal(r)
	}
	if _, r := table.acquire(addr("192.0.2.1"), now, false); r != sourceCapacity {
		t.Fatal(r)
	}
	table.release(first, true, now)
	table.release(second, false, now)
	if _, r := table.acquire(addr("192.0.2.1"), now, true); r != sourceRate {
		t.Fatal(r)
	}
	other, r := table.acquire(addr("192.0.2.2"), now, true)
	if r != sourceAllowed {
		t.Fatal(r)
	}
	if _, r := table.acquire(addr("192.0.2.3"), now, true); r != sourceTableFull {
		t.Fatal(r)
	}
	later := now.Add(table.retention + time.Second)
	third, r := table.acquire(addr("192.0.2.3"), later, true)
	if r != sourceAllowed || len(table.entries) != 2 {
		t.Fatal(r, len(table.entries))
	}
	if table.entries[other.ip] != other {
		t.Fatal("evicted active source")
	}
	table.release(third, true, later)
	table.release(other, true, later)
	table.prune(later.Add(table.retention + time.Second))
	if len(table.entries) != 0 {
		t.Fatal(len(table.entries))
	}
}

func TestSourceTableDisabledAndInvalid(t *testing.T) {
	cfg := DefaultSourceConfig()
	table := newSourceTable(cfg)
	if _, r := table.acquire(&net.UnixAddr{Name: "local", Net: "unix"}, time.Now(), true); r != sourceInvalid {
		t.Fatal(r)
	}
	cfg.Enabled = false
	table = newSourceTable(cfg)
	if _, r := table.acquire(nil, time.Now(), true); r != sourceAllowed {
		t.Fatal(r)
	}
	table.release(nil, true, time.Now())
}

func TestSourceTableReclaimsPastDepletedEntry(t *testing.T) {
	cfg := DefaultSourceConfig()
	cfg.MaxSources, cfg.Rate, cfg.Burst = 2, 1, 10
	table := newSourceTable(cfg)
	now := time.Unix(100, 0)
	addr := func(ip string) net.Addr { return &net.TCPAddr{IP: net.ParseIP(ip)} }
	a, reason := table.acquire(addr("192.0.2.1"), now, true)
	if reason != sourceAllowed {
		t.Fatal(reason)
	}
	b, reason := table.acquire(addr("192.0.2.2"), now, true)
	if reason != sourceAllowed {
		t.Fatal(reason)
	}
	for i := 0; i < 9; i++ {
		if !a.bucket.allow(now) {
			t.Fatal("setup")
		}
	}
	table.release(a, true, now)
	table.release(b, true, now.Add(time.Millisecond))
	later := now.Add(2 * time.Second)
	if table.canEvict(a, later) || !table.canEvict(b, later) {
		t.Fatal("setup")
	}
	if _, reason = table.acquire(addr("192.0.2.3"), later, true); reason != sourceAllowed {
		t.Fatal(reason)
	}
	if table.entries[a.ip] != a || table.entries[b.ip] != nil || len(table.entries) != 2 {
		t.Fatal("incorrect victim")
	}
}

func TestSourceTableBoundedScanProgress(t *testing.T) {
	cfg := DefaultSourceConfig()
	cfg.MaxSources, cfg.Rate, cfg.Burst = 2*sourceScanLimit+1, 1, 10
	table := newSourceTable(cfg)
	now := time.Unix(100, 0)
	var eligible *sourceEntry
	for i := 0; i < cfg.MaxSources; i++ {
		entry, reason := table.acquire(&net.TCPAddr{IP: net.IPv4(192, 0, 2, byte(i+1))}, now, true)
		if reason != sourceAllowed {
			t.Fatal(reason)
		}
		// Hold all entries active until their final ordering is established.
		if i == cfg.MaxSources-1 {
			eligible = entry
		} else {
			entry.bucket.tokens = 0
		}
	}
	for i := 0; i < cfg.MaxSources; i++ {
		ip, _ := peerIP(&net.TCPAddr{IP: net.IPv4(192, 0, 2, byte(i+1))})
		table.release(table.entries[ip], true, now)
	}
	later := now.Add(2 * time.Second)
	fresh := &net.TCPAddr{IP: net.IPv4(198, 51, 100, 1)}
	for i := 0; i < 2; i++ {
		if _, reason := table.acquire(fresh, later, true); reason != sourceTableFull {
			t.Fatalf("scan %d: %v", i, reason)
		}
		// Scrapes must not advance the pressure-reclaim cursor.
		table.prune(later)
	}
	if _, reason := table.acquire(fresh, later, true); reason != sourceAllowed {
		t.Fatal(reason)
	}
	if table.entries[eligible.ip] != nil || len(table.entries) != cfg.MaxSources {
		t.Fatal("incorrect victim")
	}
}

func TestSourceTablePrunesPastTrafficDebt(t *testing.T) {
	cfg := DefaultSourceConfig()
	cfg.MaxSources, cfg.Rate, cfg.Burst = 2, 1, 1
	traffic, err := NewTrafficBudget(TrafficConfig{BytesRate: 8, BytesBurst: 80, ACKRate: 1, ACKBurst: 1000, ControlRate: 1, ControlBurst: 1, SourceSharePercent: 100})
	if err != nil {
		t.Fatal(err)
	}
	table := newSourceTable(cfg)
	table.traffic = traffic
	now := time.Now()
	a, reason := table.acquire(&net.TCPAddr{IP: net.IPv4(192, 0, 2, 1)}, now, false)
	if reason != sourceAllowed {
		t.Fatal(reason)
	}
	b, reason := table.acquire(&net.TCPAddr{IP: net.IPv4(192, 0, 2, 2)}, now, false)
	if reason != sourceAllowed {
		t.Fatal(reason)
	}
	if !traffic.AllowPeer(a.peer, TrafficACK, 1000) {
		t.Fatal("setup")
	}
	table.release(a, false, now)
	table.release(b, false, now)
	table.prune(now.Add(table.retention + time.Second))
	if table.entries[a.ip] != a || table.entries[b.ip] != nil {
		t.Fatal("debt lost or safe entry not pruned")
	}
}

func BenchmarkSourceTableReclaim(b *testing.B) {
	cfg := DefaultSourceConfig()
	cfg.MaxSources, cfg.Rate, cfg.Burst = 16384, 1, 10
	table := newSourceTable(cfg)
	now := time.Unix(100, 0)
	for i := 0; i < cfg.MaxSources; i++ {
		entry, reason := table.acquire(&net.TCPAddr{IP: net.IPv4(10, byte(i>>16), byte(i>>8), byte(i))}, now, false)
		if reason != sourceAllowed {
			b.Fatal(reason)
		}
		entry.bucket.tokens = 0
		table.release(entry, false, now)
	}
	addr := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1)}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, reason := table.acquire(addr, now, false); reason != sourceTableFull {
			b.Fatal(reason)
		}
	}
}
