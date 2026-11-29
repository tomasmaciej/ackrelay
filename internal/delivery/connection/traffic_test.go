package connection

import (
	"net/netip"
	"testing"
	"time"
)

func TestTrafficBudgetIndependentClasses(t *testing.T) {
	b, e := NewTrafficBudget(TrafficConfig{BytesRate: 2, BytesBurst: 3, ACKRate: 1, ACKBurst: 1, ControlRate: 1, ControlBurst: 1})
	if e != nil {
		t.Fatal(e)
	}
	if !b.Allow(TrafficACK, 1) || b.Allow(TrafficACK, 2) || !b.Allow(TrafficControl, 1) || !b.Allow(TrafficBytes, 2) || b.Allow(TrafficBytes, 3) {
		t.Fatal("unexpected admission")
	}
	b.RejectLocal(TrafficControl)
	s := b.Snapshot()
	if s.Allowed[TrafficACK] != 1 || s.Allowed[TrafficControl] != 1 || s.Allowed[TrafficBytes] != 2 || s.Rejected[TrafficACK] != 1 || s.Rejected[TrafficBytes] != 1 || s.LocalRejected[TrafficControl] != 1 {
		t.Fatal(s)
	}
}

func TestTrafficPeerRetainedUntilLastSourceEntry(t *testing.T) {
	b, err := NewTrafficBudget(DefaultTrafficConfig())
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("192.0.2.1")
	now := time.Now()
	p, q := b.retainPeer(ip, now), b.retainPeer(ip, now)
	if p != q || len(b.peers) != 1 {
		t.Fatal("source not shared")
	}
	b.releasePeer(ip)
	if b.peers[ip] != p {
		t.Fatal("live source removed")
	}
	b.releasePeer(ip)
	if len(b.peers) != 0 {
		t.Fatal("source reference leaked")
	}
}

func TestTrafficReadSizeNeverExceedsBurst(t *testing.T) {
	b, err := NewTrafficBudget(TrafficConfig{BytesRate: 2, BytesBurst: 3, ACKRate: 1, ACKBurst: 1, ControlRate: 1, ControlBurst: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, class := range []TrafficClass{TrafficPreAuthBytes, TrafficBytes} {
		p := b.newPeer(time.Now())
		if n := b.readSize(p, class, 64<<10); n != 1 {
			t.Fatalf("class %v: %d", class, n)
		}
		if at, err := b.chargeRead(p, class, 1, false); err != nil || !at.IsZero() {
			t.Fatal("tiny burst cannot progress")
		}
	}
}
