package connection

import (
	"container/list"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

// SourceConfig limits the direct TCP peer, not forwarding headers. Disabled is
// useful behind a trusted proxy that already enforces equivalent limits.
type SourceConfig struct {
	Enabled                                             bool
	MaxConnections, MaxPending, Rate, Burst, MaxSources int
}

func DefaultSourceConfig() SourceConfig {
	return SourceConfig{Enabled: true, MaxConnections: 256, MaxPending: 16, Rate: 32, Burst: 64, MaxSources: 16384}
}

func (c SourceConfig) Validate() error {
	if c.MaxConnections < 1 || c.MaxConnections > 100000 || c.MaxPending < 1 || c.MaxPending > 100000 || c.Rate < 1 || c.Rate > 100000 || c.Burst < 1 || c.Burst > 100000 || c.MaxSources < 1 || c.MaxSources > 100000 {
		return fmt.Errorf("%w: invalid source admission limits", domain.ErrInvalidLimits)
	}
	return nil
}

type sourceRejection uint8

const (
	sourceAllowed sourceRejection = iota
	sourceCapacity
	sourcePending
	sourceRate
	sourceTableFull
	sourceInvalid
	sourceRejectionCount
)

type sourceEntry struct {
	ip              netip.Addr
	active, pending int
	bucket          ackLimiter
	peer            *TrafficPeer
	idle            *list.Element
	idleSince       time.Time
}

// All methods run under the listener mutex. Independent scan cursors keep
// pressure reclaim progressing even when periodic cleanup runs between attempts.
type sourceTable struct {
	cfg                    SourceConfig
	entries                map[netip.Addr]*sourceEntry
	idle                   list.List
	pruneNext, reclaimNext *list.Element
	retention              time.Duration
	traffic                *TrafficBudget
}

func newSourceTable(c SourceConfig) *sourceTable {
	if !c.Enabled {
		return nil
	}
	refill := time.Duration((int64(c.Burst)*int64(time.Second) + int64(c.Rate) - 1) / int64(c.Rate))
	return &sourceTable{cfg: c, entries: make(map[netip.Addr]*sourceEntry), retention: max(time.Minute, refill)}
}

func peerIP(addr net.Addr) (netip.Addr, bool) {
	a, ok := addr.(*net.TCPAddr)
	if !ok || a == nil {
		return netip.Addr{}, false
	}
	ip, ok := netip.AddrFromSlice(a.IP)
	if !ok {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

const sourceScanLimit = 32

// A bounded scan advances past blocked entries. Under pressure, retention is
// optional but a full refill is mandatory. Repeated attempts make progress
// without an unbounded scan under the listener lock.
func (s *sourceTable) scanIdle(now time.Time, pressure bool) bool {
	cursor := &s.pruneNext
	if pressure {
		cursor = &s.reclaimNext
	}
	for i := min(sourceScanLimit, s.idle.Len()); i > 0; i-- {
		e := *cursor
		if e == nil {
			e = s.idle.Front()
		}
		*cursor = s.nextIdle(e)
		v := e.Value.(*sourceEntry)
		if (pressure || now.Sub(v.idleSince) >= s.retention) && s.canEvict(v, now) {
			s.evict(v)
			if pressure {
				return true
			}
		}
	}
	return false
}

func (s *sourceTable) prune(now time.Time) { s.scanIdle(now, false) }
func (s *sourceTable) acquire(addr net.Addr, now time.Time, pending bool) (*sourceEntry, sourceRejection) {
	if s == nil {
		return nil, sourceAllowed
	}
	ip, ok := peerIP(addr)
	if !ok {
		return nil, sourceInvalid
	}
	v := s.entries[ip]
	if v == nil {
		if len(s.entries) >= s.cfg.MaxSources {
			if !s.scanIdle(now, true) {
				return nil, sourceTableFull
			}
		} else {
			s.prune(now)
		}
		v = &sourceEntry{ip: ip, bucket: newAckLimiter(s.cfg.Rate, s.cfg.Burst, now), peer: s.traffic.retainPeer(ip, now)}
		s.entries[ip] = v
	}
	// Charge every attempt from a tracked source, including capacity rejects.
	if !v.bucket.allow(now) {
		s.markIdle(v, now)
		return nil, sourceRate
	}
	if v.active >= s.cfg.MaxConnections {
		return nil, sourceCapacity
	}
	if pending && v.pending >= s.cfg.MaxPending {
		return nil, sourcePending
	}
	s.removeIdle(v)
	v.active++
	if pending {
		v.pending++
	}
	return v, sourceAllowed
}
func (s *sourceTable) markIdle(v *sourceEntry, now time.Time) {
	if v.active != 0 {
		return
	}
	v.idleSince = now
	if v.idle == nil {
		v.idle = s.idle.PushBack(v)
	} else {
		s.idle.MoveToBack(v.idle)
	}
}
func (s *sourceTable) release(v *sourceEntry, pending bool, now time.Time) {
	if v == nil {
		return
	}
	v.active--
	if pending {
		v.pending--
	}
	s.markIdle(v, now)
}

func (s *sourceTable) canEvict(v *sourceEntry, now time.Time) bool {
	v.bucket.refill(now)
	return v.active == 0 && v.bucket.tokens >= v.bucket.burst && v.peer.refilled(now)
}
func (s *sourceTable) nextIdle(e *list.Element) *list.Element {
	if next := e.Next(); next != nil {
		return next
	}
	if front := s.idle.Front(); front != e {
		return front
	}
	return nil
}

func (s *sourceTable) removeIdle(v *sourceEntry) {
	e := v.idle
	if e == nil {
		return
	}
	next := s.nextIdle(e)
	if s.pruneNext == e {
		s.pruneNext = next
	}
	if s.reclaimNext == e {
		s.reclaimNext = next
	}
	s.idle.Remove(e)
	v.idle = nil
}

func (s *sourceTable) evict(v *sourceEntry) {
	s.removeIdle(v)
	delete(s.entries, v.ip)
	s.traffic.releasePeer(v.ip)
}
