package connection

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

// RPCMethod is a fixed set of metric labels and admission classes.
type RPCMethod uint8

const (
	RPCUnknown RPCMethod = iota
	RPCPublish
	RPCMintTicket
	RPCPresence
	RPCDisconnect
	RPCHealth
	RPCMethodCount
)

func (m RPCMethod) String() string {
	switch m {
	case RPCPublish:
		return "publish"
	case RPCMintTicket:
		return "mint_ticket"
	case RPCPresence:
		return "presence"
	case RPCDisconnect:
		return "disconnect"
	case RPCHealth:
		return "health"
	default:
		return "unknown"
	}
}

// RPCConnectionConfig bounds idle HTTP/2 socket lifetime. An age of zero
// leaves healthy, active connections reusable; age grace applies only when set.
type RPCConnectionConfig struct {
	IdleTimeout, MaxAge, AgeGrace, KeepaliveInterval, KeepaliveTimeout time.Duration
}

func DefaultRPCConnectionConfig() RPCConnectionConfig {
	return RPCConnectionConfig{IdleTimeout: 2 * time.Minute, AgeGrace: time.Minute, KeepaliveInterval: 2 * time.Minute, KeepaliveTimeout: 20 * time.Second}
}

func (c RPCConnectionConfig) Validate(maxRPC time.Duration) error {
	if c.IdleTimeout < time.Second || c.IdleTimeout > 24*time.Hour ||
		c.MaxAge < 0 || c.MaxAge > 7*24*time.Hour || (c.MaxAge != 0 && c.MaxAge < time.Minute) ||
		c.AgeGrace < 0 || c.AgeGrace > time.Hour || (c.MaxAge != 0 && c.AgeGrace < maxRPC) ||
		c.KeepaliveInterval < 10*time.Second || c.KeepaliveInterval > 24*time.Hour ||
		c.KeepaliveTimeout < time.Second || c.KeepaliveTimeout > c.KeepaliveInterval {
		return fmt.Errorf("%w: RPC connection lifetime or keepalive bounds", domain.ErrInvalidLimits)
	}
	return nil
}

type RPCLimits struct{ Publish, MintTicket, Presence, Disconnect, Health int }

func DefaultRPCLimits() RPCLimits { return RPCLimits{192, 32, 16, 8, 8} }
func (l RPCLimits) Validate() error {
	for _, n := range []int{l.Publish, l.MintTicket, l.Presence, l.Disconnect, l.Health} {
		if n < 1 || n > 4096 {
			return fmt.Errorf("%w: RPC method limits must be in [1,4096]", domain.ErrInvalidLimits)
		}
	}
	return nil
}

type RPCMethodStats struct {
	Active, Limit                                                                                      int
	Accepted, AuthRejected, CapacityRejected, UnknownRejected, Completed, Failed, CancelledBeforeStart uint64
}
type RPCStats struct {
	Active, Limit, AdminReserve int
	Methods                     [RPCMethodCount]RPCMethodStats
}

type RPCAdmission struct {
	mu    sync.Mutex
	stats RPCStats
}

func NewRPCAdmission(global int, limits RPCLimits) (*RPCAdmission, error) {
	if global < 2 || global > 4096 {
		return nil, domain.ErrInvalidLimits
	}
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	a := &RPCAdmission{}
	a.stats.Limit = global
	reserve := max(1, global/16)
	if global >= 3 {
		reserve = max(2, reserve)
	}
	a.stats.AdminReserve = reserve
	regular := global - reserve
	health, disconnect := 1, 1 // At global=2 the two methods share one admin slot.
	if reserve >= 2 {
		health = reserve / 2
		disconnect = reserve - health
	}
	for i, n := range [...]int{0, min(limits.Publish, regular), min(limits.MintTicket, regular), min(limits.Presence, regular), min(limits.Disconnect, disconnect), min(limits.Health, health)} {
		a.stats.Methods[i].Limit = n
	}
	return a, nil
}
func (a *RPCAdmission) Snapshot() RPCStats { a.mu.Lock(); defer a.mu.Unlock(); return a.stats }
func (a *RPCAdmission) RejectAuth(m RPCMethod) {
	if m >= RPCMethodCount {
		m = RPCUnknown
	}
	a.mu.Lock()
	a.stats.Methods[m].AuthRejected++
	a.mu.Unlock()
}
func (a *RPCAdmission) RejectUnknown() {
	a.mu.Lock()
	a.stats.Methods[RPCUnknown].UnknownRejected++
	a.mu.Unlock()
}

// A lease has two owners: the pending transport stream and the RPC processor.
// Cancellation can release only a pending lease; once processing starts End
// owns it through decoding, handling and response serialization.
type RPCLease struct {
	owner  *RPCAdmission
	method RPCMethod
	state  atomic.Uint32 // 0 pending, 1 processing, 2 released
	stop   func() bool
	cancel context.CancelFunc
}

func (a *RPCAdmission) Acquire(ctx context.Context, m RPCMethod, cancel context.CancelFunc) (*RPCLease, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if m == RPCUnknown || m >= RPCMethodCount {
		return nil, domain.ErrInvalidLimits
	}
	a.mu.Lock()
	v := &a.stats.Methods[m]
	// Reserve at least one slot for Health/Disconnect against all other methods.
	nonAdmin := a.stats.Active - a.stats.Methods[RPCHealth].Active - a.stats.Methods[RPCDisconnect].Active
	reserve := a.stats.AdminReserve
	isAdmin := m == RPCHealth || m == RPCDisconnect
	if a.stats.Active >= a.stats.Limit || v.Active >= v.Limit || (!isAdmin && nonAdmin >= a.stats.Limit-reserve) || (isAdmin && a.stats.Active-nonAdmin >= reserve) {
		v.CapacityRejected++
		a.mu.Unlock()
		return nil, domain.ErrCapacity
	}
	a.stats.Active++
	v.Active++
	v.Accepted++
	a.mu.Unlock()
	l := &RPCLease{owner: a, method: m, cancel: cancel}
	l.stop = context.AfterFunc(ctx, func() {
		if l.state.CompareAndSwap(0, 2) {
			l.cancel()
			l.release(false, true)
		}
	})
	return l, nil
}
func (l *RPCLease) Begin() bool      { return l.state.CompareAndSwap(0, 1) }
func (l *RPCLease) Processing() bool { return l.state.Load() == 1 }
func (l *RPCLease) End(failed bool) {
	if l.state.CompareAndSwap(1, 2) {
		l.stop()
		l.cancel()
		l.release(failed, false)
	}
}
func (l *RPCLease) release(failed, pending bool) {
	a := l.owner
	a.mu.Lock()
	defer a.mu.Unlock()
	v := &a.stats.Methods[l.method]
	a.stats.Active--
	v.Active--
	if pending {
		v.CancelledBeforeStart++
	} else {
		v.Completed++
		if failed {
			v.Failed++
		}
	}
}
