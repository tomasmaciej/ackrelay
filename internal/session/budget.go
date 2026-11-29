package session

import (
	"sync/atomic"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

// Budget accounts for reserved queue storage and logical delivery bytes, including
// messages owned by writers. It is not a process RSS limit.
type Budget struct {
	limit, ringLimit                      int64
	ringUsed, deliveryUsed                atomic.Int64
	rejected                              atomic.Uint64
	queuedMessages, queuedBytes, inFlight atomic.Int64
}

type BudgetStats struct {
	LimitBytes, UsedBytes                                                int64
	RingLimitBytes, RingUsedBytes, DeliveryLimitBytes, DeliveryUsedBytes int64
	Rejected                                                             uint64
	QueuedMessages, QueuedBytes, InFlight                                int64
}

func NewBudget(limit int64) (*Budget, error) {
	return NewBudgetWithRingLimit(limit, limit/2)
}

func NewBudgetWithRingLimit(total, ring int64) (*Budget, error) {
	if total < 2 || ring < 1 || ring >= total {
		return nil, domain.ErrInvalidLimits
	}
	return &Budget{limit: total, ringLimit: ring}, nil
}

// Split the configured total into independent pools. Idle queue storage cannot
// consume the delivery pool, including during pending handshakes and replacement.
func (b *Budget) reserveRing(n int64) bool {
	if b == nil {
		return true
	}
	return b.reserve(&b.ringUsed, b.ringLimit, n)
}
func (b *Budget) reserveDelivery(n int64) bool {
	if b == nil {
		return true
	}
	return b.reserve(&b.deliveryUsed, b.limit-b.ringLimit, n)
}
func (b *Budget) reserve(used *atomic.Int64, limit, n int64) bool {
	for {
		old := used.Load()
		if n > limit-old {
			b.rejected.Add(1)
			return false
		}
		if used.CompareAndSwap(old, old+n) {
			return true
		}
	}
}
func (b *Budget) releaseRing(n int64) {
	if b != nil {
		b.ringUsed.Add(-n)
	}
}
func (b *Budget) releaseDelivery(n int64) {
	if b != nil {
		b.deliveryUsed.Add(-n)
	}
}

// Queue gauges track logical payload bytes, not the conservative reservation charge.
func (b *Budget) queueDelta(messages, bytes int64) {
	if b != nil {
		b.queuedMessages.Add(messages)
		b.queuedBytes.Add(bytes)
	}
}
func (b *Budget) startWrite(n int) {
	if b != nil {
		b.queueDelta(-1, -int64(n))
		b.inFlight.Add(1)
	}
}
func (b *Budget) finishWrite(charge int64) {
	if b != nil {
		b.inFlight.Add(-1)
		b.releaseDelivery(charge)
	}
}
func (b *Budget) Stats() BudgetStats {
	ring, delivery := b.ringUsed.Load(), b.deliveryUsed.Load()
	return BudgetStats{LimitBytes: b.limit, UsedBytes: ring + delivery, RingLimitBytes: b.ringLimit, RingUsedBytes: ring, DeliveryLimitBytes: b.limit - b.ringLimit, DeliveryUsedBytes: delivery, Rejected: b.rejected.Load(), QueuedMessages: b.queuedMessages.Load(), QueuedBytes: b.queuedBytes.Load(), InFlight: b.inFlight.Load()}
}

// Account conservatively for retained data plus a bounded serialization allowance.
// A WS JSON message can expand up to six times; TCP has protobuf and framing copies.
const queueSlotCharge int64 = 128

func deliveryCharge(n int, transport domain.Transport) int64 {
	factor := int64(4)
	if transport == domain.TransportWebSocket {
		factor = 8
	}
	return int64(n)*factor + 512
}
