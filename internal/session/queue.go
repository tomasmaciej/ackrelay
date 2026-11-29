package session

import (
	"context"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func deliverySize(d domain.Delivery) int {
	return len(d.ID) + len(d.Event.ID) + len(d.Event.Type) + d.PayloadLen()
}

// Enqueue never performs network I/O. Global exhaustion rejects new work without
// evicting an otherwise healthy session. Per-session exhaustion closes a slow consumer.
func (s *Session) Enqueue(d domain.Delivery) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reason != "" {
		return false
	}
	n := deliverySize(d)
	if s.count == len(s.queue) || n > s.maxQueuedBytes-s.queuedBytes {
		s.closeLocked(domain.CloseSlowConsumer)
		return false
	}
	charge := deliveryCharge(n, s.info.Transport)
	if !s.budget.reserveDelivery(charge) {
		return false
	}
	d = d.Freeze()
	s.queuedCharge += charge
	s.queue[(s.head+s.count)%len(s.queue)] = d
	s.count++
	s.queuedBytes += n
	s.budget.queueDelta(1, int64(n))
	select {
	case s.notEmpty <- struct{}{}:
	default:
	}
	return true
}

// Next transfers an independent delivery to the caller, outside the queue budget.
// Transport writers must use Consume, which retains the reservation through I/O.
func (s *Session) Next(ctx context.Context) (domain.Delivery, error) {
	d, charge, err := s.take(ctx)
	if err != nil {
		return domain.Delivery{}, err
	}
	defer s.budget.finishWrite(charge)
	return d.Materialize(), nil
}

// Consume keeps the delivery's reservation until the synchronous callback returns.
// The callback must not retain the delivery. Close releases queued, not in-flight work.
func (s *Session) Consume(ctx context.Context, write func(domain.Delivery) error) error {
	d, charge, err := s.take(ctx)
	if err != nil {
		return err
	}
	defer s.budget.finishWrite(charge)
	return write(d)
}

func (s *Session) take(ctx context.Context) (domain.Delivery, int64, error) {
	for {
		if err := ctx.Err(); err != nil {
			return domain.Delivery{}, 0, err
		}
		s.mu.Lock()
		if s.reason != "" {
			s.mu.Unlock()
			return domain.Delivery{}, 0, domain.ErrConnectionClosed
		}
		if s.count > 0 {
			d := s.queue[s.head]
			s.queue[s.head] = domain.Delivery{}
			s.head = (s.head + 1) % len(s.queue)
			s.count--
			n := deliverySize(d)
			charge := deliveryCharge(n, s.info.Transport)
			s.queuedBytes -= n
			s.queuedCharge -= charge
			s.budget.startWrite(n)
			s.mu.Unlock()
			return d, charge, nil
		}
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return domain.Delivery{}, 0, ctx.Err()
		case <-s.done:
			return domain.Delivery{}, 0, domain.ErrConnectionClosed
		case <-s.notEmpty:
		}
	}
}

func (s *Session) Pending() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.count, s.queuedBytes
}
