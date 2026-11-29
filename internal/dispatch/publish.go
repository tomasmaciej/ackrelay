package dispatch

import (
	"context"
	"fmt"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/ack"
	"github.com/tomasmaciej/ackrelay/internal/domain"
	"github.com/tomasmaciej/ackrelay/internal/infra/id"
)

// Publish validates and resolves all targets before performing any enqueue. A nonnil
// error does not imply no delivery: cancellation can occur after enqueue starts.
func (s *PublishService) Publish(ctx context.Context, req domain.PublishRequest) (result domain.PublishResult, err error) {
	start := time.Now()
	admitted := false
	var r routing
	defer func() {
		if admitted {
			defer s.release()
		}
		if s.observer != nil {
			if err == nil {
				for _, d := range result.Deliveries {
					s.observer.DeliveryCompleted(req.Mode, d.Status)
				}
			}
			if err != nil {
				if observer, ok := s.observer.(interface{ PublishFailed(domain.DeliveryMode) }); ok {
					observer.PublishFailed(req.Mode)
				}
				if observer, ok := s.observer.(interface{ PublishPartialFailure(domain.DeliveryMode) }); ok {
					for _, candidate := range r.candidates {
						if candidate.queued {
							observer.PublishPartialFailure(req.Mode)
							break
						}
					}
				}
			}
			s.observer.PublishCompleted(req.Mode, time.Since(start), err == nil && result.PolicySatisfied)
		}
	}()
	if err = ctx.Err(); err != nil {
		return
	}
	if err = s.admit(); err != nil {
		return
	}
	admitted = true
	if err = req.Validate(s.cfg.Limits); err != nil {
		return
	}
	r, err = s.resolve(ctx, req.Targets)
	if err != nil {
		return result, err
	}
	required := req.Mode == domain.DeliveryModeRequireAck
	var attempt *ack.Attempt
	if len(r.candidates) > 0 {
		deliveryID, e := id.New()
		if e != nil {
			return result, fmt.Errorf("generate delivery ID: %w", e)
		}
		delivery := domain.Delivery{ID: deliveryID, Event: req.Event, AckRequired: required}
		if required {
			timeout := req.AckTimeout
			if timeout == 0 {
				timeout = s.cfg.DefaultAckTimeout
			}
			attempt, e = s.acks.Begin(ctx, deliveryID, req.Event.ID, r.sessionIDs(), timeout)
			if e != nil {
				return result, e
			}
			defer attempt.Finish()
		}
		if err = s.enqueue(ctx, &r, delivery.Freeze(), attempt); err != nil {
			return
		}
	}
	if attempt == nil {
		deliveries := make([]domain.RecipientDelivery, len(req.Targets))
		evaluateInto(deliveries, req, r, nil, true)
		if err := ctx.Err(); err != nil {
			return result, err
		}
		return domain.NewPublishResult(req.Mode, deliveries), nil
	}
	return awaitAcknowledgements(ctx, req, r, attempt)
}

func (s *PublishService) enqueue(ctx context.Context, r *routing, delivery domain.Delivery, attempt *ack.Attempt) error {
	for _, n := range r.order {
		if err := ctx.Err(); err != nil {
			return err
		}
		c := &r.candidates[n]
		d := delivery
		if attempt != nil {
			var ok bool
			d.ID, ok = attempt.StartReceipt(c.id)
			if !ok {
				break
			}
		}
		if !isClosed(c.session) {
			c.queued = c.session.Enqueue(d)
		}
		if attempt != nil {
			// Recheck Done to cover a disconnect between Resolve and Begin.
			if isClosed(c.session) {
				s.acks.Disconnect(c.id)
			}
			if !attempt.ConfirmEnqueue(c.id, c.queued) {
				break
			}
		}
	}
	if attempt != nil {
		attempt.Seal()
	}
	return ctx.Err()
}

func isClosed(s domain.Session) bool {
	select {
	case <-s.Done():
		return true
	default:
		return false
	}
}

func awaitAcknowledgements(ctx context.Context, req domain.PublishRequest, r routing, attempt *ack.Attempt) (domain.PublishResult, error) {
	deliveries := make([]domain.RecipientDelivery, len(req.Targets))
	states := make(map[string]ack.SessionResult, len(r.candidates))
	for {
		if err := ctx.Err(); err != nil {
			return domain.PublishResult{}, err
		}
		changed, finished, err := attempt.SnapshotInto(states)
		if err != nil {
			return domain.PublishResult{}, err
		}
		if !evaluateInto(deliveries, req, r, states, finished) {
			if err := ctx.Err(); err != nil {
				return domain.PublishResult{}, err
			}
			return domain.NewPublishResult(req.Mode, deliveries), nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return domain.PublishResult{}, ctx.Err()
		}
	}
}
