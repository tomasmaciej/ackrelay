package app

import (
	"context"
	"errors"
	"time"
)

// Reserve time for transport shutdown even when publications exhaust their budget.
func publicationDrainBudget(total time.Duration) time.Duration {
	return total - min(10*time.Second, total/2)
}

func waitListeners(ctx context.Context, results <-chan error, remaining int) error {
	var errs error
	for remaining > 0 {
		select {
		case e := <-results:
			errs = errors.Join(errs, e)
			remaining--
			continue
		default:
		}
		select {
		case e := <-results:
			errs = errors.Join(errs, e)
			remaining--
		case <-ctx.Done():
			for remaining > 0 {
				select {
				case e := <-results:
					errs = errors.Join(errs, e)
					remaining--
				default:
					return errors.Join(errs, ctx.Err())
				}
			}
		}
	}
	return errs
}

func waitDone(ctx context.Context, done <-chan struct{}) error {
	select {
	case <-done:
		return nil
	default:
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		select {
		case <-done:
			return nil
		default:
			return ctx.Err()
		}
	}
}
