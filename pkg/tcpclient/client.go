package tcpclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"strings"
	"time"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
)

// TicketProvider obtains a fresh, single-use TCP ticket for each connection attempt.
type TicketProvider func(ctx context.Context) (string, error)

// Handler processes a single received delivery on sess.
// Call sess.Ack or sess.AckDelivery after successful application processing.
// Returning an error wrapping ErrClosed (for example from AckDelivery when the
// connection drops mid-handler) is treated as a session disconnect and triggers
// reconnection when enabled. Returning any other non-nil error stops Client.Run
// and returns that error after gracefully closing the active session.
type Handler func(ctx context.Context, sess *Session, delivery *pb.Delivery) error

// Client manages the native TCP session lifecycle, including ticket retrieval,
// delivery dispatch, and optional automatic reconnection with jittered backoff.
type Client struct {
	addr    string
	tickets TicketProvider
	opts    options
}

// New validates addr, tickets, and opts, returning a reusable Client.
func New(addr string, tickets TicketProvider, opts ...Option) (*Client, error) {
	if strings.TrimSpace(addr) == "" {
		return nil, errors.New("tcpclient: address required")
	}
	if tickets == nil {
		return nil, errors.New("tcpclient: ticket provider required")
	}
	cfg, err := applyOptions(opts)
	if err != nil {
		return nil, err
	}
	return &Client{
		addr:    addr,
		tickets: tickets,
		opts:    cfg,
	}, nil
}

// Run connects to the gateway and dispatches incoming deliveries to handler
// until ctx is cancelled, handler returns a non-ErrClosed error, or a terminal
// disconnect occurs (when reconnect is disabled or BackoffConfig.MaxRetries is
// exceeded).
func (c *Client) Run(ctx context.Context, handler Handler) error {
	if c == nil {
		return errors.New("tcpclient: client not initialized")
	}
	if ctx == nil {
		return errors.New("tcpclient: context required")
	}
	if handler == nil {
		return errors.New("tcpclient: handler required")
	}

	failures := 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		ticket, err := c.tickets(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !c.opts.reconnect {
				return err
			}
			failures++
			if stopErr := c.waitReconnect(ctx, failures, err); stopErr != nil {
				return stopErr
			}
			continue
		}

		sess, err := dialWithOptions(ctx, c.addr, ticket, c.opts)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !c.opts.reconnect {
				return err
			}
			failures++
			if stopErr := c.waitReconnect(ctx, failures, err); stopErr != nil {
				return stopErr
			}
			continue
		}

		connectedAt := time.Now()
		if c.opts.onConnect != nil {
			c.opts.onConnect(sess.SessionID())
		}

		handlerErr := c.dispatchSession(ctx, sess, handler)

		closeCtx, cancelClose := context.WithTimeout(context.Background(), c.opts.closeTimeout)
		_ = sess.Close(closeCtx)
		cancelClose()

		sessErr := sess.Err()
		handlerClosed := handlerErr != nil && errors.Is(handlerErr, ErrClosed) && ctx.Err() == nil
		disconnectCause := sessErr
		if handlerErr != nil && !handlerClosed {
			disconnectCause = handlerErr
		} else if ctx.Err() != nil {
			disconnectCause = ctx.Err()
		} else if disconnectCause == nil && handlerClosed {
			disconnectCause = handlerErr
		}
		if c.opts.onDisconnect != nil {
			c.opts.onDisconnect(sess.SessionID(), disconnectCause)
		}

		if handlerErr != nil && !handlerClosed {
			return handlerErr
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if sessErr == nil {
			if handlerClosed {
				sessErr = handlerErr
			} else {
				sessErr = io.EOF
			}
		}
		if !c.opts.reconnect {
			return sessErr
		}

		// Reset escalating backoff only when the session stayed healthy for
		// at least ResetAfter (default Max); still wait one jittered Initial step.
		if time.Since(connectedAt) >= c.opts.backoff.resetThreshold() {
			failures = 1
		} else {
			failures++
		}
		if stopErr := c.waitReconnect(ctx, failures, sessErr); stopErr != nil {
			return stopErr
		}
	}
}

func (c *Client) dispatchSession(ctx context.Context, sess *Session, handler Handler) error {
	for {
		select {
		case d, ok := <-sess.Deliveries():
			if !ok {
				return nil
			}
			if ctx.Err() != nil {
				return nil
			}
			// Do not invoke handler for buffered ACK-required deliveries after the
			// transport has already closed, since acknowledging them cannot succeed.
			if d.GetAckRequired() && sess.isStopped() {
				return nil
			}
			if err := handler(ctx, sess, d); err != nil {
				return err
			}
		case <-ctx.Done():
			return nil
		}
	}
}

func (c *Client) waitReconnect(ctx context.Context, attempt int, lastErr error) error {
	if c.opts.backoff.MaxRetries > 0 && attempt > c.opts.backoff.MaxRetries {
		return fmt.Errorf("%w: %w", ErrMaxRetriesExceeded, lastErr)
	}
	delay := c.opts.backoff.delay(attempt, rand.Float64)
	if c.opts.onReconnectError != nil {
		c.opts.onReconnectError(attempt, lastErr, delay)
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// delay returns a jittered exponential backoff duration in
// [base*(1-Jitter), base], where base = min(Initial * Multiplier^(attempt-1), Max).
func (b BackoffConfig) delay(attempt int, random func() float64) time.Duration {
	if attempt <= 1 {
		return applyJitter(b.Initial, b.Jitter, random)
	}
	scaled := float64(b.Initial) * math.Pow(b.Multiplier, float64(attempt-1))
	maxFloat := float64(b.Max)
	var base time.Duration
	if math.IsNaN(scaled) || math.IsInf(scaled, 0) || scaled >= maxFloat || scaled >= float64(math.MaxInt64) {
		base = b.Max
	} else {
		base = time.Duration(scaled)
		if base < b.Initial {
			base = b.Initial
		}
	}
	return applyJitter(base, b.Jitter, random)
}

func applyJitter(base time.Duration, jitter float64, random func() float64) time.Duration {
	if jitter <= 0 || base <= 0 {
		return base
	}
	r := random()
	if math.IsNaN(r) || r <= 0 {
		r = 0
	} else if r >= 1 {
		return base
	}
	factor := (1.0 - jitter) + jitter*r
	if factor >= 1.0 {
		return base
	}
	scaled := float64(base) * factor
	if scaled >= float64(math.MaxInt64) {
		return base
	}
	d := time.Duration(scaled)
	if d < 0 || d > base {
		return base
	}
	return d
}
