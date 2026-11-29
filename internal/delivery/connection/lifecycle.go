package connection

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
	"github.com/tomasmaciej/ackrelay/internal/session"
)

// ErrHeartbeatWrite identifies a heartbeat that could not be sent.
var ErrHeartbeatWrite = errors.New("heartbeat write failed")

type IOOperation uint8

const (
	IOWrite IOOperation = iota
	IOPing
	IOOperationCount
)

func (o IOOperation) String() string {
	switch o {
	case IOWrite:
		return "write"
	case IOPing:
		return "ping"
	default:
		return "unknown"
	}
}

type IOObserver interface {
	ObserveIO(domain.Transport, IOOperation, time.Duration, error)
}

// Run owns the established connection until all its workers have stopped.
// An invalid runtime configuration is rejected before ownership transfers.
func Run(parent context.Context, sess *session.Session, wire Wire, acker Acker, cfg Config) error {
	if err := cfg.validateRuntime(); err != nil {
		return err
	}
	// Keep the transport alive for the close handshake when parent is cancelled.
	ctx, cancel := context.WithCancel(context.WithoutCancel(parent))
	defer cancel()
	if parent.Err() != nil {
		sess.Close(domain.CloseShutdown)
	}
	select {
	case <-sess.Done():
		wire.Close(sess.Reason())
		return nil
	default:
	}
	results := make(chan domain.CloseReason, 3)
	var wg sync.WaitGroup
	start := func(loop func() domain.CloseReason) {
		wg.Add(1)
		go func() { defer wg.Done(); results <- loop() }()
	}
	start(func() domain.CloseReason { return readLoop(ctx, sess, wire, acker, cfg) })
	start(func() domain.CloseReason { return writeLoop(ctx, sess, wire, cfg) })
	start(func() domain.CloseReason { return heartbeatLoop(ctx, sess, wire, cfg) })
	select {
	case <-parent.Done():
		sess.Close(domain.CloseShutdown)
	case <-sess.Done():
	case reason := <-results:
		if parent.Err() != nil {
			reason = domain.CloseShutdown
		}
		sess.Close(reason)
	}
	wire.Close(sess.Reason())
	cancel()
	wg.Wait()
	return nil
}

func readCloseReason(err error) domain.CloseReason {
	switch {
	case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, domain.ErrProtocolViolation), errors.Is(err, domain.ErrFrameTooLarge):
		return domain.CloseProtocolError
	case errors.Is(err, domain.ErrCapacity):
		return domain.CloseCapacity
	case errors.Is(err, io.EOF):
		return domain.CloseNormal
	default:
		return domain.CloseTransportError
	}
}

func readLoop(ctx context.Context, sess *session.Session, wire Wire, acker Acker, cfg Config) domain.CloseReason {
	limiter := newAckLimiter(cfg.MaxAcksPerSecond, cfg.AckBurst, time.Now())
	for {
		ack, err := wire.Read(ctx)
		if err != nil {
			return readCloseReason(err)
		}
		select {
		case <-sess.Done():
			return sess.Reason()
		default:
		}
		if !limiter.allow(time.Now()) {
			cfg.Traffic.RejectLocal(TrafficACK)
			return domain.CloseProtocolError
		}
		if !cfg.Traffic.Wait(ctx, cfg.Peer, TrafficACK, 1) {
			if ctx.Err() != nil {
				return sess.Reason()
			}
			// The ACK may need a backend retry, but a healthy session is not evicted
			// solely because another source depleted shared processing capacity.
			continue
		}
		sess.AcceptACK(ack, acker.Ack)
	}
}

func writeLoop(ctx context.Context, sess *session.Session, wire Wire, cfg Config) domain.CloseReason {
	for {
		err := sess.Consume(ctx, func(delivery domain.Delivery) error {
			wc, cancel := context.WithTimeout(ctx, cfg.WriteTimeout)
			defer cancel()
			start := time.Now()
			err := wire.Write(wc, delivery)
			if cfg.IOObserver != nil {
				observed := err
				if err != nil {
					observed = errors.Join(err, wc.Err())
				}
				cfg.IOObserver.ObserveIO(sess.Info().Transport, IOWrite, time.Since(start), observed)
			}
			return err
		})
		if err != nil {
			if reason := sess.Reason(); reason != "" {
				return reason
			}
			return domain.CloseTransportError
		}
	}
}

func heartbeatLoop(ctx context.Context, sess *session.Session, wire Wire, cfg Config) domain.CloseReason {
	tick := time.NewTicker(cfg.HeartbeatInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return sess.Reason()
		case <-sess.Done():
			return sess.Reason()
		case <-tick.C:
			pc, cancel := context.WithTimeout(ctx, cfg.HeartbeatTimeout)
			start := time.Now()
			err := wire.Ping(pc)
			if cfg.IOObserver != nil {
				observed := err
				if err != nil {
					observed = errors.Join(err, pc.Err())
				}
				cfg.IOObserver.ObserveIO(sess.Info().Transport, IOPing, time.Since(start), observed)
			}
			cancel()
			if errors.Is(err, ErrHeartbeatWrite) {
				return domain.CloseTransportError
			}
			if err != nil {
				return domain.CloseHeartbeatTimeout
			}
		}
	}
}
