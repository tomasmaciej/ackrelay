package connection

import (
	"context"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

// Wire permits concurrent reading, writing and heartbeat operations.
// Close is idempotent and must eventually unblock all pending operations.
type Wire interface {
	Read(context.Context) (domain.Acknowledgement, error)
	Write(context.Context, domain.Delivery) error
	Ping(context.Context) error
	Close(domain.CloseReason)
}

type Acker interface {
	Ack(domain.Acknowledgement) bool
}
