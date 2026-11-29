package domain

import "time"

// Observer receives session lifecycle and publication outcomes.
// Implementations must be concurrency-safe and nonblocking. User and session
// identifiers must not be used as metric labels.
type Observer interface {
	SessionOpened(Transport)
	SessionClosed(Transport, CloseReason)
	DeliveryCompleted(DeliveryMode, DeliveryStatus)
	PublishCompleted(DeliveryMode, time.Duration, bool)
}
