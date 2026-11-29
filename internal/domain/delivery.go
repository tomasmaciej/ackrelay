package domain

// DeliveryMode defines the policy used to evaluate a publication.
type DeliveryMode uint8

const (
	// DeliveryModeBestEffort does not require client acknowledgements.
	DeliveryModeBestEffort DeliveryMode = iota + 1
	// DeliveryModeRequireAck requires an acknowledgement from at least one
	// eligible session for every target.
	DeliveryModeRequireAck
)

// DeliveryStatus describes the outcome of delivery to a single target.
type DeliveryStatus uint8

const (
	// DeliveryStatusQueued means at least one session accepted the delivery
	// into its outbound queue, not that it was transmitted over the network.
	DeliveryStatusQueued DeliveryStatus = iota + 1
	// DeliveryStatusAcknowledged means an eligible session acknowledged delivery.
	DeliveryStatusAcknowledged
	// DeliveryStatusOffline means no active session matched the target.
	DeliveryStatusOffline
	// DeliveryStatusRejected means no matching session accepted the delivery.
	DeliveryStatusRejected
	// DeliveryStatusAckTimeout means the acknowledgement deadline elapsed.
	DeliveryStatusAckTimeout
	// DeliveryStatusDisconnected means all sessions that accepted the delivery
	// disconnected without acknowledging it.
	DeliveryStatusDisconnected
)

func (m DeliveryMode) satisfiedBy(status DeliveryStatus) bool {
	switch m {
	case DeliveryModeBestEffort:
		return status == DeliveryStatusQueued ||
			status == DeliveryStatusOffline ||
			status == DeliveryStatusRejected
	case DeliveryModeRequireAck:
		return status == DeliveryStatusAcknowledged
	default:
		return false
	}
}

// Delivery represents an attempt to deliver an event to client sessions.
// For ACK-required deliveries its ID is a per-session receipt; for best effort
// it identifies the publication attempt. Event.ID identifies the
// underlying business event across retries.
type Delivery struct {
	ID          string
	Event       Event
	AckRequired bool
	// Frozen payload is shared across queues and cannot be mutated by a recipient.
	payload string
}

// Freeze snapshots the mutable payload once before fan-out. Repeated calls are cheap.
// A frozen delivery exposes its payload through PayloadBytes, not Event.PayloadJSON.
func (d Delivery) Freeze() Delivery {
	if len(d.Event.PayloadJSON) != 0 {
		d.payload = string(d.Event.PayloadJSON)
	}
	d.Event.PayloadJSON = nil
	return d
}

func (d Delivery) PayloadLen() int {
	if len(d.Event.PayloadJSON) != 0 {
		return len(d.Event.PayloadJSON)
	}
	return len(d.payload)
}

// PayloadBytes returns an independent copy of a frozen payload. Unfrozen input is read-only.
func (d Delivery) PayloadBytes() []byte {
	if len(d.Event.PayloadJSON) != 0 {
		return d.Event.PayloadJSON
	}
	if d.payload == "" {
		return nil
	}
	return []byte(d.payload)
}

// Materialize returns a conventional delivery with an independently owned payload.
func (d Delivery) Materialize() Delivery {
	d = d.Freeze()
	d.Event.PayloadJSON = d.PayloadBytes()
	d.payload = ""
	return d
}

// Acknowledgement identifies a delivery confirmed by an authenticated session.
// SessionID must come from the authenticated connection, not client input.
type Acknowledgement struct {
	DeliveryID string
	EventID    string
	SessionID  string
}
