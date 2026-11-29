package domain

import "time"

// Target identifies a user, optionally narrowed to a device or session.
// DeviceID and SessionID are mutually exclusive; UserID is always required.
type Target struct {
	UserID    string
	DeviceID  string
	SessionID string
}

type PublishRequest struct {
	Event   Event
	Targets []Target
	Mode    DeliveryMode
	// AckTimeout overrides the configured acknowledgement timeout when nonzero.
	// It must be zero for best-effort publications.
	AckTimeout time.Duration
}

type RecipientDelivery struct {
	Target             Target
	Status             DeliveryStatus
	MatchedConnections uint32
	// QueuedConnections counts sessions that accepted the delivery into their
	// outbound queues. It does not confirm network transmission.
	QueuedConnections uint32
	// AcknowledgedSessionID identifies the session whose acknowledgement
	// satisfied the target's delivery policy. It is empty without an ACK.
	AcknowledgedSessionID string
}

type PublishResult struct {
	PolicySatisfied bool
	Deliveries      []RecipientDelivery
}

// NewPublishResult copies the delivery results and evaluates the policy.
// An empty result never satisfies a policy.
func NewPublishResult(mode DeliveryMode, deliveries []RecipientDelivery) PublishResult {
	result := PublishResult{
		PolicySatisfied: len(deliveries) > 0,
		Deliveries:      append([]RecipientDelivery(nil), deliveries...),
	}
	for _, delivery := range deliveries {
		if !mode.satisfiedBy(delivery.Status) {
			result.PolicySatisfied = false
			break
		}
	}
	return result
}
