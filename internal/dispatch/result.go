package dispatch

import (
	"github.com/tomasmaciej/ackrelay/internal/ack"
	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func evaluateInto(out []domain.RecipientDelivery, req domain.PublishRequest, r routing, states map[string]ack.SessionResult, finished bool) bool {
	pending := false
	for i, t := range req.Targets {
		d := domain.RecipientDelivery{Target: t, MatchedConnections: uint32(len(r.members[i]))}
		live := false
		for _, n := range r.members[i] {
			c := &r.candidates[n]
			if !c.queued {
				continue
			}
			d.QueuedConnections++
			if req.Mode == domain.DeliveryModeBestEffort {
				continue
			}
			st := states[c.id]
			if st.Acknowledged && d.AcknowledgedSessionID == "" {
				d.AcknowledgedSessionID = c.id
			}
			if !st.Disconnected {
				live = true
			}
		}
		switch {
		case d.MatchedConnections == 0:
			d.Status = domain.DeliveryStatusOffline
		case d.QueuedConnections == 0:
			d.Status = domain.DeliveryStatusRejected
		case req.Mode == domain.DeliveryModeBestEffort:
			d.Status = domain.DeliveryStatusQueued
		case d.AcknowledgedSessionID != "":
			d.Status = domain.DeliveryStatusAcknowledged
		case !live:
			d.Status = domain.DeliveryStatusDisconnected
		case finished:
			d.Status = domain.DeliveryStatusAckTimeout
		default:
			pending = true
		}
		out[i] = d
	}
	return pending
}
