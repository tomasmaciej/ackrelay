package dispatch

import (
	"testing"

	"github.com/tomasmaciej/ackrelay/internal/ack"
	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func TestEvaluateInto_StatusPrecedence(t *testing.T) {
	target := domain.Target{UserID: "u"}
	for _, tc := range []struct {
		name              string
		mode              domain.DeliveryMode
		members           []int
		queued            bool
		state             ack.SessionResult
		finished, pending bool
		status            domain.DeliveryStatus
	}{
		{name: "offline", mode: domain.DeliveryModeRequireAck, finished: true, status: domain.DeliveryStatusOffline},
		{name: "rejected", mode: domain.DeliveryModeRequireAck, members: []int{0}, finished: true, status: domain.DeliveryStatusRejected},
		{name: "best-effort", mode: domain.DeliveryModeBestEffort, members: []int{0}, queued: true, finished: true, status: domain.DeliveryStatusQueued},
		{name: "ack-before-disconnect", mode: domain.DeliveryModeRequireAck, members: []int{0}, queued: true, state: ack.SessionResult{Acknowledged: true, Disconnected: true}, finished: true, status: domain.DeliveryStatusAcknowledged},
		{name: "disconnected", mode: domain.DeliveryModeRequireAck, members: []int{0}, queued: true, state: ack.SessionResult{Disconnected: true}, finished: true, status: domain.DeliveryStatusDisconnected},
		{name: "timeout", mode: domain.DeliveryModeRequireAck, members: []int{0}, queued: true, finished: true, status: domain.DeliveryStatusAckTimeout},
		{name: "pending", mode: domain.DeliveryModeRequireAck, members: []int{0}, queued: true, pending: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := domain.PublishRequest{Mode: tc.mode, Targets: []domain.Target{target}}
			r := routing{candidates: []candidate{{id: "a", queued: tc.queued}}, members: [][]int{tc.members}}
			out := []domain.RecipientDelivery{{AcknowledgedSessionID: "stale", QueuedConnections: 99}}
			pending := evaluateInto(out, req, r, map[string]ack.SessionResult{"a": tc.state}, tc.finished)
			want := domain.RecipientDelivery{Target: target, Status: tc.status, MatchedConnections: uint32(len(tc.members))}
			if tc.queued {
				want.QueuedConnections = 1
			}
			if tc.state.Acknowledged {
				want.AcknowledgedSessionID = "a"
			}
			if pending != tc.pending || out[0] != want {
				t.Fatalf("got %+v pending=%v want %+v pending=%v", out, pending, want, tc.pending)
			}
		})
	}
}

func TestEvaluateInto_OverlappingTargets(t *testing.T) {
	req := domain.PublishRequest{Mode: domain.DeliveryModeRequireAck, Targets: []domain.Target{{UserID: "u"}, {UserID: "u", SessionID: "z"}}}
	r := routing{candidates: []candidate{{id: "z", queued: true}, {id: "a", queued: true}}, members: [][]int{{1, 0}, {0}}}
	states := map[string]ack.SessionResult{"a": {Acknowledged: true}}
	out := make([]domain.RecipientDelivery, 2)
	if !evaluateInto(out, req, r, states, false) || out[0].AcknowledgedSessionID != "a" || out[1].AcknowledgedSessionID != "" {
		t.Fatal(out)
	}
	states["z"] = ack.SessionResult{Acknowledged: true}
	if evaluateInto(out, req, r, states, false) || out[0].AcknowledgedSessionID != "a" || out[1].AcknowledgedSessionID != "z" {
		t.Fatal(out)
	}
}
