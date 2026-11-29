package domain

import (
	"errors"
	"testing"
	"time"
)

func TestPublishValidation(t *testing.T) {
	l := DefaultLimits()
	base := PublishRequest{Event: Event{ID: "e", Type: "test", PayloadJSON: []byte(`{"a":1}`)}, Targets: []Target{{UserID: "u"}}, Mode: DeliveryModeRequireAck}
	if err := base.Validate(l); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*PublishRequest)
		want   error
	}{{"json", func(r *PublishRequest) { r.Event.PayloadJSON = []byte("{") }, ErrInvalidEvent}, {"invalid UTF-8", func(r *PublishRequest) { r.Event.PayloadJSON = []byte{'"', 0xff, '"'} }, ErrInvalidEvent}, {"duplicate", func(r *PublishRequest) { r.Targets = append(r.Targets, r.Targets[0]) }, ErrInvalidRecipients}, {"selector", func(r *PublishRequest) { r.Targets = []Target{{UserID: "u", DeviceID: "d", SessionID: "s"}} }, ErrInvalidRecipients}, {"mode", func(r *PublishRequest) { r.Mode = 0 }, ErrInvalidDeliveryMode}, {"timeout", func(r *PublishRequest) { r.AckTimeout = time.Hour }, ErrInvalidAckTimeout}, {"best effort timeout", func(r *PublishRequest) { r.Mode = DeliveryModeBestEffort; r.AckTimeout = time.Second }, ErrInvalidAckTimeout}} {
		t.Run(tc.name, func(t *testing.T) {
			r := base
			tc.change(&r)
			if err := r.Validate(l); !errors.Is(err, tc.want) {
				t.Fatalf("got %v want %v", err, tc.want)
			}
		})
	}
}
func TestPolicy(t *testing.T) {
	for _, tc := range []struct {
		mode   DeliveryMode
		status DeliveryStatus
		want   bool
	}{{DeliveryModeBestEffort, DeliveryStatusOffline, true}, {DeliveryModeBestEffort, DeliveryStatusRejected, true}, {DeliveryModeRequireAck, DeliveryStatusOffline, false}, {DeliveryModeRequireAck, DeliveryStatusQueued, false}, {DeliveryModeRequireAck, DeliveryStatusAcknowledged, true}} {
		if got := NewPublishResult(tc.mode, []RecipientDelivery{{Status: tc.status}}).PolicySatisfied; got != tc.want {
			t.Fatalf("got %v want %v", got, tc.want)
		}
	}
}
func TestClone(t *testing.T) {
	e := Event{PayloadJSON: []byte("{}")}
	c := e.Clone()
	c.PayloadJSON[0] = 'x'
	if string(e.PayloadJSON) != "{}" {
		t.Fatal("aliased payload")
	}
}
