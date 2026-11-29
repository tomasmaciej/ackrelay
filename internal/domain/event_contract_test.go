package domain

import (
	"errors"
	"testing"
)

func TestLimitsValidate_RejectsNonPositiveResourceLimits(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*Limits)
	}{
		{"identifier bytes", func(l *Limits) { l.MaxIDBytes = 0 }},
		{"event type bytes", func(l *Limits) { l.MaxEventTypeBytes = 0 }},
		{"payload bytes", func(l *Limits) { l.MaxPayloadBytes = 0 }},
		{"target count", func(l *Limits) { l.MaxTargets = 0 }},
		{"ack timeout", func(l *Limits) { l.MaxAckTimeout = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			limits := DefaultLimits()
			tc.mutate(&limits)
			if err := limits.Validate(); !errors.Is(err, ErrInvalidLimits) {
				t.Fatalf("want ErrInvalidLimits, got %v", err)
			}
		})
	}
}

func TestTargetValidate_RejectsMalformedIdentifiers(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target Target
	}{
		{"control character in user ID", Target{UserID: "bad\n"}},
		{"invalid UTF-8 in user ID", Target{UserID: string([]byte{255})}},
		{"control character in device ID", Target{UserID: "user", DeviceID: "bad\n"}},
		{"control character in session ID", Target{UserID: "user", SessionID: "bad\n"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.target.Validate(DefaultLimits()); !errors.Is(err, ErrInvalidRecipients) {
				t.Fatalf("want ErrInvalidRecipients, got %v", err)
			}
		})
	}
}

func TestPublishResult_RequiresEveryTargetToSatisfyPolicy(t *testing.T) {
	for _, tc := range []struct {
		name     string
		mode     DeliveryMode
		statuses []DeliveryStatus
		want     bool
	}{
		{"all acknowledged", DeliveryModeRequireAck, []DeliveryStatus{DeliveryStatusAcknowledged, DeliveryStatusAcknowledged}, true},
		{"one recipient timed out", DeliveryModeRequireAck, []DeliveryStatus{DeliveryStatusAcknowledged, DeliveryStatusAckTimeout}, false},
		{"best effort accepts offline recipient", DeliveryModeBestEffort, []DeliveryStatus{DeliveryStatusQueued, DeliveryStatusOffline}, true},
		{"no recipients", DeliveryModeRequireAck, nil, false},
		{"unknown delivery mode", DeliveryMode(99), []DeliveryStatus{DeliveryStatusAcknowledged}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var deliveries []RecipientDelivery
			for _, status := range tc.statuses {
				deliveries = append(deliveries, RecipientDelivery{Status: status})
			}
			if got := NewPublishResult(tc.mode, deliveries).PolicySatisfied; got != tc.want {
				t.Fatalf("PolicySatisfied = %v, want %v", got, tc.want)
			}
		})
	}
}
