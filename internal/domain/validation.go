package domain

import (
	"encoding/json"
	"fmt"
	"unicode/utf8"
)

// validString checks byte length, UTF-8 validity and ASCII control characters.
func validString(s string, maxBytes int) bool {
	if len(s) == 0 || len(s) > maxBytes {
		return false
	}
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 32 || r == 127 {
			return false
		}
	}
	return true
}

// Validate checks that all configured resource limits are positive.
func (l Limits) Validate() error {
	if l.MaxIDBytes <= 0 || l.MaxEventTypeBytes <= 0 ||
		l.MaxPayloadBytes <= 0 || l.MaxTargets <= 0 || l.MaxAckTimeout <= 0 {
		return ErrInvalidLimits
	}
	return nil
}

// Validate checks the required user identifier and optional target selector.
func (t Target) Validate(l Limits) error {
	if !validString(t.UserID, l.MaxIDBytes) {
		return ErrInvalidRecipients
	}
	if t.DeviceID != "" && t.SessionID != "" {
		return ErrInvalidRecipients
	}
	if t.DeviceID != "" && !validString(t.DeviceID, l.MaxIDBytes) {
		return ErrInvalidRecipients
	}
	if t.SessionID != "" && !validString(t.SessionID, l.MaxIDBytes) {
		return ErrInvalidRecipients
	}
	return nil
}

// Validate checks the event, delivery policy and targets against the limits.
// Duplicate targets are rejected; distinct overlapping selectors are allowed.
func (r PublishRequest) Validate(l Limits) error {
	if err := l.Validate(); err != nil {
		return err
	}
	if err := validateEvent(r.Event, l); err != nil {
		return err
	}
	if r.Mode != DeliveryModeBestEffort && r.Mode != DeliveryModeRequireAck {
		return ErrInvalidDeliveryMode
	}
	if r.AckTimeout < 0 || r.AckTimeout > l.MaxAckTimeout {
		return ErrInvalidAckTimeout
	}
	if r.Mode == DeliveryModeBestEffort && r.AckTimeout != 0 {
		return ErrInvalidAckTimeout
	}
	return validateTargets(r.Targets, l)
}

func validateEvent(event Event, limits Limits) error {
	if !validString(event.ID, limits.MaxIDBytes) ||
		!validString(event.Type, limits.MaxEventTypeBytes) {
		return ErrInvalidEvent
	}
	if len(event.PayloadJSON) > limits.MaxPayloadBytes {
		return ErrInvalidEvent
	}
	if len(event.PayloadJSON) > 0 && (!utf8.Valid(event.PayloadJSON) || !json.Valid(event.PayloadJSON)) {
		return ErrInvalidEvent
	}
	return nil
}

func validateTargets(targets []Target, limits Limits) error {
	if len(targets) == 0 || len(targets) > limits.MaxTargets {
		return ErrInvalidRecipients
	}
	seen := make(map[Target]struct{}, len(targets))
	for i, target := range targets {
		if err := target.Validate(limits); err != nil {
			return fmt.Errorf("target %d: %w", i, err)
		}
		if _, exists := seen[target]; exists {
			return fmt.Errorf("duplicate target %d: %w", i, ErrInvalidRecipients)
		}
		seen[target] = struct{}{}
	}
	return nil
}
