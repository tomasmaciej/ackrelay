package websocket

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

const (
	protocolVersion = 1

	typeHello = "hello"
	typeReady = "ready"
	typeEvent = "event"
	typeAck   = "ack"
)

type readyFrame struct {
	Type            string `json:"type"`
	ProtocolVersion int    `json:"protocol_version"`
	SessionID       string `json:"session_id"`
}

type eventBody struct {
	ID   string `json:"id"`
	Type string `json:"type"`
	// An empty payload is omitted; literal JSON null is preserved.
	Payload json.RawMessage `json:"payload,omitempty"`
}

type eventFrame struct {
	Type        string    `json:"type"`
	DeliveryID  string    `json:"delivery_id"`
	AckRequired bool      `json:"ack_required"`
	Event       eventBody `json:"event"`
}

type ackFrame struct {
	Type       string `json:"type"`
	DeliveryID string `json:"delivery_id"`
	EventID    string `json:"event_id"`
}

func encodeReady(sessionID string) ([]byte, error) {
	return json.Marshal(readyFrame{
		Type:            typeReady,
		ProtocolVersion: protocolVersion,
		SessionID:       sessionID,
	})
}

func encodeDelivery(d domain.Delivery) ([]byte, error) {
	payload := d.PayloadBytes()
	if !utf8.Valid(payload) {
		return nil, domain.ErrInvalidEvent
	}
	return json.Marshal(eventFrame{
		Type:        typeEvent,
		DeliveryID:  d.ID,
		AckRequired: d.AckRequired,
		Event: eventBody{
			ID:      d.Event.ID,
			Type:    d.Event.Type,
			Payload: payload,
		},
	})
}

// decodeHello requires canonical field names and rejects ambiguous top-level
// duplicates. protocol_version is optional and defaults to 1; when present it
// must be the integer 1. Unknown extension fields remain forward compatible.
func decodeHello(data []byte) (string, error) {
	bad := func() (string, error) {
		return "", fmt.Errorf("%w: invalid hello JSON", domain.ErrProtocolViolation)
	}
	if !utf8.Valid(data) {
		return bad()
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return bad()
	}
	seen := make(map[string]struct{}, 3)
	var frameType, ticket string
	version := protocolVersion
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return bad()
		}
		key, ok := tok.(string)
		if !ok {
			return bad()
		}
		if _, ok := seen[key]; ok {
			return bad()
		}
		seen[key] = struct{}{}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return bad()
		}
		switch key {
		case "type":
			if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &frameType) != nil {
				return bad()
			}
		case "ticket":
			if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &ticket) != nil {
				return bad()
			}
		case "protocol_version":
			if len(raw) == 0 || raw[0] < '0' || raw[0] > '9' {
				return bad()
			}
			n, err := strconv.ParseUint(string(raw), 10, 32)
			if err != nil {
				return bad()
			}
			version = int(n)
		default:
			if strings.EqualFold(key, "type") || strings.EqualFold(key, "ticket") || strings.EqualFold(key, "protocol_version") {
				return bad()
			}
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return bad()
	}
	if _, err := dec.Token(); err != io.EOF {
		return bad()
	}
	if frameType != typeHello || version != protocolVersion || ticket == "" {
		return bad()
	}
	return ticket, nil
}

// decodeAck requires canonical names for protocol fields and rejects ambiguous
// top-level duplicates. Unknown extension fields remain forward compatible.
func decodeAck(data []byte) (domain.Acknowledgement, error) {
	bad := func() (domain.Acknowledgement, error) {
		return domain.Acknowledgement{}, fmt.Errorf("%w: invalid acknowledgement JSON", domain.ErrProtocolViolation)
	}
	if !utf8.Valid(data) {
		return bad()
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return bad()
	}
	seen := make(map[string]struct{}, 3)
	var a ackFrame
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return bad()
		}
		key, ok := tok.(string)
		if !ok {
			return bad()
		}
		if _, ok := seen[key]; ok {
			return bad()
		}
		seen[key] = struct{}{}
		var dst *string
		switch key {
		case "type":
			dst = &a.Type
		case "delivery_id":
			dst = &a.DeliveryID
		case "event_id":
			dst = &a.EventID
		default:
			if strings.EqualFold(key, "type") || strings.EqualFold(key, "delivery_id") || strings.EqualFold(key, "event_id") {
				return bad()
			}
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return bad()
		}
		if dst != nil && (len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, dst) != nil) {
			return bad()
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return bad()
	}
	if _, err := dec.Token(); err != io.EOF {
		return bad()
	}
	if a.Type != typeAck || a.DeliveryID == "" || a.EventID == "" {
		return bad()
	}
	return domain.Acknowledgement{DeliveryID: a.DeliveryID, EventID: a.EventID}, nil
}
