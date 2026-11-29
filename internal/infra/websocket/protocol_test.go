package websocket

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func TestDecodeAck(t *testing.T) {
	for _, tc := range []struct {
		name  string
		body  string
		valid bool
	}{
		{"valid", `{"type":"ack","delivery_id":"d","event_id":"e"}`, true},
		{"unknown fields are ignored", `{"type":"ack","delivery_id":"d","event_id":"e","x":1}`, true},
		{"malformed JSON", `{`, false},
		{"empty body", ``, false},
		{"JSON null", `null`, false},
		{"not an object", `[]`, false},
		{"wrong type", `{"type":"event","delivery_id":"d","event_id":"e"}`, false},
		{"missing type", `{"delivery_id":"d","event_id":"e"}`, false},
		{"missing delivery_id", `{"type":"ack","event_id":"e"}`, false},
		{"missing event_id", `{"type":"ack","delivery_id":"d"}`, false},
		{"empty delivery_id", `{"type":"ack","delivery_id":"","event_id":"e"}`, false},
		{"empty event_id", `{"type":"ack","delivery_id":"d","event_id":""}`, false},
		{"null delivery_id", `{"type":"ack","delivery_id":null,"event_id":"e"}`, false},
		{"null event_id", `{"type":"ack","delivery_id":"d","event_id":null}`, false},
		{"numeric ID", `{"type":"ack","delivery_id":1,"event_id":"e"}`, false},
		{"trailing object", `{"type":"ack","delivery_id":"d","event_id":"e"}{}`, false},
		{"case insensitive keys", `{"TYPE":"ack","DELIVERY_ID":"d","EVENT_ID":"e"}`, false},
		{"duplicate delivery ID", `{"type":"ack","delivery_id":"a","delivery_id":"b","event_id":"e"}`, false},
		{"case alias", `{"type":"ack","delivery_id":"a","DELIVERY_ID":"b","event_id":"e"}`, false},
		{"session ID ignored", `{"type":"ack","delivery_id":"d","event_id":"e","session_id":"other"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decodeAck([]byte(tc.body))
			if tc.valid {
				want := domain.Acknowledgement{DeliveryID: "d", EventID: "e"}
				if err != nil || got != want {
					t.Fatalf("got (%+v, %v), want (%+v, nil)", got, err, want)
				}
				return
			}
			if !errors.Is(err, domain.ErrProtocolViolation) {
				t.Fatalf("want ErrProtocolViolation, got %v", err)
			}
			if got != (domain.Acknowledgement{}) {
				t.Fatalf("want zero Acknowledgement on error, got %+v", got)
			}
		})
	}
}

func TestEncodeReady(t *testing.T) {
	b, err := encodeReady("s")
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"type":"ready","protocol_version":1,"session_id":"s"}`
	assertJSONEqual(t, b, want)
}

func TestEncodeDelivery(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   domain.Delivery
		want string
	}{
		{
			"with payload",
			domain.Delivery{ID: "d", AckRequired: true, Event: domain.Event{ID: "e", Type: "t", PayloadJSON: []byte(`{"a":1}`)}},
			`{"type":"event","delivery_id":"d","ack_required":true,"event":{"id":"e","type":"t","payload":{"a":1}}}`,
		},
		{
			"nil payload is omitted",
			domain.Delivery{ID: "d", Event: domain.Event{ID: "e", Type: "t"}},
			`{"type":"event","delivery_id":"d","ack_required":false,"event":{"id":"e","type":"t"}}`,
		},
		{
			"empty payload is omitted",
			domain.Delivery{ID: "d", Event: domain.Event{ID: "e", Type: "t", PayloadJSON: []byte{}}},
			`{"type":"event","delivery_id":"d","ack_required":false,"event":{"id":"e","type":"t"}}`,
		},
		{
			"literal null payload is preserved",
			domain.Delivery{ID: "d", Event: domain.Event{ID: "e", Type: "t", PayloadJSON: []byte(`null`)}},
			`{"type":"event","delivery_id":"d","ack_required":false,"event":{"id":"e","type":"t","payload":null}}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := encodeDelivery(tc.in)
			if err != nil {
				t.Fatal(err)
			}
			assertJSONEqual(t, b, tc.want)
		})
	}
}

func TestEncodeDelivery_RejectsMalformedPayload(t *testing.T) {
	_, err := encodeDelivery(domain.Delivery{Event: domain.Event{PayloadJSON: []byte("{")}})
	var syn *json.MarshalerError
	if !errors.As(err, &syn) {
		t.Fatalf("want *json.MarshalerError, got %v", err)
	}
}

func assertJSONEqual(t *testing.T, got []byte, want string) {
	t.Helper()
	decode := func(data []byte) any {
		var v any
		d := json.NewDecoder(bytes.NewReader(data))
		d.UseNumber()
		if err := d.Decode(&v); err != nil {
			t.Fatalf("invalid JSON: %v", err)
		}
		if !json.Valid(data) {
			t.Fatal("invalid JSON document")
		}
		return v
	}
	if !reflect.DeepEqual(decode(got), decode([]byte(want))) {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func FuzzDecodeAck(f *testing.F) {
	for _, seed := range []string{`{"type":"ack","delivery_id":"d","event_id":"e"}`, `null`, `{`, `{"type":"ack","delivery_id":"d"}`, `{"TYPE":"ack","DELIVERY_ID":"d","EVENT_ID":"e","session_id":"x"}`} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		ack, err := decodeAck(data)
		if err != nil {
			if !errors.Is(err, domain.ErrProtocolViolation) || ack != (domain.Acknowledgement{}) {
				t.Fatalf("invalid error result: %+v, %v", ack, err)
			}
			return
		}
		if !json.Valid(data) || ack.DeliveryID == "" || ack.EventID == "" || ack.SessionID != "" {
			t.Fatalf("invalid acknowledgement: %+v", ack)
		}
	})
}

func TestEncodeDeliveryRejectsInvalidUTF8(t *testing.T) {
	if _, err := encodeDelivery(domain.Delivery{Event: domain.Event{PayloadJSON: []byte{'"', 0xff, '"'}}}); !errors.Is(err, domain.ErrInvalidEvent) {
		t.Fatal(err)
	}
}
func TestEncodeFrozenDelivery(t *testing.T) {
	d := (domain.Delivery{ID: "d", Event: domain.Event{ID: "e", Type: "t", PayloadJSON: []byte(`{"text":"<世界😀>"}`)}}).Freeze()
	b, err := encodeDelivery(d)
	if err != nil {
		t.Fatal(err)
	}
	assertJSONEqual(t, b, `{"type":"event","delivery_id":"d","ack_required":false,"event":{"id":"e","type":"t","payload":{"text":"<世界😀>"}}}`)
}

func TestMaximumEscapedDefaultPayload(t *testing.T) {
	d := domain.Delivery{ID: strings.Repeat("d", 32), Event: domain.Event{ID: strings.Repeat("<", 128), Type: strings.Repeat("<", 128), PayloadJSON: []byte(`"` + strings.Repeat("<", 65534) + `"`)}, AckRequired: true}.Freeze()
	b, err := encodeDelivery(d)
	if err != nil || len(b) > 512<<10 || !json.Valid(b) {
		t.Fatal(len(b), err)
	}
}
