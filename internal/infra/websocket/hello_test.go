package websocket

import (
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"

	ws "github.com/coder/websocket"
	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func TestDecodeHello(t *testing.T) {
	for _, tc := range []struct {
		name  string
		body  string
		valid bool
	}{
		{"valid with version", `{"type":"hello","protocol_version":1,"ticket":"tok"}`, true},
		{"valid without version", `{"type":"hello","ticket":"tok"}`, true},
		{"unknown extension fields ignored", `{"type":"hello","ticket":"tok","client":"web","extra":1}`, true},
		{"malformed JSON", `{`, false},
		{"empty body", ``, false},
		{"JSON null", `null`, false},
		{"not an object", `[]`, false},
		{"wrong type", `{"type":"ack","ticket":"tok"}`, false},
		{"missing type", `{"ticket":"tok"}`, false},
		{"missing ticket", `{"type":"hello","protocol_version":1}`, false},
		{"empty ticket", `{"type":"hello","ticket":""}`, false},
		{"null ticket", `{"type":"hello","ticket":null}`, false},
		{"numeric ticket", `{"type":"hello","ticket":123}`, false},
		{"unsupported version 2", `{"type":"hello","protocol_version":2,"ticket":"tok"}`, false},
		{"unsupported version 0", `{"type":"hello","protocol_version":0,"ticket":"tok"}`, false},
		{"negative version", `{"type":"hello","protocol_version":-1,"ticket":"tok"}`, false},
		{"float version", `{"type":"hello","protocol_version":1.0,"ticket":"tok"}`, false},
		{"exponent version", `{"type":"hello","protocol_version":1e0,"ticket":"tok"}`, false},
		{"string version", `{"type":"hello","protocol_version":"1","ticket":"tok"}`, false},
		{"null version", `{"type":"hello","protocol_version":null,"ticket":"tok"}`, false},
		{"duplicate ticket", `{"type":"hello","ticket":"a","ticket":"b"}`, false},
		{"duplicate version", `{"type":"hello","protocol_version":1,"protocol_version":1,"ticket":"tok"}`, false},
		{"case alias key", `{"type":"hello","TICKET":"tok"}`, false},
		{"case alias version", `{"type":"hello","Protocol_Version":1,"ticket":"tok"}`, false},
		{"trailing JSON", `{"type":"hello","ticket":"tok"}{}`, false},
		{"invalid UTF-8", "{\"type\":\"hello\",\"ticket\":\"\xff\"}", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decodeHello([]byte(tc.body))
			if tc.valid {
				if err != nil || got != "tok" {
					t.Fatalf("got (%q, %v), want (\"tok\", nil)", got, err)
				}
				return
			}
			if !errors.Is(err, domain.ErrProtocolViolation) || got != "" {
				t.Fatalf("want ErrProtocolViolation and empty ticket, got (%q, %v)", got, err)
			}
		})
	}
}

func TestWireReadHelloAndTightenReadLimit(t *testing.T) {
	ctx, wire, client := dialPair(t, 512)
	if err := wire.SetReadLimit(0); !errors.Is(err, domain.ErrInvalidLimits) {
		t.Fatalf("zero limit: %v", err)
	}
	if err := wire.SetReadLimit(math.MaxInt64); !errors.Is(err, domain.ErrInvalidLimits) {
		t.Fatalf("max int64 limit: %v", err)
	}

	bigTicket := strings.Repeat("t", 200)
	helloPayload := `{"type":"hello","protocol_version":1,"ticket":"` + bigTicket + `"}`
	if err := client.Write(ctx, ws.MessageText, []byte(helloPayload)); err != nil {
		t.Fatal(err)
	}
	got, err := wire.ReadHello(ctx)
	if err != nil || got != bigTicket {
		t.Fatalf("ReadHello: got len=%d err=%v", len(got), err)
	}

	// Tighten read limit for established ACKs.
	if err := wire.SetReadLimit(128); err != nil {
		t.Fatal(err)
	}
	oversizedAck := `{"type":"ack","delivery_id":"d","event_id":"e","pad":"` + strings.Repeat("x", 100) + `"}`
	if err := client.Write(ctx, ws.MessageText, []byte(oversizedAck)); err != nil {
		t.Fatal(err)
	}
	peerErr := make(chan error, 1)
	go func() { _, _, err := client.Read(ctx); peerErr <- err }()
	if _, err := wire.Read(ctx); !errors.Is(err, domain.ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge after tightening limit, got %v", err)
	}
	select {
	case err := <-peerErr:
		if ws.CloseStatus(err) != ws.StatusMessageTooBig {
			t.Fatalf("want close 1009, got %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func TestWireReadHelloRejectsBinaryFrame(t *testing.T) {
	ctx, wire, client := dialPair(t, testReadLimit)
	if err := client.Write(ctx, ws.MessageBinary, []byte(`{"type":"hello","ticket":"tok"}`)); err != nil {
		t.Fatal(err)
	}
	if tok, err := wire.ReadHello(ctx); !errors.Is(err, domain.ErrProtocolViolation) || tok != "" {
		t.Fatalf("got (%q, %v)", tok, err)
	}
}

func FuzzDecodeHello(f *testing.F) {
	for _, seed := range []string{
		`{"type":"hello","protocol_version":1,"ticket":"t"}`,
		`{"type":"hello","ticket":"t"}`,
		`{"type":"ack","ticket":"t"}`,
		`null`,
		`{`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		tok, err := decodeHello(data)
		if err != nil {
			if !errors.Is(err, domain.ErrProtocolViolation) || tok != "" {
				t.Fatalf("invalid error result: %q, %v", tok, err)
			}
			return
		}
		if !json.Valid(data) || tok == "" {
			t.Fatalf("invalid hello result: %q", tok)
		}
	})
}
