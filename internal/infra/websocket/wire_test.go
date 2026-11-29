package websocket

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	"github.com/tomasmaciej/ackrelay/internal/delivery/connection"
	"github.com/tomasmaciej/ackrelay/internal/domain"
	"github.com/tomasmaciej/ackrelay/internal/session"
)

const testReadLimit = 4096

func dialPair(t *testing.T, limit int64) (context.Context, *Wire, *ws.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	type result struct {
		wire *Wire
		err  error
	}
	accepted := make(chan result)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire, err := Accept(w, r, nil, limit)
		select {
		case accepted <- result{wire, err}:
		case <-ctx.Done():
			if wire != nil {
				wire.Close(domain.CloseTransportError)
			}
		}
	}))
	t.Cleanup(func() { cancel(); srv.Close() })
	client, _, err := ws.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.CloseNow() })
	select {
	case got := <-accepted:
		if got.err != nil {
			t.Fatal(got.err)
		}
		t.Cleanup(func() { got.wire.Close(domain.CloseTransportError) })
		if got.wire.raw == nil {
			t.Fatal("server socket not retained")
		}
		return ctx, got.wire, client
	case <-ctx.Done():
		t.Fatal(ctx.Err())
		return nil, nil, nil
	}
}

func readText(t *testing.T, ctx context.Context, c *ws.Conn) []byte {
	t.Helper()
	typ, data, err := c.Read(ctx)
	if err != nil || typ != ws.MessageText {
		t.Fatalf("read: type=%v, err=%v", typ, err)
	}
	return data
}

func TestNewWire_RejectsInvalidArguments(t *testing.T) {
	if wire, err := NewWire(nil, testReadLimit); wire != nil || err == nil {
		t.Fatalf("nil connection: %v, %v", wire, err)
	}
	_, wire, _ := dialPair(t, testReadLimit)
	for _, limit := range []int64{-1, 0, math.MaxInt64} {
		if got, err := NewWire(wire.conn, limit); got != nil || !errors.Is(err, domain.ErrInvalidLimits) {
			t.Fatalf("limit %d: %v, %v", limit, got, err)
		}
	}
}

func TestWire_ReadyEventAck(t *testing.T) {
	ctx, wire, client := dialPair(t, testReadLimit)
	if err := wire.Ready(ctx, "s"); err != nil {
		t.Fatal(err)
	}
	assertJSONEqual(t, readText(t, ctx, client), `{"type":"ready","protocol_version":1,"session_id":"s"}`)
	d := domain.Delivery{ID: "d", AckRequired: true, Event: domain.Event{ID: "e", Type: "t", PayloadJSON: []byte(`{"a":1}`)}}
	if err := wire.Write(ctx, d); err != nil {
		t.Fatal(err)
	}
	assertJSONEqual(t, readText(t, ctx, client), `{"type":"event","delivery_id":"d","ack_required":true,"event":{"id":"e","type":"t","payload":{"a":1}}}`)
	if err := client.Write(ctx, ws.MessageText, []byte(`{"type":"ack","delivery_id":"d","event_id":"e"}`)); err != nil {
		t.Fatal(err)
	}
	got, err := wire.Read(ctx)
	if err != nil || got != (domain.Acknowledgement{DeliveryID: "d", EventID: "e"}) {
		t.Fatalf("ack: %+v, %v", got, err)
	}
}

func TestWire_WriteRejectsMalformedPayloadWithoutCorruptingConnection(t *testing.T) {
	ctx, wire, client := dialPair(t, testReadLimit)
	d := domain.Delivery{ID: "d", Event: domain.Event{ID: "e", Type: "t", PayloadJSON: []byte("{")}}
	var marshalErr *json.MarshalerError
	if err := wire.Write(ctx, d); !errors.As(err, &marshalErr) {
		t.Fatalf("want marshal error, got %v", err)
	}
	d.Event.PayloadJSON = []byte(`null`)
	if err := wire.Write(ctx, d); err != nil {
		t.Fatal(err)
	}
	assertJSONEqual(t, readText(t, ctx, client), `{"type":"event","delivery_id":"d","ack_required":false,"event":{"id":"e","type":"t","payload":null}}`)
}

func TestWire_ReadRejectsBinaryMessage(t *testing.T) {
	ctx, wire, client := dialPair(t, testReadLimit)
	if err := client.Write(ctx, ws.MessageBinary, []byte(`{"type":"ack","delivery_id":"d","event_id":"e"}`)); err != nil {
		t.Fatal(err)
	}
	got, err := wire.Read(ctx)
	if !errors.Is(err, domain.ErrProtocolViolation) || got != (domain.Acknowledgement{}) {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestWire_ReadPropagatesTransportErrors(t *testing.T) {
	t.Run("closed peer", func(t *testing.T) {
		ctx, wire, client := dialPair(t, testReadLimit)
		client.CloseNow()
		got, err := wire.Read(ctx)
		assertTransportError(t, got, err)
		if errors.Is(err, io.EOF) {
			t.Fatal("abrupt disconnect classified as normal")
		}
	})
	t.Run("cancelled context", func(t *testing.T) {
		ctx, wire, _ := dialPair(t, testReadLimit)
		ctx, cancel := context.WithCancel(ctx)
		cancel()
		got, err := wire.Read(ctx)
		assertTransportError(t, got, err)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("want cancellation, got %v", err)
		}
	})
}

func assertTransportError(t *testing.T, got domain.Acknowledgement, err error) {
	t.Helper()
	if err == nil || errors.Is(err, domain.ErrProtocolViolation) || got != (domain.Acknowledgement{}) {
		t.Fatalf("want zero ack and transport error, got %+v, %v", got, err)
	}
}

func TestWire_EnforcesReadLimit(t *testing.T) {
	const limit = 128
	ctx, wire, client := dialPair(t, limit)
	prefix := `{"type":"ack","delivery_id":"d","event_id":"e","padding":"`
	suffix := `"}`
	body := prefix + strings.Repeat("x", limit-len(prefix)-len(suffix)) + suffix
	if err := client.Write(ctx, ws.MessageText, []byte(body)); err != nil {
		t.Fatal(err)
	}
	got, err := wire.Read(ctx)
	if err != nil || got != (domain.Acknowledgement{DeliveryID: "d", EventID: "e"}) {
		t.Fatalf("exact limit: %+v, %v", got, err)
	}
	body = prefix + strings.Repeat("x", limit+1-len(prefix)-len(suffix)) + suffix
	if err := client.Write(ctx, ws.MessageText, []byte(body)); err != nil {
		t.Fatal(err)
	}
	// Read on both sides so the close handshake can finish.
	peerErr := make(chan error, 1)
	go func() { _, _, err := client.Read(ctx); peerErr <- err }()
	got, err = wire.Read(ctx)
	if !errors.Is(err, domain.ErrFrameTooLarge) || got != (domain.Acknowledgement{}) {
		t.Fatalf("oversized: %+v, %v", got, err)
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

func TestWire_Ping(t *testing.T) {
	ctx, wire, client := dialPair(t, testReadLimit)
	serverDone := make(chan error, 1)
	clientDone := make(chan error, 1)
	go func() { _, err := wire.Read(ctx); serverDone <- err }()
	go func() { _, _, err := client.Read(ctx); clientDone <- err }()
	defer func() { wire.Close(domain.CloseTransportError); client.CloseNow(); <-serverDone; <-clientDone }()
	if err := wire.Ping(ctx); err != nil {
		t.Fatalf("ping: %v", err)
	}
}

func TestWire_CloseUnblocksRead(t *testing.T) {
	ctx, wire, _ := dialPair(t, testReadLimit)
	done := make(chan error, 1)
	go func() { _, err := wire.Read(ctx); done <- err }()
	wire.Close(domain.CloseTransportError)
	select {
	case err := <-done:
		if err == nil || errors.Is(err, domain.ErrProtocolViolation) || ctx.Err() != nil {
			t.Fatalf("unexpected read result: %v (context: %v)", err, ctx.Err())
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func TestWire_ReadNormalPeerClose(t *testing.T) {
	ctx, wire, client := dialPair(t, testReadLimit)
	done := make(chan error, 1)
	go func() { done <- client.Close(ws.StatusNormalClosure, "done") }()
	got, err := wire.Read(ctx)
	if !errors.Is(err, io.EOF) || got != (domain.Acknowledgement{}) {
		t.Fatalf("normal close: %+v, %v", got, err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func TestWire_CloseSendsStatus(t *testing.T) {
	for _, tc := range []struct {
		reason domain.CloseReason
		status ws.StatusCode
	}{
		{domain.CloseNormal, ws.StatusNormalClosure},
		{domain.CloseShutdown, ws.StatusGoingAway},
		{domain.CloseAdministrative, ws.StatusPolicyViolation},
		{domain.CloseReplaced, ws.StatusPolicyViolation},
		{domain.CloseSlowConsumer, ws.StatusPolicyViolation},
		{domain.CloseProtocolError, ws.StatusPolicyViolation},
	} {
		t.Run(string(tc.reason), func(t *testing.T) {
			ctx, wire, client := dialPair(t, testReadLimit)
			done := make(chan struct{})
			go func() { defer close(done); wire.Close(tc.reason) }()
			_, _, err := client.Read(ctx)
			if ws.CloseStatus(err) != tc.status {
				t.Fatalf("status: %v, want %v", err, tc.status)
			}
			var ce ws.CloseError
			if !errors.As(err, &ce) || ce.Reason != string(tc.reason) {
				t.Fatalf("reason: %v", err)
			}
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			wire.Close(tc.reason)
		})
	}
}

type discardAcker struct{}

func (discardAcker) Ack(domain.Acknowledgement) bool { return false }

func TestWire_ProtocolViolationClosesSession(t *testing.T) {
	ctx, wire, client := dialPair(t, testReadLimit)
	cfg := connection.DefaultConfig()
	sess, err := session.New(domain.SessionInfo{ID: "s", UserID: "u", Transport: domain.TransportWebSocket}, cfg.Session)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- connection.Run(ctx, sess, wire, discardAcker{}, cfg) }()
	if err := client.Write(ctx, ws.MessageBinary, []byte("ack")); err != nil {
		t.Fatal(err)
	}
	_, _, err = client.Read(ctx)
	if ws.CloseStatus(err) != ws.StatusPolicyViolation {
		t.Fatalf("close status: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if sess.Reason() != domain.CloseProtocolError {
		t.Fatalf("session reason: %s", sess.Reason())
	}
}
