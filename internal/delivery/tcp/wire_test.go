package tcp

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	"github.com/tomasmaciej/ackrelay/internal/delivery/connection"
	"github.com/tomasmaciej/ackrelay/internal/domain"
	frame "github.com/tomasmaciej/ackrelay/pkg/protocol/tcp"
)

func TestWireReadPreservesProtocolAndTransportErrors(t *testing.T) {
	for _, tc := range []struct {
		name   string
		data   []byte
		want   error
		public error
	}{
		{"EOF", nil, io.EOF, nil},
		{"truncated frame", []byte{0, 0, 0, 2, 1}, io.ErrUnexpectedEOF, nil},
		{"empty frame", []byte{0, 0, 0, 0}, domain.ErrProtocolViolation, frame.ErrProtocolViolation},
		{"oversized frame", []byte{0, 0, 0, 65}, domain.ErrFrameTooLarge, frame.ErrFrameTooLarge},
		{"malformed protobuf", []byte{0, 0, 0, 1, 0xff}, domain.ErrProtocolViolation, frame.ErrProtocolViolation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader, writer := net.Pipe()
			defer reader.Close()
			defer writer.Close()
			deadline := time.Now().Add(time.Second)
			if err := reader.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			if err := writer.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			sent := make(chan error, 1)
			go func() {
				var err error
				if len(tc.data) > 0 {
					_, err = writer.Write(tc.data)
				}
				_ = writer.Close()
				sent <- err
			}()
			w := wire{c: reader, max: 64}
			ack, err := w.Read(context.Background())
			if sendErr := <-sent; sendErr != nil {
				t.Fatal(sendErr)
			}
			if ack != (domain.Acknowledgement{}) || !errors.Is(err, tc.want) || (tc.public != nil && !errors.Is(err, tc.public)) {
				t.Fatalf("got %#v, %v; want %v (public %v)", ack, err, tc.want, tc.public)
			}
		})
	}
}

func TestWireRejectsPongFlood(t *testing.T) {
	r, w := net.Pipe()
	defer r.Close()
	defer w.Close()
	_ = r.SetDeadline(time.Now().Add(time.Second))
	_ = w.SetDeadline(time.Now().Add(time.Second))
	b, e := connection.NewTrafficBudget(connection.DefaultTrafficConfig())
	if e != nil {
		t.Fatal(e)
	}
	v := wire{c: r, max: 1024, inbound: 128, control: connection.NewFrameLimiter(1, 1), traffic: b}
	sent := make(chan error, 1)
	go func() {
		for i := 0; i < 2; i++ {
			if e := frame.WriteMessage(w, &pb.ClientFrame{Body: &pb.ClientFrame_Pong{Pong: &pb.Pong{Nonce: 1}}}, 1024); e != nil {
				sent <- e
				return
			}
		}
		sent <- nil
	}()
	if _, err := v.Read(context.Background()); !errors.Is(err, domain.ErrProtocolViolation) {
		t.Fatal(err)
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	stats := b.Snapshot()
	if stats.Allowed[connection.TrafficControl] != 1 || stats.LocalRejected[connection.TrafficControl] != 1 {
		t.Fatal(stats)
	}
}

func TestWireInboundLimitIndependentOfOutbound(t *testing.T) {
	r, w := net.Pipe()
	defer r.Close()
	defer w.Close()
	_ = r.SetDeadline(time.Now().Add(time.Second))
	_ = w.SetDeadline(time.Now().Add(time.Second))
	done := make(chan error, 1)
	go func() { _, e := w.Write([]byte{0, 0, 0, 129}); done <- e }()
	v := wire{c: r, max: 1024, inbound: 128}
	if _, err := v.Read(context.Background()); !errors.Is(err, domain.ErrFrameTooLarge) {
		t.Fatal(err)
	}
	if e := <-done; e != nil {
		t.Fatal(e)
	}
}
