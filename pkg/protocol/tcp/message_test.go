package tcp_test

import (
	"bytes"
	"errors"
	"io"
	"testing"

	tcp "github.com/tomasmaciej/ackrelay/pkg/protocol/tcp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestMessageRoundTrip(t *testing.T) {
	var stream bytes.Buffer
	for _, value := range []string{"first", "second"} {
		if err := tcp.WriteMessage(&stream, wrapperspb.String(value), tcp.DefaultMaxFrameBytes); err != nil {
			t.Fatal(err)
		}
	}
	for _, value := range []string{"first", "second"} {
		dst := wrapperspb.String("old")
		if err := tcp.ReadMessage(&stream, dst, tcp.DefaultMaxFrameBytes); err != nil || dst.Value != value {
			t.Fatalf("got %q, %v", dst.Value, err)
		}
	}
	if err := tcp.ReadMessage(&stream, new(wrapperspb.StringValue), 64); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
}

func TestWriteMessageRejectsWithoutWriting(t *testing.T) {
	var typedNil *wrapperspb.StringValue
	for _, tc := range []struct {
		name string
		msg  proto.Message
		max  uint32
		want error
	}{
		{"nil", nil, 64, tcp.ErrInvalidMessage},
		{"typed nil", typedNil, 64, tcp.ErrInvalidMessage},
		{"empty", wrapperspb.String(""), 64, tcp.ErrEmptyFrame},
		{"too large", wrapperspb.String("abc"), 4, tcp.ErrFrameTooLarge},
		{"invalid UTF8", wrapperspb.String("\xff"), 64, tcp.ErrInvalidMessage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var b bytes.Buffer
			if err := tcp.WriteMessage(&b, tc.msg, tc.max); !errors.Is(err, tc.want) || b.Len() != 0 {
				t.Fatalf("got %v, %d written", err, b.Len())
			}
		})
	}
}

func TestReadMessageErrors(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input []byte
		want  error
	}{
		{"malformed protobuf", []byte{0, 0, 0, 1, 0xff}, tcp.ErrProtocolViolation},
		{"oversize", []byte{0, 0, 0, 65}, tcp.ErrFrameTooLarge},
		{"empty frame", []byte{0, 0, 0, 0}, tcp.ErrProtocolViolation},
		{"truncated", []byte{0, 0, 0, 2, 1}, io.ErrUnexpectedEOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tcp.ReadMessage(bytes.NewReader(tc.input), new(wrapperspb.StringValue), 64); !errors.Is(err, tc.want) {
				t.Fatalf("got %v want %v", err, tc.want)
			}
		})
	}
	var typedNil *wrapperspb.StringValue
	for _, dst := range []proto.Message{nil, typedNil} {
		r := bytes.NewReader([]byte{0, 0, 0, 1, 1})
		if err := tcp.ReadMessage(r, dst, 64); !errors.Is(err, tcp.ErrInvalidMessage) || r.Len() != 5 {
			t.Fatalf("got %v, remaining %d", err, r.Len())
		}
	}
}

func TestWriteMessageExactLimit(t *testing.T) {
	var b bytes.Buffer
	m := wrapperspb.String("abc")
	limit := uint32(proto.Size(m))
	if err := tcp.WriteMessage(&b, m, limit); err != nil {
		t.Fatal(err)
	}
	var dst wrapperspb.StringValue
	if err := tcp.ReadMessage(&b, &dst, limit); err != nil || !proto.Equal(m, &dst) {
		t.Fatalf("got %v, %v", &dst, err)
	}
}

func TestMessageWireFormat(t *testing.T) {
	var b bytes.Buffer
	if err := tcp.WriteMessage(&b, wrapperspb.String("abc"), 5); err != nil {
		t.Fatal(err)
	}
	want := []byte{0, 0, 0, 5, 0x0a, 3, 'a', 'b', 'c'}
	if !bytes.Equal(b.Bytes(), want) {
		t.Fatalf("got %x, want %x", b.Bytes(), want)
	}
}
