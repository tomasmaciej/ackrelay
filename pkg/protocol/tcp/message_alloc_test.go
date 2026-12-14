package tcp_test

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	tcp "github.com/tomasmaciej/ackrelay/pkg/protocol/tcp"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

type countingWriter struct {
	buf   bytes.Buffer
	calls int
	short bool
}

func (w *countingWriter) Write(p []byte) (int, error) {
	w.calls++
	if w.short && len(p) > 0 {
		return len(p) - 1, nil
	}
	return w.buf.Write(p)
}

func TestWriteMessageSingleWriteAndShortWrite(t *testing.T) {
	w := &countingWriter{}
	msg := wrapperspb.String("hello-single-write")
	if err := tcp.WriteMessage(w, msg, tcp.DefaultMaxFrameBytes); err != nil {
		t.Fatal(err)
	}
	if w.calls != 1 {
		t.Fatalf("expected 1 Write call, got %d", w.calls)
	}
	var got wrapperspb.StringValue
	if err := tcp.ReadMessage(&w.buf, &got, tcp.DefaultMaxFrameBytes); err != nil || got.Value != msg.Value {
		t.Fatalf("round-trip mismatch: %q %v", got.Value, err)
	}

	sw := &countingWriter{short: true}
	if err := tcp.WriteMessage(sw, msg, tcp.DefaultMaxFrameBytes); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("expected io.ErrShortWrite, got %v", err)
	}
}

func TestWriteMessageAllocations(t *testing.T) {
	msg := wrapperspb.String(strings.Repeat("a", 512))
	allocs := testing.AllocsPerRun(100, func() {
		if err := tcp.WriteMessage(io.Discard, msg, tcp.DefaultMaxFrameBytes); err != nil {
			t.Fatal(err)
		}
	})
	if allocs > 1 {
		t.Fatalf("WriteMessage allocated %.1f times per call, want <= 1", allocs)
	}
}

func BenchmarkWriteMessage(b *testing.B) {
	msg := wrapperspb.String(strings.Repeat("x", 1024))
	b.ReportAllocs()
	b.SetBytes(1024)
	for i := 0; i < b.N; i++ {
		if err := tcp.WriteMessage(io.Discard, msg, tcp.DefaultMaxFrameBytes); err != nil {
			b.Fatal(err)
		}
	}
}
