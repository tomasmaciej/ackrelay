package tcp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strconv"
	"testing"
	"testing/iotest"
)

func TestReadFrame_Errors(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
		want  error
	}{
		{"empty stream", nil, io.EOF},
		{"truncated header", []byte{0, 0}, io.ErrUnexpectedEOF},
		{"zero length", []byte{0, 0, 0, 0}, ErrProtocolViolation},
		{"too large", []byte{0, 0, 0, 4}, ErrFrameTooLarge},
		{"huge length", []byte{0xff, 0xff, 0xff, 0xff}, ErrFrameTooLarge},
		{"header without body", []byte{0, 0, 0, 3}, io.ErrUnexpectedEOF},
		{"truncated body", []byte{0, 0, 0, 3, 1}, io.ErrUnexpectedEOF},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ReadFrame(bytes.NewReader(tc.input), 3)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if got != nil {
				t.Fatalf("payload = %v, want nil on error", got)
			}
		})
	}
}

func TestReadFrame_PropagatesReaderError(t *testing.T) {
	boom := errors.New("boom")
	input := io.MultiReader(bytes.NewReader([]byte{0, 0, 0, 3, 'a'}), iotest.ErrReader(boom))
	got, err := ReadFrame(input, 3)
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want %v", err, boom)
	}
	if got != nil {
		t.Fatalf("payload = %v, want nil on error", got)
	}
}

func TestReadFrame_AcceptsPayloadOfExactlyMaxLen(t *testing.T) {
	got, err := ReadFrame(bytes.NewReader([]byte{0, 0, 0, 3, 'a', 'b', 'c'}), 3)
	if err != nil || string(got) != "abc" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestReadFrame_FragmentedInput(t *testing.T) {
	r := iotest.OneByteReader(bytes.NewReader([]byte{0, 0, 0, 3, 'a', 'b', 'c'}))
	got, err := ReadFrame(r, 3)
	if err != nil || string(got) != "abc" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestReadFrame_ConsumesExactlyOneFrame(t *testing.T) {
	var stream bytes.Buffer
	for _, p := range []string{"one", "three"} {
		if err := WriteFrame(&stream, []byte(p), 8); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []string{"one", "three"} {
		got, err := ReadFrame(&stream, 8)
		if err != nil || string(got) != want {
			t.Fatalf("got %q, %v; want %q", got, err, want)
		}
	}
	if _, err := ReadFrame(&stream, 8); err != io.EOF {
		t.Fatalf("after last frame err = %v, want io.EOF", err)
	}
}

func TestReadFrame_RejectsLengthBeyondIntOn32Bit(t *testing.T) {
	if strconv.IntSize != 32 {
		t.Skip("requires 32-bit int")
	}
	got, err := ReadFrame(bytes.NewReader([]byte{0x80, 0, 0, 0}), ^uint32(0))
	if got != nil || !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("got %v, %v; want nil, ErrFrameTooLarge", got, err)
	}
}

func TestWriteFrame_WritesCompleteFrame(t *testing.T) {
	var calls int
	var written []byte
	w := writerFunc(func(p []byte) (int, error) { calls++; written = append(written, p...); return len(p), nil })
	if err := WriteFrame(w, []byte("abc"), 3); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("write calls = %d, want 1", calls)
	}
	want := []byte{0, 0, 0, 3, 'a', 'b', 'c'}
	if !bytes.Equal(written, want) {
		t.Fatalf("wire bytes = %v, want %v", written, want)
	}
}

func TestWriteFrame_LengthIsBigEndian(t *testing.T) {
	payload := bytes.Repeat([]byte{'x'}, 0x0102)
	var buf bytes.Buffer
	if err := WriteFrame(&buf, payload, 0x0102); err != nil {
		t.Fatal(err)
	}
	if got, want := buf.Bytes()[:headerSize], []byte{0, 0, 0x01, 0x02}; !bytes.Equal(got, want) {
		t.Fatalf("header = %v, want %v", got, want)
	}
}

func TestWriteFrame_RejectsInvalidPayload(t *testing.T) {
	tests := []struct {
		name    string
		payload []byte
		maxLen  uint32
		want    error
	}{
		{"nil payload", nil, 3, ErrEmptyFrame},
		{"empty payload", []byte{}, 3, ErrEmptyFrame},
		{"over limit", []byte("abcd"), 3, ErrFrameTooLarge},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			err := WriteFrame(&buf, tc.payload, tc.maxLen)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if buf.Len() != 0 {
				t.Fatalf("wrote %d bytes despite error, want 0", buf.Len())
			}
		})
	}
}

func TestWriteFrame_WriterFailures(t *testing.T) {
	tests := []struct {
		name string
		w    io.Writer
		want error
	}{
		{"closed connection", writerFunc(func([]byte) (int, error) { return 0, io.ErrClosedPipe }), io.ErrClosedPipe},
		{"no progress", writerFunc(func([]byte) (int, error) { return 0, nil }), io.ErrShortWrite},
		{"short write without error", writerFunc(func(p []byte) (int, error) { return len(p) - 1, nil }), io.ErrShortWrite},
		{"fails inside header", writerFunc(func([]byte) (int, error) { return 2, io.ErrClosedPipe }), io.ErrClosedPipe},
		{"fails at header/payload boundary", writerFunc(func([]byte) (int, error) { return headerSize, io.ErrClosedPipe }), io.ErrClosedPipe},
		{"fails inside payload", writerFunc(func([]byte) (int, error) { return headerSize + 1, io.ErrClosedPipe }), io.ErrClosedPipe},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := WriteFrame(tc.w, []byte("abc"), 32)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func FuzzReadFrame(f *testing.F) {
	f.Add([]byte{0, 0, 0, 3, 'a', 'b', 'c'})
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{0, 0, 0, 3})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, input []byte) {
		const maxLen = 64
		r := bytes.NewReader(input)
		payload, err := ReadFrame(r, maxLen)
		var wantErr error
		var length uint32
		switch {
		case len(input) == 0:
			wantErr = io.EOF
		case len(input) < headerSize:
			wantErr = io.ErrUnexpectedEOF
		default:
			length = binary.BigEndian.Uint32(input[:headerSize])
			switch {
			case length == 0:
				wantErr = ErrProtocolViolation
			case length > maxLen:
				wantErr = ErrFrameTooLarge
			case len(input)-headerSize < int(length):
				wantErr = io.ErrUnexpectedEOF
			}
		}
		if wantErr != nil {
			if !errors.Is(err, wantErr) || payload != nil {
				t.Fatalf("got %v, %v; want nil, %v", payload, err, wantErr)
			}
			return
		}
		if err != nil {
			t.Fatalf("valid frame rejected: %v", err)
		}
		consumed := headerSize + int(length)
		if !bytes.Equal(payload, input[headerSize:consumed]) {
			t.Fatal("payload differs from frame contents")
		}
		if r.Len() != len(input)-consumed {
			t.Fatal("read consumed an incorrect number of bytes")
		}
	})
}

func FuzzFrameRoundTrip(f *testing.F) {
	f.Add([]byte("abc"))
	f.Fuzz(func(t *testing.T, payload []byte) {
		if len(payload) == 0 || len(payload) > 1024 {
			t.Skip()
		}
		var buf bytes.Buffer
		if err := WriteFrame(&buf, payload, 1024); err != nil {
			t.Fatal(err)
		}
		got, err := ReadFrame(&buf, 1024)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("round trip failed: %q, %v", got, err)
		}
	})
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
