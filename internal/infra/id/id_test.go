package id

import (
	"bytes"
	"errors"
	"io"
	"regexp"
	"testing"
)

var hexID = regexp.MustCompile(`^[0-9a-f]{32}$`)

func TestNew_Format(t *testing.T) {
	got, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if !hexID.MatchString(got) {
		t.Fatalf("New() = %q, want 32 lowercase hex chars", got)
	}
}

func TestNewFrom_Deterministic(t *testing.T) {
	got, err := newFrom(bytes.NewReader(bytes.Repeat([]byte{0xab}, 16)))
	if err != nil {
		t.Fatal(err)
	}
	if want := "abababababababababababababababab"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestNewFrom_UnexpectedEOF(t *testing.T) {
	got, err := newFrom(bytes.NewReader(make([]byte, 5)))

	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("err = %v, want io.ErrUnexpectedEOF", err)
	}

	if got != "" {
		t.Fatalf("got %q, want empty ID", got)
	}
}

func TestNew_ReturnsDifferentValues(t *testing.T) {
	a, err := New()
	if err != nil {
		t.Fatal(err)
	}
	b, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatalf("two consecutive calls returned the same ID %q", a)
	}
}
