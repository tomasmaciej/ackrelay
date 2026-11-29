package security

import (
	"strings"
	"testing"
)

func TestValidServiceToken(t *testing.T) {
	for _, tc := range []struct {
		name   string
		length int
		want   bool
	}{
		{"empty", 0, false},
		{"below_minimum", 31, false},
		{"minimum", 32, true},
		{"maximum", 1024, true},
		{"above_maximum", 1025, false},
		{"oversized", 32768, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidServiceToken(strings.Repeat("a", tc.length)); got != tc.want {
				t.Fatalf("length %d: got %t, want %t", tc.length, got, tc.want)
			}
		})
	}
}

func TestValidServiceTokenBytes(t *testing.T) {
	// Exercise every byte at both ends and inside a token of valid length.
	for _, offset := range []int{0, 15, 31} {
		for b := 0; b < 256; b++ {
			token := []byte(strings.Repeat("a", 32))
			token[offset] = byte(b)
			want := b >= 33 && b <= 126
			if got := ValidServiceToken(string(token)); got != want {
				t.Errorf("byte 0x%02x at offset %d: got %t, want %t", b, offset, got, want)
			}
		}
	}
	if ValidServiceToken(strings.Repeat("a", 32) + "é") {
		t.Fatal("non-ASCII token accepted")
	}
}

func TestValidOrigin(t *testing.T) {
	for _, s := range []string{"example.com", "localhost:8080", "127.0.0.1", "[::1]", "[::1]:443"} {
		if !ValidOrigin(s) {
			t.Errorf("valid origin rejected: %q", s)
		}
	}
	for _, s := range []string{"", "*", "*.example.com", "https://example.com", "example.com/path", "user@example.com", "example.com:0", "example.com:65536", "example.com:abc", "example.com:", "bad..example", "-example.com", "[example.com]", "[example.com]:443", "example.com\n"} {
		if ValidOrigin(s) {
			t.Errorf("invalid origin accepted: %q", s)
		}
	}
}
