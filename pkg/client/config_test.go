package client

import (
	"strings"
	"testing"
)

func TestConfigTokenFormat(t *testing.T) {
	for _, suffix := range []string{"\x00", "\x7f", "é", " "} {
		if (Config{Address: "localhost:50051", ServiceToken: strings.Repeat("a", 32) + suffix}).Validate() == nil {
			t.Fatal("accepted invalid token")
		}
	}
}

func TestConfigTokenLength(t *testing.T) {
	for _, tc := range []struct {
		length int
		valid  bool
	}{{31, false}, {32, true}, {1024, true}, {1025, false}} {
		cfg := Config{Address: "localhost:50051", ServiceToken: strings.Repeat("a", tc.length)}
		if err := cfg.Validate(); (err == nil) != tc.valid {
			t.Errorf("length %d: unexpected validation result: %v", tc.length, err)
		}
	}
}
