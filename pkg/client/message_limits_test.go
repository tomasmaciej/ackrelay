package client

import "testing"

func TestMessageLimits(t *testing.T) {
	if err := DefaultMessageLimits().Validate(); err != nil {
		t.Fatal(err)
	}
	for _, l := range []MessageLimits{{0, 1}, {1, 0}, {(16 << 20) + 1, 1}, {1, (16 << 20) + 1}, {-1, 1}} {
		if l.Validate() == nil {
			t.Fatal(l)
		}
	}
	if err := (MessageLimits{16 << 20, 16 << 20}).Validate(); err != nil {
		t.Fatal(err)
	}
}
