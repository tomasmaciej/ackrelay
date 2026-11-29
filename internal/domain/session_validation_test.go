package domain

import (
	"errors"
	"testing"
)

func TestSessionInfo_Validate(t *testing.T) {
	info := SessionInfo{ID: "s", UserID: "u", Transport: TransportTCP}
	if err := info.Validate(DefaultLimits()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*SessionInfo)
		want   error
	}{
		{"missing session", func(i *SessionInfo) { i.ID = "" }, ErrInvalidRecipients},
		{"missing user", func(i *SessionInfo) { i.UserID = "" }, ErrInvalidRecipients},
		{"invalid device", func(i *SessionInfo) { i.DeviceID = "\n" }, ErrInvalidRecipients},
		{"invalid kind", func(i *SessionInfo) { i.ClientKind = "bad\n" }, ErrInvalidClientKind},
		{"oversize kind", func(i *SessionInfo) { i.ClientKind = ClientKind(string(make([]byte, 129))) }, ErrInvalidClientKind},
		{"invalid transport", func(i *SessionInfo) { i.Transport = "unknown" }, ErrInvalidTransport},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := info
			tc.change(&i)
			if err := i.Validate(DefaultLimits()); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}
