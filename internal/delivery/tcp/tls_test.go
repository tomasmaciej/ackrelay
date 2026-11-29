package tcp

import (
	"crypto/tls"
	"errors"
	"testing"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func TestNew_RequiresTLS13UnlessPlaintextExplicitlyEnabled(t *testing.T) {
	for _, tc := range []struct {
		name      string
		insecure  bool
		tlsConfig *tls.Config
		wantErr   bool
	}{
		{name: "missing TLS", wantErr: true},
		{name: "TLS 1.2 only", tlsConfig: &tls.Config{MaxVersion: tls.VersionTLS12}, wantErr: true},
		{name: "contradictory plaintext and TLS", insecure: true, tlsConfig: &tls.Config{}, wantErr: true},
		{name: "explicit plaintext", insecure: true},
		{name: "TLS 1.3", tlsConfig: &tls.Config{MinVersion: tls.VersionTLS13}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg, tracker, tickets := newTestTCPDependencies(t)
			cfg := DefaultConfig()
			cfg.TLS = tc.tlsConfig
			cfg.Insecure = tc.insecure
			srv, err := New(cfg, reg, tracker, tickets)
			if srv != nil {
				t.Cleanup(srv.Close)
			}
			if tc.wantErr {
				if !errors.Is(err, domain.ErrInvalidLimits) {
					t.Fatalf("want ErrInvalidLimits, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("valid transport configuration rejected: %v", err)
			}
		})
	}
}
