package client

import (
	"crypto/tls"
	"strings"
	"testing"
)

func TestNew_RejectsTLS12OnlyConfiguration(t *testing.T) {
	cfg := Config{Address: "localhost:50051", ServiceToken: strings.Repeat("a", 32), TLS: &tls.Config{MaxVersion: tls.VersionTLS12}}
	c, err := New(cfg)
	if c != nil {
		defer c.Close()
	}
	if err == nil {
		t.Fatal("TLS 1.2-only configuration was accepted")
	}
}

func TestNew_DoesNotMutateCallerTLSConfiguration(t *testing.T) {
	tlsConfig := &tls.Config{ServerName: "localhost", MinVersion: tls.VersionTLS12}
	cfg := Config{Address: "localhost:50051", ServiceToken: strings.Repeat("a", 32), TLS: tlsConfig}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Errorf("close client: %v", err)
		}
	})
	if tlsConfig.MinVersion != tls.VersionTLS12 || tlsConfig.ServerName != "localhost" {
		t.Fatal("caller TLS configuration was mutated")
	}
}
