package config

import (
	"path/filepath"
	"testing"
)

func TestEndpointTLS_RejectsMissingCertificateAndAllowsExplicitPlaintext(t *testing.T) {
	p := filepath.Join(t.TempDir(), "missing.pem")
	if c, e := (Endpoint{CertFile: p, KeyFile: p}).TLS(); e == nil || c != nil {
		t.Fatal("missing certificate accepted")
	}
	if c, e := (Endpoint{Insecure: true}).TLS(); e != nil || c != nil {
		t.Fatalf("plaintext config: %v %v", c, e)
	}
}
