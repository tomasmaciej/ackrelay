package config

import (
	"crypto/tls"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGRPCClientCAConfiguration(t *testing.T) {
	m := env()
	delete(m, "GRPC_INSECURE")
	m["GRPC_TLS_CERT_FILE"] = "server.crt"
	m["GRPC_TLS_KEY_FILE"] = "server.key"
	m["GRPC_TLS_CLIENT_CA_FILE"] = "ca-env.pem"
	c, err := parse(m)
	if err != nil || c.GRPC.ClientCAFile != "ca-env.pem" {
		t.Fatalf("env parse: %q %v", c.GRPC.ClientCAFile, err)
	}

	keyB64 := base64.StdEncoding.EncodeToString(make([]byte, 32))
	raw := `{"grpc":{"insecure":false,"tls_cert_file":"s.crt","tls_key_file":"s.key","tls_client_ca_file":"ca-file.pem","service_token":"` + strings.Repeat("a", 32) + `"},"http":{"insecure":true},"ticket":{"keys":{"primary":"` + keyB64 + `"}}}`
	c, err = parseFile(strings.NewReader(raw), func(string) (string, bool) { return "", false })
	if err != nil || c.GRPC.ClientCAFile != "ca-file.pem" {
		t.Fatalf("file parse: %q %v", c.GRPC.ClientCAFile, err)
	}

	// Environment overrides JSON.
	c, err = parseFile(strings.NewReader(raw), func(k string) (string, bool) {
		if k == "GRPC_TLS_CLIENT_CA_FILE" {
			return "ca-override.pem", true
		}
		return "", false
	})
	if err != nil || c.GRPC.ClientCAFile != "ca-override.pem" {
		t.Fatalf("override parse: %q %v", c.GRPC.ClientCAFile, err)
	}

	// Reject client CA on insecure gRPC.
	m = env()
	m["GRPC_TLS_CLIENT_CA_FILE"] = "ca.pem"
	if _, err := parse(m); err == nil {
		t.Fatal("accepted client CA on insecure gRPC")
	}

	// Reject unknown client CA fields on HTTP/TCP JSON sections.
	for _, section := range []string{"http", "tcp"} {
		bad := `{"` + section + `":{"tls_client_ca_file":"ca.pem"}}`
		if _, err := parseFile(strings.NewReader(bad), func(k string) (string, bool) { v, ok := env()[k]; return v, ok }); err == nil {
			t.Fatalf("accepted client CA on %s section", section)
		}
	}
}

func TestLoadClientCAsAndDynamicReloader(t *testing.T) {
	dir := t.TempDir()
	c1, k1 := writeTestKeyPair(t, dir, "server1", 101)
	c2, k2 := writeTestKeyPair(t, dir, "server2", 202)
	ca1, _ := writeTestKeyPair(t, dir, "ca1", 301)
	ca2, _ := writeTestKeyPair(t, dir, "ca2", 302)

	// Multi-CA bundle succeeds.
	b1, err := os.ReadFile(ca1)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := os.ReadFile(ca2)
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(dir, "bundle.pem")
	if err := os.WriteFile(bundle, append(b1, b2...), 0600); err != nil {
		t.Fatal(err)
	}
	pool, err := LoadClientCAs(bundle)
	if err != nil || pool == nil {
		t.Fatalf("valid bundle rejected: %v", err)
	}

	// Reject empty, corrupt, private-key, or missing CA files.
	for _, tc := range []struct {
		name string
		path string
		data []byte
	}{
		{"missing", filepath.Join(dir, "missing.pem"), nil},
		{"empty", filepath.Join(dir, "empty.pem"), []byte("   \n")},
		{"private key", k1, nil},
		{"corrupt cert", filepath.Join(dir, "corrupt.pem"), append(b1, []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.data != nil {
				if err := os.WriteFile(tc.path, tc.data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := LoadClientCAs(tc.path); err == nil {
				t.Fatal("invalid CA bundle accepted")
			}
		})
	}

	// TLSReloader with ClientCAFile wires RequireAndVerifyClientCert and GetConfigForClient.
	tc, reloader, err := (Endpoint{CertFile: c1, KeyFile: k1, ClientCAFile: ca1}).TLSReloader()
	if err != nil || tc.ClientAuth != tls.RequireAndVerifyClientCert || tc.ClientCAs == nil || tc.GetConfigForClient == nil {
		t.Fatalf("TLSReloader mTLS: %+v %v", tc, err)
	}
	got, err := tc.GetConfigForClient(nil)
	if err != nil || got.ClientAuth != tls.RequireAndVerifyClientCert || got.ClientCAs == nil || got.MinVersion != tls.VersionTLS13 {
		t.Fatalf("initial GetConfigForClient: %+v %v", got, err)
	}
	nextCert, err := LoadCertificate(c2, k2)
	if err != nil {
		t.Fatal(err)
	}
	reloader.StoreMaterial(nextCert, nil)
	got, err = tc.GetConfigForClient(nil)
	if err != nil || got.ClientAuth != tls.NoClientCert || got.ClientCAs != nil || got.Certificates[0].Leaf.SerialNumber.Int64() != 202 {
		t.Fatalf("updated GetConfigForClient: %+v %v", got, err)
	}
}
