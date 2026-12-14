package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"runtime/debug"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCLIVersionAndArgumentErrors(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := runArgs([]string{"-version"}, &out, &errBuf); code != 0 {
		t.Fatalf("exit=%d stderr=%q", code, errBuf.String())
	}
	if !strings.HasPrefix(out.String(), "ackrelay ") {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runArgs([]string{"-version", "-check-config"}, &out, &errBuf); code != 2 {
		t.Fatalf("conflicting flags exit=%d", code)
	}

	out.Reset()
	errBuf.Reset()
	if code := runArgs([]string{"extra"}, &out, &errBuf); code != 2 {
		t.Fatalf("positional arg exit=%d", code)
	}

	out.Reset()
	errBuf.Reset()
	if code := runArgs([]string{"-h"}, &out, &errBuf); code != 0 {
		t.Fatalf("help exit=%d", code)
	}
}

func writeCLICert(t *testing.T, dir string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cp, kp := filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key")
	if err := os.WriteFile(cp, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kp, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	return cp, kp
}

func TestCLICheckConfig(t *testing.T) {
	dir := t.TempDir()
	cp, kp := writeCLICert(t, dir)
	token := strings.Repeat("a", 32)
	keyB64 := base64.StdEncoding.EncodeToString(make([]byte, 32))

	// 1. Valid TLS + mTLS config passes without binding listeners.
	cfgPath := filepath.Join(dir, "valid.json")
	raw := `{"grpc":{"insecure":false,"tls_cert_file":"` + cp + `","tls_key_file":"` + kp + `","tls_client_ca_file":"` + cp + `","service_token":"` + token + `"},"http":{"insecure":false,"tls_cert_file":"` + cp + `","tls_key_file":"` + kp + `"},"ticket":{"keys":{"primary":"` + keyB64 + `"}}}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if code := runArgs([]string{"-check-config", "-config", cfgPath}, &out, &errBuf); code != 0 {
		t.Fatalf("valid TLS check-config failed: code=%d stderr=%q", code, errBuf.String())
	}
	if strings.TrimSpace(out.String()) != "configuration valid" {
		t.Fatalf("unexpected stdout: %q", out.String())
	}

	// 2. Missing TLS certificate file fails check-config.
	missingPath := filepath.Join(dir, "missing_tls.json")
	badTLS := `{"grpc":{"insecure":false,"tls_cert_file":"` + filepath.Join(dir, "nope.crt") + `","tls_key_file":"` + kp + `","service_token":"` + token + `"},"http":{"insecure":true},"ticket":{"keys":{"primary":"` + keyB64 + `"}}}`
	if err := os.WriteFile(missingPath, []byte(badTLS), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := runArgs([]string{"-check-config", "-config", missingPath}, &out, &errBuf); code != 1 {
		t.Fatalf("missing TLS file exit=%d, want 1", code)
	}

	// 3. Invalid configuration fails check-config.
	invalidPath := filepath.Join(dir, "invalid.json")
	if err := os.WriteFile(invalidPath, []byte(`{"unknown":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := runArgs([]string{"-check-config", "-config", invalidPath}, &out, &errBuf); code != 1 {
		t.Fatalf("invalid JSON exit=%d, want 1", code)
	}
}

func TestFormatVersionExplicitCommitIgnoresVCSModified(t *testing.T) {
	info := &debug.BuildInfo{
		GoVersion: "go1.27.4",
		Main:      debug.Module{Version: "(devel)"},
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "1111111111111111"},
			{Key: "vcs.modified", Value: "true"},
		},
	}
	if got := formatVersion("v0.2.0", "abcdef0123456789", "go1.27.4", info); got != "ackrelay v0.2.0 (abcdef012345, go1.27.4)" {
		t.Fatalf("explicit commit appended dirty or wrong format: %q", got)
	}
	if got := formatVersion("", "", "go1.27.4", info); got != "ackrelay dev (111111111111-dirty, go1.27.4)" {
		t.Fatalf("VCS fallback mismatch: %q", got)
	}
}
