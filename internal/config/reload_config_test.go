package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestServiceTokensConfiguration(t *testing.T) {
	t1 := strings.Repeat("a", 32)
	t2 := strings.Repeat("b", 32)
	m := env()
	delete(m, "GRPC_SERVICE_TOKEN")
	m["GRPC_SERVICE_TOKENS"] = t1 + " " + t2
	c, err := parse(m)
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := c.EffectiveServiceTokens()
	if err != nil || len(tokens) != 2 || tokens[0] != t1 || tokens[1] != t2 {
		t.Fatalf("tokens=%v err=%v", tokens, err)
	}

	raw := `{"grpc":{"insecure":true,"service_tokens":["` + t1 + `","` + t2 + `"]},"http":{"insecure":true},"ticket":{"keys":{"primary":"` + base64.StdEncoding.EncodeToString(make([]byte, 32)) + `"}}}`
	c, err = parseFile(strings.NewReader(raw), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	tokens, err = c.EffectiveServiceTokens()
	if err != nil || len(tokens) != 2 {
		t.Fatalf("json tokens=%v err=%v", tokens, err)
	}

	// Environment override replaces rather than merges file tokens.
	c, err = parseFile(strings.NewReader(raw), func(k string) (string, bool) {
		if k == "GRPC_SERVICE_TOKENS" {
			return t2, true
		}
		return "", false
	})
	if err != nil {
		t.Fatal(err)
	}
	tokens, err = c.EffectiveServiceTokens()
	if err != nil || len(tokens) != 1 || tokens[0] != t2 {
		t.Fatalf("overridden tokens=%v err=%v", tokens, err)
	}
}

func TestSecretFilesLoadAndRejectConflicts(t *testing.T) {
	dir := t.TempDir()
	t1 := strings.Repeat("a", 32)
	t2 := strings.Repeat("b", 32)
	tokFile := filepath.Join(dir, "tokens.txt")
	if err := os.WriteFile(tokFile, []byte("\n"+t1+"\r\n\n"+t2+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	keyB64 := base64.StdEncoding.EncodeToString(make([]byte, 32))
	keysFile := filepath.Join(dir, "keys.json")
	if err := os.WriteFile(keysFile, []byte(`{"active_key":"k2","keys":{"k1":"`+keyB64+`","k2":"`+keyB64+`"}}`), 0600); err != nil {
		t.Fatal(err)
	}

	m := map[string]string{
		"GRPC_INSECURE":           "true",
		"HTTP_INSECURE":           "true",
		"GRPC_SERVICE_TOKEN_FILE": tokFile,
		"TICKET_KEYS_FILE":        keysFile,
	}
	c, err := parse(m)
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := c.EffectiveServiceTokens()
	if err != nil || len(tokens) != 2 || c.Keys.ActiveID != "k2" || len(c.Keys.Keys) != 2 {
		t.Fatalf("loaded secrets mismatch: tokens=%d keys=%+v err=%v", len(tokens), c.Keys, err)
	}

	// Conflicts with inline secrets are rejected.
	m["GRPC_SERVICE_TOKEN"] = strings.Repeat("c", 32)
	if _, err := parse(m); err == nil {
		t.Fatal("accepted conflicting service token file and inline token")
	}
	delete(m, "GRPC_SERVICE_TOKEN")
	m["TICKET_KEYS"] = "primary:" + keyB64
	if _, err := parse(m); err == nil {
		t.Fatal("accepted conflicting ticket keys file and inline keys")
	}
}

func TestSecretFileErrorsDoNotEchoSecrets(t *testing.T) {
	dir := t.TempDir()
	const secret = "short-secret-never-log"
	tokFile := filepath.Join(dir, "bad_tokens.txt")
	if err := os.WriteFile(tokFile, []byte(secret+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	m := env()
	delete(m, "GRPC_SERVICE_TOKEN")
	m["GRPC_SERVICE_TOKEN_FILE"] = tokFile
	_, err := parse(m)
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("missing error or leaked secret: %v", err)
	}

	keysFile := filepath.Join(dir, "bad_keys.json")
	if err := os.WriteFile(keysFile, []byte(`{"active_key":"p","keys":{"p":"`+secret+`"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	m = env()
	delete(m, "TICKET_KEYS")
	m["TICKET_KEYS_FILE"] = keysFile
	_, err = parse(m)
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("missing error or leaked secret: %v", err)
	}
}

func writeTestKeyPair(t *testing.T, dir, prefix string, serial int64) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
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
	cp := filepath.Join(dir, prefix+".crt")
	kp := filepath.Join(dir, prefix+".key")
	if err := os.WriteFile(cp, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kp, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	return cp, kp
}

func TestCertReloaderSwapsCertificateAtomically(t *testing.T) {
	dir := t.TempDir()
	c1, k1 := writeTestKeyPair(t, dir, "first", 101)
	c2, k2 := writeTestKeyPair(t, dir, "second", 202)
	tc, reloader, err := (Endpoint{CertFile: c1, KeyFile: k1}).TLSReloader()
	if err != nil || tc == nil || tc.MinVersion != tls.VersionTLS13 || tc.GetCertificate == nil {
		t.Fatalf("TLSReloader: %v %v", tc, err)
	}
	got, err := tc.GetCertificate(nil)
	if err != nil || got.Leaf == nil || got.Leaf.SerialNumber.Int64() != 101 {
		t.Fatalf("initial cert: %v %v", got, err)
	}
	if _, err := LoadCertificate(c1, k2); err == nil {
		t.Fatal("mismatched cert/key accepted")
	}
	next, err := LoadCertificate(c2, k2)
	if err != nil {
		t.Fatal(err)
	}
	reloader.Store(next)
	got, err = tc.GetCertificate(nil)
	if err != nil || got.Leaf == nil || got.Leaf.SerialNumber.Int64() != 202 {
		t.Fatalf("reloaded cert: %v %v", got, err)
	}
}
