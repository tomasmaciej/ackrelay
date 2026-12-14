package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestLoadClientCAsRejectsTruncatedTrailingPEM(t *testing.T) {
	dir := t.TempDir()
	ca1, _ := writeTestKeyPair(t, dir, "ca1", 501)
	b1, err := os.ReadFile(ca1)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		suffix string
	}{
		{"truncated second cert", "-----BEGIN CERTIFICATE-----\nMIIB"},
		{"stray end marker", "-----END CERTIFICATE-----\n"},
		{"trailing garbage", "unexpected trailing text\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "_")+".pem")
			if err := os.WriteFile(p, append(append([]byte(nil), b1...), []byte(tc.suffix)...), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadClientCAs(p); err == nil {
				t.Fatalf("accepted CA bundle with %s", tc.name)
			}
		})
	}
}

func TestLoadCertificateRejectsOversizedFiles(t *testing.T) {
	dir := t.TempDir()
	c1, k1 := writeTestKeyPair(t, dir, "ok", 601)
	big := filepath.Join(dir, "big.pem")
	if err := os.WriteFile(big, make([]byte, maxTLSFileBytes+1), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCertificate(big, k1); err == nil {
		t.Fatal("accepted oversized cert file")
	}
	if _, err := LoadCertificate(c1, big); err == nil {
		t.Fatal("accepted oversized key file")
	}
}

func TestCertReloaderPreBuildsImmutableGRPCConfig(t *testing.T) {
	dir := t.TempDir()
	c1, k1 := writeTestKeyPair(t, dir, "s1", 701)
	ca1, _ := writeTestKeyPair(t, dir, "ca1", 702)
	tc, reloader, err := (Endpoint{CertFile: c1, KeyFile: k1, ClientCAFile: ca1}).TLSReloaderWithALPN("h2")
	if err != nil {
		t.Fatal(err)
	}
	got1, err := tc.GetConfigForClient(nil)
	if err != nil {
		t.Fatal(err)
	}
	got2, err := tc.GetConfigForClient(nil)
	if err != nil {
		t.Fatal(err)
	}
	if got1 != got2 {
		t.Fatal("GetConfigForClient allocated a new tls.Config per call")
	}
	if !got1.SessionTicketsDisabled || !slices.Contains(got1.NextProtos, "h2") {
		t.Fatalf("unexpected pre-built config: SessionTicketsDisabled=%v NextProtos=%v", got1.SessionTicketsDisabled, got1.NextProtos)
	}
	// After StoreMaterial, pointer swaps atomically and retains h2 ALPN.
	cert1, err := LoadCertificate(c1, k1)
	if err != nil {
		t.Fatal(err)
	}
	reloader.StoreMaterial(cert1, nil)
	got3, err := tc.GetConfigForClient(nil)
	if err != nil || got3 == got1 || !slices.Contains(got3.NextProtos, "h2") || !got3.SessionTicketsDisabled {
		t.Fatalf("reloaded config mismatch: %+v %v", got3, err)
	}
}

func TestJSONServiceTokensRejectsUnicodeWhitespaceSmuggling(t *testing.T) {
	t1 := strings.Repeat("a", 32)
	t2 := strings.Repeat("b", 32)
	keyB64 := base64.StdEncoding.EncodeToString(make([]byte, 32))
	for _, tc := range []struct {
		name string
		sep  string
	}{
		{"vertical tab", `\u000b`},
		{"form feed", `\f`},
		{"nbsp", `\u00a0`},
		{"en quad", `\u2000`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := `{"grpc":{"insecure":true,"service_tokens":["` + t1 + tc.sep + t2 + `"]},"http":{"insecure":true},"ticket":{"keys":{"primary":"` + keyB64 + `"}}}`
			if _, err := parseFile(strings.NewReader(raw), func(string) (string, bool) { return "", false }); err == nil {
				t.Fatalf("smuggled %s inside JSON service_tokens was accepted", tc.name)
			}
		})
	}
}

func TestSecretPrecedenceAndConflictRules(t *testing.T) {
	dir := t.TempDir()
	t1 := strings.Repeat("a", 32)
	t2 := strings.Repeat("b", 32)
	keyB64 := base64.StdEncoding.EncodeToString(make([]byte, 32))

	tokFile := filepath.Join(dir, "tokens.txt")
	if err := os.WriteFile(tokFile, []byte(t2+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	keysFile := filepath.Join(dir, "keys.json")
	if err := os.WriteFile(keysFile, []byte(`{"active_key":"k2","keys":{"k2":"`+keyB64+`"}}`), 0600); err != nil {
		t.Fatal(err)
	}

	// 1. ENV GRPC_SERVICE_TOKENS replaces JSON grpc.service_token (no silent merge).
	raw := `{"grpc":{"insecure":true,"service_token":"` + t1 + `"},"http":{"insecure":true},"ticket":{"keys":{"primary":"` + keyB64 + `"}}}`
	c, err := parseFile(strings.NewReader(raw), func(k string) (string, bool) {
		if k == "GRPC_SERVICE_TOKENS" {
			return t2, true
		}
		return "", false
	})
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := c.EffectiveServiceTokens()
	if err != nil || len(tokens) != 1 || tokens[0] != t2 {
		t.Fatalf("ENV GRPC_SERVICE_TOKENS did not replace JSON service_token: %v %v", tokens, err)
	}

	// 2. ENV GRPC_SERVICE_TOKEN_FILE replaces JSON grpc.service_token (no conflict).
	c, err = parseFile(strings.NewReader(raw), func(k string) (string, bool) {
		if k == "GRPC_SERVICE_TOKEN_FILE" {
			return tokFile, true
		}
		return "", false
	})
	if err != nil {
		t.Fatal(err)
	}
	tokens, err = c.EffectiveServiceTokens()
	if err != nil || len(tokens) != 1 || tokens[0] != t2 {
		t.Fatalf("ENV GRPC_SERVICE_TOKEN_FILE did not replace JSON service_token: %v %v", tokens, err)
	}

	// 3. Combining GRPC_SERVICE_TOKEN and GRPC_SERVICE_TOKENS in ENV is rejected.
	m := env()
	m["GRPC_SERVICE_TOKENS"] = t2
	if _, err := parse(m); err == nil {
		t.Fatal("accepted both GRPC_SERVICE_TOKEN and GRPC_SERVICE_TOKENS in ENV")
	}

	// 4. Combining TICKET_KEYS_FILE with TICKET_ACTIVE_KEY in ENV is rejected.
	m = env()
	delete(m, "TICKET_KEYS")
	m["TICKET_KEYS_FILE"] = keysFile
	m["TICKET_ACTIVE_KEY"] = "other"
	if _, err := parse(m); err == nil {
		t.Fatal("accepted TICKET_KEYS_FILE together with TICKET_ACTIVE_KEY")
	}

	// 5. ENV TICKET_KEYS_FILE replaces JSON ticket.active_key + ticket.keys cleanly.
	rawWithActive := `{"grpc":{"insecure":true,"service_token":"` + t1 + `"},"http":{"insecure":true},"ticket":{"active_key":"primary","keys":{"primary":"` + keyB64 + `"}}}`
	c, err = parseFile(strings.NewReader(rawWithActive), func(k string) (string, bool) {
		if k == "TICKET_KEYS_FILE" {
			return keysFile, true
		}
		return "", false
	})
	if err != nil || c.Keys.ActiveID != "k2" {
		t.Fatalf("ENV TICKET_KEYS_FILE did not override JSON keys: %+v %v", c.Keys, err)
	}
}

func TestMaxIDBytesAbove128AndPropagationBeforeValidate(t *testing.T) {
	m := env()
	m["PUBLISH_MAX_ID_BYTES"] = "256"
	m["TICKET_MAX_ID_BYTES"] = "256"
	m["ACK_MAX_ID_BYTES"] = "256"
	m["WS_MAX_MESSAGE_BYTES"] = "4096"
	m["WS_MAX_OUTBOUND_MESSAGE_BYTES"] = "1048576"
	c, err := parse(m)
	if err != nil {
		t.Fatalf("valid MaxIDBytes=256 rejected: %v", err)
	}
	if c.Registry.MaxIDBytes != 256 || c.WebSocket.Session.MaxIDBytes != 256 || c.Native.Session.MaxIDBytes != 256 {
		t.Fatalf("MaxIDBytes not propagated before Validate: reg=%d ws=%d tcp=%d",
			c.Registry.MaxIDBytes, c.WebSocket.Session.MaxIDBytes, c.Native.Session.MaxIDBytes)
	}

	// Out-of-range PUBLISH_MAX_ID_BYTES is rejected.
	for _, bad := range []string{"31", "4097"} {
		m := env()
		m["PUBLISH_MAX_ID_BYTES"] = bad
		m["TICKET_MAX_ID_BYTES"] = "32"
		m["ACK_MAX_ID_BYTES"] = "4096"
		if _, err := parse(m); err == nil {
			t.Fatalf("accepted out-of-range PUBLISH_MAX_ID_BYTES=%s", bad)
		}
	}
}
