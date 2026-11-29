package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFileAndEnvironmentPrecedence(t *testing.T) {
	m := env()
	raw := `{"grpc":{"insecure":true,"service_token":"` + m["GRPC_SERVICE_TOKEN"] + `"},"http":{"insecure":true},"ticket":{"keys":{"primary":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}},"websocket":{"queue_size":12,"origins":["example.com"]},"publish":{"default_ack_timeout":"2s"},"metrics_enabled":false}`
	c, err := parseFile(strings.NewReader(raw), func(k string) (string, bool) {
		if k == "WS_QUEUE_SIZE" {
			return "18", true
		}
		return "", false
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.WebSocket.Session.QueueSize != 18 || c.Publish.DefaultAckTimeout != 2*time.Second || c.MetricsEnabled || len(c.Origins) != 1 || c.Origins[0] != "example.com" || c.Keys.ActiveID != "primary" {
		t.Fatal("wrong merged configuration")
	}
}

func TestFileRejectsMalformedConfiguration(t *testing.T) {
	for _, raw := range []string{`null`, `{} {}`, `{"grpc":{},"grpc":{}}`, `{"grpc":{"addr":"x","addr":"y"}}`, `{"websocket":{"queue_size":"12"}}`, `{"websocket":{"enabled":1}}`, `{"ticket":{"keys":{"primary":"a","primary":"b"}}}`, `{"websocket":{"origins":[null]}}`, `{"websocket":{"queue_szie":12}}`, `{"unknown":true}`, `{"http":{"addr":null}}`, strings.Repeat(" ", maxConfigBytes+1)} {
		if _, err := parseFile(strings.NewReader(raw), func(k string) (string, bool) { v, ok := env()[k]; return v, ok }); err == nil {
			t.Errorf("accepted malformed configuration (length %d)", len(raw))
		}
	}
}

func TestLoadFileAndMissingFile(t *testing.T) {
	for k, v := range env() {
		t.Setenv(k, v)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"websocket":{"queue_size":12}}`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ACKRELAY_CONFIG", path)
	c, err := Load()
	if err != nil || c.WebSocket.Session.QueueSize != 12 {
		t.Fatalf("Load: %v", err)
	}
	if _, err := LoadFile(path + ".missing"); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestExampleConfiguration(t *testing.T) {
	data, err := os.ReadFile("../../configs/ackrelay.example.json")
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(data) {
		t.Fatal("invalid example JSON")
	}
	c, err := parseFile(strings.NewReader(string(data)), func(k string) (string, bool) {
		v, ok := env()[k]
		if k == "GRPC_INSECURE" || k == "HTTP_INSECURE" {
			return "", false
		}
		return v, ok
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.GRPC.Insecure || c.HTTP.Insecure {
		t.Fatal("example unexpectedly insecure")
	}
}

func TestFileCollectionOverridesReplaceNotMerge(t *testing.T) {
	m := env()
	m["WS_ORIGINS"] = ""
	raw := `{"websocket":{"origins":["example.com"]},"ticket":{"keys":{"other":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}}`
	c, err := parseFile(strings.NewReader(raw), func(k string) (string, bool) { v, ok := m[k]; return v, ok })
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Origins) != 0 || len(c.Keys.Keys) != 1 || c.Keys.Keys["primary"] == nil {
		t.Fatal("collections were merged instead of replaced")
	}
}

func TestFileErrorsDoNotEchoValues(t *testing.T) {
	const secret = "secret-do-not-log"
	for _, raw := range []string{`{"grpc":{"service_token":` + secret + `}}`, `{"grpc":{"service_token":"` + secret + `"}}`, `{"ticket":{"keys":{"primary":"` + secret + `"}}}`} {
		m := env()
		delete(m, "GRPC_SERVICE_TOKEN")
		delete(m, "TICKET_KEYS")
		_, err := parseFile(strings.NewReader(raw), func(k string) (string, bool) { v, ok := m[k]; return v, ok })
		if err == nil || strings.Contains(err.Error(), secret) {
			t.Fatal("missing error or secret leaked")
		}
	}
}

func TestDevelopmentExample(t *testing.T) {
	data, err := os.ReadFile("../../configs/ackrelay.dev.json")
	if err != nil {
		t.Fatal(err)
	}
	m := env()
	delete(m, "GRPC_INSECURE")
	delete(m, "HTTP_INSECURE")
	c, err := parseFile(strings.NewReader(string(data)), func(k string) (string, bool) { v, ok := m[k]; return v, ok })
	if err != nil {
		t.Fatal(err)
	}
	if !c.TCPEnabled || !c.GRPC.Insecure || !c.HTTP.Insecure || !c.TCP.Insecure {
		t.Fatal("unexpected development configuration")
	}
}
