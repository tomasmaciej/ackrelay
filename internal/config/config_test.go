package config

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func env() map[string]string {
	return map[string]string{"GRPC_INSECURE": "true", "HTTP_INSECURE": "true", "GRPC_SERVICE_TOKEN": strings.Repeat("a", 32), "TICKET_KEYS": "primary:" + base64.StdEncoding.EncodeToString(make([]byte, 32))}
}
func parse(m map[string]string) (Config, error) {
	return Parse(func(k string) (string, bool) { v, ok := m[k]; return v, ok })
}
func TestDefaultsAndOverrides(t *testing.T) {
	m := env()
	m["TCP_ENABLED"] = "true"
	m["TCP_INSECURE"] = "true"
	m["WS_QUEUE_SIZE"] = "12"
	m["ACK_MAX_TIMEOUT"] = "45s"
	c, e := parse(m)
	if e != nil {
		t.Fatal(e)
	}
	if !c.TCPEnabled || c.WebSocket.Session.QueueSize != 12 || c.ACK.MaxTimeout != 45*time.Second {
		t.Fatal("overrides not applied")
	}
}
func TestInvalid(t *testing.T) {
	for _, tc := range []struct{ k, v string }{{"TCP_MAX_FRAME_BYTES", "-1"}, {"WS_HEARTBEAT_INTERVAL", "0s"}, {"WS_ENABLED", "false"}, {"GRPC_INSECURE", "false"}, {"GRPC_SERVICE_TOKEN", "short"}, {"TICKET_KEYS", "bad"}, {"ADMIN_ADDR", "0.0.0.0:9090"}, {"WS_ORIGINS", "*"}, {"PUBLISH_MAX_ACK_TIMEOUT", "1m"}, {"WS_MAX_QUEUED_BYTES", "1"}, {"LOG_LEVEL", "bad"}, {"WS_ENABLED", "maybe"}, {"SHUTDOWN_TIMEOUT", "0s"}} {
		t.Run(tc.k, func(t *testing.T) {
			m := env()
			m[tc.k] = tc.v
			if _, e := parse(m); e == nil {
				t.Fatal("expected error")
			}
		})
	}
}
func TestTCPOnly(t *testing.T) {
	m := env()
	m["WS_ENABLED"] = "false"
	m["TCP_ENABLED"] = "true"
	m["TCP_INSECURE"] = "true"
	if _, e := parse(m); e != nil {
		t.Fatal(e)
	}
	m["TCP_MAX_FRAME_BYTES"] = "65536"
	if _, e := parse(m); e == nil {
		t.Fatal("expected frame overhead validation")
	}
}

func TestWebSocketAcknowledgementLimit(t *testing.T) {
	c, err := parse(env())
	if err != nil {
		t.Fatal(err)
	}
	if c.WSMaxMessageBytes != 4096 {
		t.Fatalf("default WS limit: %d", c.WSMaxMessageBytes)
	}
	m := env()
	m["WS_MAX_MESSAGE_BYTES"] = "512"
	if _, err := parse(m); err == nil {
		t.Fatal("limit cannot accommodate a maximally escaped event ID")
	}
	m["PUBLISH_MAX_ID_BYTES"] = "32"
	m["TICKET_MAX_ID_BYTES"] = "32"
	if _, err := parse(m); err != nil {
		t.Fatal(err)
	}
	m["PUBLISH_MAX_ID_BYTES"] = "128"
	m["TICKET_MAX_ID_BYTES"] = "128"
	m["WS_MAX_MESSAGE_BYTES"] = "1024"
	if _, err := parse(m); err != nil {
		t.Fatal(err)
	}
}

func TestGRPCMessageLimitsIncludeTargetsAndPresence(t *testing.T) {
	for _, kv := range [][2]string{{"GRPC_MAX_RECV_BYTES", "100000"}, {"GRPC_MAX_SEND_BYTES", "100000"}, {"REGISTRY_MAX_PAGE_SIZE", "100000"}} {
		m := env()
		m[kv[0]] = kv[1]
		if _, err := parse(m); err == nil {
			t.Errorf("accepted insufficient message limits for %s", kv[0])
		}
	}
}

func TestACKRateOverrides(t *testing.T) {
	m := env()
	m["WS_MAX_ACKS_PER_SECOND"] = "500"
	m["WS_ACK_BURST"] = "100"
	c, err := parse(m)
	if err != nil {
		t.Fatal(err)
	}
	if c.WebSocket.MaxAcksPerSecond != 500 || c.WebSocket.AckBurst != 100 {
		t.Fatal("ACK overrides ignored")
	}
	m["WS_ACK_BURST"] = "0"
	if _, err := parse(m); err == nil {
		t.Fatal("zero burst accepted from environment")
	}
}

func TestTicketIdentityMustBeRoutable(t *testing.T) {
	m := env()
	m["PUBLISH_MAX_ID_BYTES"] = "64"
	if _, err := parse(m); err == nil {
		t.Fatal("ticket identity can exceed routing limit")
	}
	m["TICKET_MAX_ID_BYTES"] = "64"
	if _, err := parse(m); err != nil {
		t.Fatal(err)
	}
}

func TestEndpointAddressesRequireNumericPorts(t *testing.T) {
	for _, addr := range []string{"localhost:", "localhost:abc", "localhost:65536"} {
		m := env()
		m["GRPC_ADDR"] = addr
		if _, err := parse(m); err == nil {
			t.Errorf("invalid address accepted: %s", addr)
		}
	}
}

func TestGlobalResourceLimits(t *testing.T) {
	for _, kv := range [][2]string{{"EGRESS_BUDGET_BYTES", "1"}, {"WS_QUEUE_SIZE", "2147483647"}, {"WS_MAX_OUTBOUND_MESSAGE_BYTES", "65536"}, {"GRPC_MAX_CONNECTIONS", "1024"}, {"WS_INBOUND_BYTE_BURST", "1000"}, {"PUBLISH_MAX_TARGET_MATCHES", "2147483647"}, {"REGISTRY_MAX_CONNECTIONS", "2147483647"}, {"TICKET_MAX_TOKEN_BYTES", "256"}} {
		m := env()
		m[kv[0]] = kv[1]
		if _, e := parse(m); e == nil {
			t.Errorf("accepted %s", kv[0])
		}
	}
	m := env()
	m["EGRESS_BUDGET_BYTES"] = "134217728"
	m["GRPC_MAX_CONNECTIONS"] = "4"
	m["WS_MAX_OUTBOUND_MESSAGE_BYTES"] = "524288"
	c, e := parse(m)
	if e != nil || c.EgressBudgetBytes != 134217728 || c.GRPCMaxConnections != 4 {
		t.Fatal(e, c.EgressBudgetBytes)
	}
}

func TestServiceTokenLength(t *testing.T) {
	for _, tc := range []struct {
		length int
		valid  bool
	}{{31, false}, {32, true}, {1024, true}, {1025, false}} {
		m := env()
		m["GRPC_SERVICE_TOKEN"] = strings.Repeat("a", tc.length)
		if _, err := parse(m); (err == nil) != tc.valid {
			t.Errorf("length %d: unexpected validation result: %v", tc.length, err)
		}
	}
}
