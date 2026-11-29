package config

import (
	"strings"
	"testing"
	"time"
)

func TestAdmissionConfigurationSources(t *testing.T) {
	m := env()
	m["WS_MAX_CONNECTIONS_PER_IP"] = "40"
	m["GRPC_MAX_PUBLISH_RPCS"] = "64"
	raw := `{"grpc":{"rpc_max_duration":"75s","max_publish_rpcs":100,"connection_idle_timeout":"3m","connection_max_age":"1h","connection_age_grace":"90s","keepalive_interval":"2m","keepalive_timeout":"10s"},"websocket":{"max_connections_per_ip":20,"max_pending_per_ip":5,"max_control_frames_per_second":12},"tcp":{"source_limits_enabled":false},"ingress":{"max_acks_per_second":2345}}`
	c, e := parseFile(strings.NewReader(raw), func(k string) (string, bool) { v, ok := m[k]; return v, ok })
	if e != nil {
		t.Fatal(e)
	}
	if c.GRPCConnection.IdleTimeout != 3*time.Minute || c.GRPCConnection.MaxAge != time.Hour || c.GRPCConnection.AgeGrace != 90*time.Second || c.GRPCConnection.KeepaliveInterval != 2*time.Minute || c.GRPCConnection.KeepaliveTimeout != 10*time.Second {
		t.Fatal(c.GRPCConnection)
	}
	if c.WSSources.MaxConnections != 40 || c.WSSources.MaxPending != 5 || c.WebSocket.MaxControlFramesPerSecond != 12 || c.TCPSources.Enabled || c.RPCMethods.Publish != 64 || c.GRPCRPCMaxDuration != 75*time.Second || c.Traffic.ACKRate != 2345 {
		t.Fatal("wrong admission overrides")
	}
}
func TestAdmissionConfigurationRejectsUnsafeBounds(t *testing.T) {
	for _, tc := range []struct{ k, v string }{{"GRPC_MAX_PUBLISH_RPCS", "0"}, {"GRPC_RPC_MAX_DURATION", "10s"}, {"GRPC_CONNECTION_IDLE_TIMEOUT", "0s"}, {"GRPC_CONNECTION_MAX_AGE", "5s"}, {"GRPC_KEEPALIVE_TIMEOUT", "3m"}, {"GRPC_KEEPALIVE_INTERVAL", "1s"}, {"WS_MAX_TRACKED_SOURCES", "100001"}, {"TCP_MAX_INBOUND_FRAME_BYTES", "-1"}, {"WS_MAX_CONTROL_FRAMES_PER_SECOND", "0"}, {"INGRESS_BYTE_BURST", "100"}, {"WS_INBOUND_BYTE_BURST", "10000"}} {
		t.Run(tc.k, func(t *testing.T) {
			m := env()
			m[tc.k] = tc.v
			if _, e := parse(m); e == nil {
				t.Fatal("unsafe value accepted")
			}
		})
	}
}

func TestRPCConnectionAgeGraceCoversRPCDuration(t *testing.T) {
	m := env()
	m["GRPC_CONNECTION_MAX_AGE"] = "1h"
	m["GRPC_CONNECTION_AGE_GRACE"] = "59s"
	if _, err := parse(m); err == nil {
		t.Fatal("connection age grace shorter than RPC budget")
	}
	m["GRPC_CONNECTION_AGE_GRACE"] = "60s"
	if _, err := parse(m); err != nil {
		t.Fatal(err)
	}
}
