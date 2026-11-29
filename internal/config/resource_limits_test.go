package config

import (
	"strings"
	"testing"
)

func TestResourceConfigurationBounds(t *testing.T) {
	for _, tc := range []struct{ k, v string }{{"GRPC_MAX_CONCURRENT_RPCS", "1"}, {"GRPC_SERVICE_TOKEN", strings.Repeat("a", 1025)}, {"SHUTDOWN_TIMEOUT", "1ns"}, {"WS_HEARTBEAT_TIMEOUT", "1s"}, {"EGRESS_RING_BUDGET_BYTES", "268435456"}, {"INGRESS_SOURCE_SHARE_PERCENT", "101"}} {
		t.Run(tc.k, func(t *testing.T) {
			m := env()
			m[tc.k] = tc.v
			if _, err := parse(m); err == nil {
				t.Fatal("unsafe value accepted")
			}
		})
	}
	m := env()
	m["EGRESS_RING_BUDGET_BYTES"] = "67108864"
	m["INGRESS_SOURCE_SHARE_PERCENT"] = "100"
	c, err := parse(m)
	if err != nil {
		t.Fatal(err)
	}
	if c.RingBudgetBytes() != 67108864 || c.Traffic.SourceSharePercent != 100 {
		t.Fatal("overrides lost")
	}
}
