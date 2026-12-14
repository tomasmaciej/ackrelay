package observability

import (
	"strings"
	"testing"
)

func TestReloadMetrics(t *testing.T) {
	m := New()
	expect(t, scrape(m, Sources{}),
		`ackrelay_reloads_total{outcome="success"} 0`,
		`ackrelay_reloads_total{outcome="error"} 0`,
		`ackrelay_last_reload_success 0`,
		`ackrelay_last_reload_timestamp_seconds 0`,
	)

	m.ReloadCompleted(true)
	body := scrape(m, Sources{})
	expect(t, body,
		`ackrelay_reloads_total{outcome="success"} 1`,
		`ackrelay_reloads_total{outcome="error"} 0`,
		`ackrelay_last_reload_success 1`,
	)
	if strings.Contains(body, "ackrelay_last_reload_timestamp_seconds 0\n") {
		t.Fatal("expected non-zero last_reload_timestamp_seconds after reload")
	}

	m.ReloadCompleted(true)
	m.ReloadCompleted(false)
	expect(t, scrape(m, Sources{}),
		`ackrelay_reloads_total{outcome="success"} 2`,
		`ackrelay_reloads_total{outcome="error"} 1`,
		`ackrelay_last_reload_success 0`,
	)
}
