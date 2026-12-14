package observability

import "testing"

func TestReloadMetrics(t *testing.T) {
	m := New()
	m.ReloadCompleted(true)
	m.ReloadCompleted(true)
	m.ReloadCompleted(false)
	expect(t, scrape(m, Sources{}),
		`ackrelay_reloads_total{outcome="success"} 2`,
		`ackrelay_reloads_total{outcome="error"} 1`,
	)
}
