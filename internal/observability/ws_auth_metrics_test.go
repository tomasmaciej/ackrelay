package observability

import (
	"testing"

	"github.com/tomasmaciej/ackrelay/internal/delivery/connection"
)

func TestWebSocketAuthMetrics(t *testing.T) {
	sources := Sources{
		WSAuth: func() connection.WSAuthStats {
			return connection.WSAuthStats{Query: 3, Hello: 7}
		},
	}
	expect(t, scrape(New(), sources),
		`ackrelay_ws_auth_total{method="query"} 3`,
		`ackrelay_ws_auth_total{method="hello"} 7`,
	)
}
