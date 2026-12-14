package config

import (
	"strings"
	"testing"
)

func TestWebSocketQueryTicketConfiguration(t *testing.T) {
	c, err := parse(env())
	if err != nil || !c.WSAllowQueryTicket {
		t.Fatalf("default WSAllowQueryTicket: %v %v", c.WSAllowQueryTicket, err)
	}

	m := env()
	m["WS_ALLOW_QUERY_TICKET"] = "false"
	c, err = parse(m)
	if err != nil || c.WSAllowQueryTicket {
		t.Fatalf("env disable failed: %v %v", c.WSAllowQueryTicket, err)
	}

	raw := `{"websocket":{"allow_query_ticket":false}}`
	c, err = parseFile(strings.NewReader(raw), func(k string) (string, bool) { v, ok := env()[k]; return v, ok })
	if err != nil || c.WSAllowQueryTicket {
		t.Fatalf("file disable failed: %v %v", c.WSAllowQueryTicket, err)
	}

	// Environment overrides JSON.
	m = env()
	m["WS_ALLOW_QUERY_TICKET"] = "true"
	c, err = parseFile(strings.NewReader(raw), func(k string) (string, bool) { v, ok := m[k]; return v, ok })
	if err != nil || !c.WSAllowQueryTicket {
		t.Fatalf("env override failed: %v %v", c.WSAllowQueryTicket, err)
	}
}
