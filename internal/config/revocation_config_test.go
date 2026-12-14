package config

import (
	"strings"
	"testing"
)

func TestTicketRevocationConfiguration(t *testing.T) {
	m := env()
	m["TICKET_MAX_REVOCATIONS"] = "4096"
	c, err := parse(m)
	if err != nil || c.Ticket.MaxRevocations != 4096 {
		t.Fatalf("env override: %d %v", c.Ticket.MaxRevocations, err)
	}
	raw := `{"ticket":{"max_revocations":2048}}`
	c, err = parseFile(strings.NewReader(raw), func(k string) (string, bool) { v, ok := env()[k]; return v, ok })
	if err != nil || c.Ticket.MaxRevocations != 2048 {
		t.Fatalf("file override: %d %v", c.Ticket.MaxRevocations, err)
	}
	for _, bad := range []string{"0", "-1", "1000001"} {
		m := env()
		m["TICKET_MAX_REVOCATIONS"] = bad
		if _, err := parse(m); err == nil {
			t.Fatalf("accepted invalid TICKET_MAX_REVOCATIONS=%s", bad)
		}
	}
}
