package observability

import (
	"testing"

	"github.com/tomasmaciej/ackrelay/internal/domain"
	"github.com/tomasmaciej/ackrelay/internal/security/ticket"
)

func TestTicketRevocationMetrics(t *testing.T) {
	tm, err := ticket.NewManager(ticket.DefaultConfig(), ticket.KeySet{
		ActiveID: "primary",
		Keys:     map[string][]byte{"primary": make([]byte, 32)},
	})
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := tm.Mint("u1", domain.TransportTCP, "", "d1", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := tm.Revoke("u1", "d1"); err != nil {
		t.Fatal(err)
	}
	_, _ = tm.Verify(tok, domain.TransportTCP)
	expect(t, scrape(New(), Sources{Tickets: tm}),
		`ackrelay_ticket_revocation_entries 1`,
		`ackrelay_ticket_rejected_total{reason="revoked"} 1`,
	)
}
