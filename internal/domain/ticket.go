package domain

import "time"

type TicketClaims struct {
	Version    uint32     `json:"version"`
	KeyID      string     `json:"key_id"`
	UserID     string     `json:"user_id"`
	Transport  Transport  `json:"transport"`
	ClientKind ClientKind `json:"client_kind,omitempty"`
	DeviceID   string     `json:"device_id,omitempty"`
	IssuedAt   time.Time  `json:"issued_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	Nonce      string     `json:"nonce"`
}
