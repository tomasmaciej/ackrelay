package domain

import "errors"

var (
	ErrInvalidEvent        = errors.New("invalid event")
	ErrInvalidRecipients   = errors.New("invalid recipients")
	ErrInvalidClientKind   = errors.New("invalid client kind")
	ErrInvalidTransport    = errors.New("invalid transport")
	ErrInvalidDeliveryMode = errors.New("invalid delivery mode")
	ErrInvalidAckTimeout   = errors.New("invalid ack timeout")
	ErrInvalidLimits       = errors.New("invalid limits")
	ErrUnauthorized        = errors.New("unauthorized")
	ErrTicketExpired       = errors.New("ticket expired")
	ErrTicketInvalid       = errors.New("ticket invalid")
	ErrTicketReplay        = errors.New("ticket already used")
	ErrTicketRevoked       = errors.New("ticket revoked")
	ErrConnectionClosed    = errors.New("connection closed")
	ErrSlowClient          = errors.New("slow client")
	ErrFrameTooLarge       = errors.New("frame too large")
	ErrProtocolViolation   = errors.New("protocol violation")
	ErrCapacity            = errors.New("capacity exhausted")
	ErrShuttingDown        = errors.New("gateway shutting down")
	ErrSessionCollision    = errors.New("session ID collision")
	ErrInvalidPageToken    = errors.New("invalid page token")
)
