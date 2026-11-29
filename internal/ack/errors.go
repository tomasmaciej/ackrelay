package ack

import "errors"

var (
	ErrInvalidAttempt   = errors.New("invalid acknowledgement attempt")
	ErrDuplicateAttempt = errors.New("delivery ID already active")
)
