package id

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
)

const size = 16

// New returns a random 128-bit identifier as 32 lowercase hex characters.
func New() (string, error) {
	return newFrom(rand.Reader)
}

func newFrom(r io.Reader) (string, error) {
	var b [size]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return "", fmt.Errorf("id: reading random bytes: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}
