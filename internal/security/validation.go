package security

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net"
	"strconv"
	"strings"
)

// ValidOrigin accepts explicit host or host:port patterns, never wildcards.
func ValidOrigin(value string) bool {
	if value == "" || strings.ContainsAny(value, "*/?\\@# \t\r\n") {
		return false
	}
	host := value
	if h, port, err := net.SplitHostPort(value); err == nil {
		n, e := strconv.ParseUint(port, 10, 16)
		if e != nil || n == 0 {
			return false
		}
		host = h
	} else if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		host = value[1 : len(value)-1]
	} else if strings.Contains(value, ":") {
		return false
	}
	if strings.HasPrefix(value, "[") {
		return strings.Contains(host, ":") && net.ParseIP(host) != nil
	}
	if net.ParseIP(host) != nil {
		return true
	}
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

const (
	MinServiceTokenBytes = 32
	MaxServiceTokenBytes = 1024
	MaxServiceTokens     = 4
)

// ValidServiceToken checks the wire-compatible format and length, not the secret's entropy.
func ValidServiceToken(token string) bool {
	if len(token) < MinServiceTokenBytes || len(token) > MaxServiceTokenBytes {
		return false
	}
	for i := 0; i < len(token); i++ {
		if token[i] < 33 || token[i] > 126 {
			return false
		}
	}
	return true
}

// ValidateServiceTokens checks a non-empty, bounded set of distinct service tokens.
// Error messages never echo token contents.
func ValidateServiceTokens(tokens []string) error {
	if len(tokens) == 0 || len(tokens) > MaxServiceTokens {
		return errors.New("expected 1 to 4 service tokens")
	}
	seen := make([][sha256.Size]byte, 0, len(tokens))
	for _, tok := range tokens {
		if !ValidServiceToken(tok) {
			return errors.New("expected 32 to 1024 printable ASCII bytes without whitespace")
		}
		digest := sha256.Sum256([]byte(tok))
		for _, prev := range seen {
			if subtle.ConstantTimeCompare(prev[:], digest[:]) == 1 {
				return errors.New("duplicate service token")
			}
		}
		seen = append(seen, digest)
	}
	return nil
}
