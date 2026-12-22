package client

import (
	"crypto/tls"
	"errors"
	"strings"

	"github.com/tomasmaciej/ackrelay/internal/security"
)

type Config struct {
	Address, ServiceToken string
	// TokenProvider supplies a service token per RPC for live token rotation.
	// Cannot be combined with ServiceToken.
	TokenProvider TokenProvider
	TLS           *tls.Config
	Insecure      bool
}

func (c Config) Validate() error {
	switch {
	case strings.TrimSpace(c.Address) == "":
		return errors.New("client address required")
	case c.ServiceToken != "" && c.TokenProvider != nil:
		return errors.New("cannot combine service token with token provider")
	case c.TokenProvider == nil && !security.ValidServiceToken(c.ServiceToken):
		return errors.New("invalid service token")
	case c.Insecure && c.TLS != nil:
		return errors.New("plaintext conflicts with TLS configuration")
	case c.TLS != nil && (c.TLS.InsecureSkipVerify || c.TLS.MaxVersion != 0 && c.TLS.MaxVersion < tls.VersionTLS13 || c.TLS.MinVersion > tls.VersionTLS13):
		return errors.New("verified TLS 1.3 required")
	}
	return nil
}

func (c Config) tokenProvider() TokenProvider {
	if c.TokenProvider != nil {
		return c.TokenProvider
	}
	return StaticToken(c.ServiceToken)
}
