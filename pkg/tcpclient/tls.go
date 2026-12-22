package tcpclient

import (
	"crypto/x509"

	"github.com/tomasmaciej/ackrelay/internal/security"
)

func loadRootCAs(caFile string) (*x509.CertPool, error) {
	return security.LoadCAPool(caFile, "root CA")
}
