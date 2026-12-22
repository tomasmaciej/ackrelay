package client

import (
	"crypto/tls"
	"crypto/x509"

	"github.com/tomasmaciej/ackrelay/internal/security"
)

const maxTLSFileBytes = security.MaxTLSFileBytes

func loadClientCertificate(certFile, keyFile string) (*tls.Certificate, error) {
	return security.LoadCertificate(certFile, keyFile, "client TLS")
}

func loadRootCAs(caFile string) (*x509.CertPool, error) {
	return security.LoadCAPool(caFile, "root CA")
}
