package client

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
)

const maxTLSFileBytes = 1 << 20

func readBoundedTLSFile(path, label string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", label, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxTLSFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", label, err)
	}
	if len(data) > maxTLSFileBytes {
		return nil, fmt.Errorf("%s exceeds size limit", label)
	}
	return data, nil
}

func loadClientCertificate(certFile, keyFile string) (*tls.Certificate, error) {
	if certFile == "" || keyFile == "" {
		return nil, errors.New("client TLS certificate and key files are required")
	}
	certPEM, err := readBoundedTLSFile(certFile, "client TLS certificate file")
	if err != nil {
		return nil, err
	}
	keyPEM, err := readBoundedTLSFile(keyFile, "client TLS key file")
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load client TLS key pair: %w", err)
	}
	if len(cert.Certificate) == 0 {
		return nil, errors.New("client TLS certificate chain is empty")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse client TLS leaf certificate: %w", err)
	}
	cert.Leaf = leaf
	return &cert, nil
}

// loadRootCAs strictly parses a PEM bundle containing one or more CA certificates.
func loadRootCAs(caFile string) (*x509.CertPool, error) {
	if caFile == "" {
		return nil, errors.New("root CA file path required")
	}
	data, err := readBoundedTLSFile(caFile, "root CA file")
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	count := 0
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("root CA bundle contains unexpected PEM block %q", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse root CA certificate: %w", err)
		}
		pool.AddCert(cert)
		count++
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("root CA bundle contains trailing or truncated PEM data")
	}
	if count == 0 {
		return nil, errors.New("root CA bundle contains no certificates")
	}
	return pool, nil
}
