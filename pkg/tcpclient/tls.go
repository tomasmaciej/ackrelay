package tcpclient

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
)

const maxTLSFileBytes = 1 << 20

// loadRootCAs strictly parses a PEM bundle containing one or more CA certificates.
func loadRootCAs(caFile string) (*x509.CertPool, error) {
	if caFile == "" {
		return nil, errors.New("root CA file path required")
	}
	f, err := os.Open(caFile)
	if err != nil {
		return nil, fmt.Errorf("open root CA file: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxTLSFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read root CA file: %w", err)
	}
	if len(data) > maxTLSFileBytes {
		return nil, errors.New("root CA file exceeds size limit")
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
