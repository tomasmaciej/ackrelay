package security

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"os"
)

// MaxTLSFileBytes bounds PEM certificate, private key, and CA bundle reads.
const MaxTLSFileBytes = 1 << 20

// ReadBoundedTLSFile reads a TLS PEM file bounded to MaxTLSFileBytes.
func ReadBoundedTLSFile(path, label string) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("%s path required", label)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", label, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxTLSFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", label, err)
	}
	if len(data) > MaxTLSFileBytes {
		return nil, fmt.Errorf("%s exceeds size limit", label)
	}
	return data, nil
}

// LoadCertificate reads, validates, and parses the leaf of a PEM key pair.
func LoadCertificate(certFile, keyFile, label string) (*tls.Certificate, error) {
	if certFile == "" || keyFile == "" {
		return nil, fmt.Errorf("%s certificate and key files are required", label)
	}
	certPEM, err := ReadBoundedTLSFile(certFile, label+" certificate file")
	if err != nil {
		return nil, err
	}
	keyPEM, err := ReadBoundedTLSFile(keyFile, label+" key file")
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load %s key pair: %w", label, err)
	}
	if len(cert.Certificate) == 0 {
		return nil, fmt.Errorf("%s certificate chain is empty", label)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse %s leaf certificate: %w", label, err)
	}
	cert.Leaf = leaf
	return &cert, nil
}

// LoadCAPool strictly parses a PEM bundle containing one or more X.509 CA
// certificates. Corrupt blocks, truncated trailing blocks, or non-certificate
// PEM blocks are rejected so a partially damaged CA bundle cannot silently
// degrade trust validation.
func LoadCAPool(caFile, label string) (*x509.CertPool, error) {
	data, err := ReadBoundedTLSFile(caFile, label+" file")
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
			return nil, fmt.Errorf("%s bundle contains unexpected PEM block %q", label, block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse %s certificate: %w", label, err)
		}
		pool.AddCert(cert)
		count++
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, fmt.Errorf("%s bundle contains trailing or truncated PEM data", label)
	}
	if count == 0 {
		return nil, fmt.Errorf("%s bundle contains no certificates", label)
	}
	return pool, nil
}
