package config

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"sync/atomic"
)

// CertReloader serves a TLS certificate that can be swapped atomically at runtime.
type CertReloader struct {
	cert atomic.Pointer[tls.Certificate]
}

// LoadCertificate reads, validates and parses the leaf of a PEM key pair.
func LoadCertificate(certFile, keyFile string) (*tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	if len(cert.Certificate) == 0 {
		return nil, errors.New("TLS certificate chain is empty")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse TLS leaf certificate: %w", err)
	}
	cert.Leaf = leaf
	return &cert, nil
}

// NewCertReloader loads the initial certificate pair for dynamic TLS serving.
func NewCertReloader(certFile, keyFile string) (*CertReloader, error) {
	cert, err := LoadCertificate(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	r := &CertReloader{}
	r.Store(cert)
	return r, nil
}

// Store atomically replaces the active certificate for subsequent handshakes.
func (r *CertReloader) Store(cert *tls.Certificate) {
	if cert != nil {
		r.cert.Store(cert)
	}
}

// GetCertificate satisfies tls.Config.GetCertificate without locking.
func (r *CertReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	cert := r.cert.Load()
	if cert == nil {
		return nil, errors.New("no TLS certificate loaded")
	}
	return cert, nil
}

// TLSReloader constructs a TLS 1.3 configuration backed by an atomic certificate reloader.
func (e Endpoint) TLSReloader() (*tls.Config, *CertReloader, error) {
	if e.Insecure {
		if e.CertFile != "" || e.KeyFile != "" {
			return nil, nil, fmt.Errorf("insecure endpoint cannot specify TLS files")
		}
		return nil, nil, nil
	}
	reloader, err := NewCertReloader(e.CertFile, e.KeyFile)
	if err != nil {
		return nil, nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: reloader.GetCertificate}, reloader, nil
}
