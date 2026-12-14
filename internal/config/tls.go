package config

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"sync/atomic"
)

const maxClientCABundleBytes = 1 << 20

type tlsState struct {
	cert      *tls.Certificate
	clientCAs *x509.CertPool
}

// CertReloader serves a TLS certificate and optional client CA bundle that can
// be swapped atomically at runtime without dropping established connections.
type CertReloader struct {
	state atomic.Pointer[tlsState]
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

// LoadClientCAs strictly parses a PEM bundle containing one or more X.509 CA
// certificates. Corrupt blocks or non-certificate PEM blocks are rejected so
// a partially damaged CA bundle cannot silently degrade trust validation.
func LoadClientCAs(caFile string) (*x509.CertPool, error) {
	f, err := os.Open(caFile)
	if err != nil {
		return nil, fmt.Errorf("open client CA file: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxClientCABundleBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read client CA file: %w", err)
	}
	if len(data) > maxClientCABundleBytes {
		return nil, errors.New("client CA bundle exceeds size limit")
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
			return nil, fmt.Errorf("client CA bundle contains unexpected PEM block %q", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse client CA certificate: %w", err)
		}
		pool.AddCert(cert)
		count++
	}
	if count == 0 {
		return nil, errors.New("client CA bundle contains no certificates")
	}
	return pool, nil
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

// Store atomically replaces the active certificate without client CA verification.
func (r *CertReloader) Store(cert *tls.Certificate) {
	r.StoreMaterial(cert, nil)
}

// StoreMaterial atomically replaces both the server certificate and optional client CA pool.
func (r *CertReloader) StoreMaterial(cert *tls.Certificate, clientCAs *x509.CertPool) {
	if cert != nil {
		r.state.Store(&tlsState{cert: cert, clientCAs: clientCAs})
	}
}

// GetCertificate satisfies tls.Config.GetCertificate without locking.
func (r *CertReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s := r.state.Load()
	if s == nil || s.cert == nil {
		return nil, errors.New("no TLS certificate loaded")
	}
	return s.cert, nil
}

// GetConfigForClient returns a TLS 1.3 configuration reflecting the latest
// server certificate and client CA pool for new handshakes.
func (r *CertReloader) GetConfigForClient(*tls.ClientHelloInfo) (*tls.Config, error) {
	s := r.state.Load()
	if s == nil || s.cert == nil {
		return nil, errors.New("no TLS certificate loaded")
	}
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{*s.cert},
	}
	if s.clientCAs != nil {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = s.clientCAs
	}
	return cfg, nil
}

// TLSReloader constructs a TLS 1.3 configuration backed by an atomic reloader.
func (e Endpoint) TLSReloader() (*tls.Config, *CertReloader, error) {
	if e.Insecure {
		if e.CertFile != "" || e.KeyFile != "" || e.ClientCAFile != "" {
			return nil, nil, fmt.Errorf("insecure endpoint cannot specify TLS files")
		}
		return nil, nil, nil
	}
	cert, err := LoadCertificate(e.CertFile, e.KeyFile)
	if err != nil {
		return nil, nil, err
	}
	var clientCAs *x509.CertPool
	if e.ClientCAFile != "" {
		clientCAs, err = LoadClientCAs(e.ClientCAFile)
		if err != nil {
			return nil, nil, err
		}
	}
	reloader := &CertReloader{}
	reloader.StoreMaterial(cert, clientCAs)
	tc := &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: reloader.GetCertificate}
	if clientCAs != nil {
		tc.ClientAuth = tls.RequireAndVerifyClientCert
		tc.ClientCAs = clientCAs
		tc.GetConfigForClient = reloader.GetConfigForClient
	}
	return tc, reloader, nil
}

// CheckRuntimeFiles validates the configuration and verifies that all enabled
// TLS certificate, key and client CA files can be opened and parsed without
// binding any network listeners.
func (c Config) CheckRuntimeFiles() error {
	if err := c.Validate(); err != nil {
		return err
	}
	if _, _, err := c.GRPC.TLSReloader(); err != nil {
		return fmt.Errorf("gRPC TLS: %w", err)
	}
	if c.WebSocketEnabled {
		if _, _, err := c.HTTP.TLSReloader(); err != nil {
			return fmt.Errorf("HTTP TLS: %w", err)
		}
	}
	if c.TCPEnabled {
		if _, _, err := c.TCP.TLSReloader(); err != nil {
			return fmt.Errorf("TCP TLS: %w", err)
		}
	}
	return nil
}
