package config

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sync/atomic"
)

const maxTLSFileBytes = 1 << 20

type tlsState struct {
	cert      *tls.Certificate
	clientCAs *x509.CertPool
	config    *tls.Config
}

// CertReloader serves a TLS certificate and optional client CA bundle that can
// be swapped atomically at runtime without dropping established connections.
type CertReloader struct {
	nextProtos []string
	state      atomic.Pointer[tlsState]
}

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

// LoadCertificate reads, validates and parses the leaf of a PEM key pair.
func LoadCertificate(certFile, keyFile string) (*tls.Certificate, error) {
	certPEM, err := readBoundedTLSFile(certFile, "TLS certificate file")
	if err != nil {
		return nil, err
	}
	keyPEM, err := readBoundedTLSFile(keyFile, "TLS key file")
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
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
// certificates. Corrupt blocks, truncated trailing blocks, or non-certificate
// PEM blocks are rejected so a partially damaged CA bundle cannot silently
// degrade trust validation.
func LoadClientCAs(caFile string) (*x509.CertPool, error) {
	data, err := readBoundedTLSFile(caFile, "client CA file")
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
			return nil, fmt.Errorf("client CA bundle contains unexpected PEM block %q", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse client CA certificate: %w", err)
		}
		pool.AddCert(cert)
		count++
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("client CA bundle contains trailing or truncated PEM data")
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

// StoreMaterial atomically replaces both the server certificate and optional
// client CA pool, pre-building an immutable TLS 1.3 config for GetConfigForClient.
func (r *CertReloader) StoreMaterial(cert *tls.Certificate, clientCAs *x509.CertPool) {
	if cert == nil {
		return
	}
	cfg := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		Certificates:           []tls.Certificate{*cert},
		NextProtos:             slices.Clone(r.nextProtos),
	}
	if clientCAs != nil {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = clientCAs
	}
	r.state.Store(&tlsState{cert: cert, clientCAs: clientCAs, config: cfg})
}

// GetCertificate satisfies tls.Config.GetCertificate without locking.
func (r *CertReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s := r.state.Load()
	if s == nil || s.cert == nil {
		return nil, errors.New("no TLS certificate loaded")
	}
	return s.cert, nil
}

// GetConfigForClient returns the pre-built immutable TLS 1.3 configuration
// reflecting the latest server certificate and client CA pool without allocating.
func (r *CertReloader) GetConfigForClient(*tls.ClientHelloInfo) (*tls.Config, error) {
	s := r.state.Load()
	if s == nil || s.config == nil {
		return nil, errors.New("no TLS certificate loaded")
	}
	return s.config, nil
}

// TLSReloader constructs a TLS 1.3 configuration backed by an atomic reloader.
func (e Endpoint) TLSReloader() (*tls.Config, *CertReloader, error) {
	return e.TLSReloaderWithALPN()
}

// TLSReloaderWithALPN constructs a TLS 1.3 configuration backed by an atomic
// reloader whose pre-built client configs advertise the supplied ALPN protocols.
func (e Endpoint) TLSReloaderWithALPN(nextProtos ...string) (*tls.Config, *CertReloader, error) {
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
	reloader := &CertReloader{nextProtos: slices.Clone(nextProtos)}
	reloader.StoreMaterial(cert, clientCAs)
	tc := &tls.Config{
		MinVersion:     tls.VersionTLS13,
		GetCertificate: reloader.GetCertificate,
		NextProtos:     slices.Clone(nextProtos),
	}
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
