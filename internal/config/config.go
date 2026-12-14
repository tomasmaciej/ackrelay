// Package config loads the gateway configuration from defaults, JSON files and environment variables.
package config

import (
	"crypto/tls"
	"fmt"
	"os"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/ack"
	"github.com/tomasmaciej/ackrelay/internal/delivery/connection"
	"github.com/tomasmaciej/ackrelay/internal/dispatch"
	"github.com/tomasmaciej/ackrelay/internal/registry"
	"github.com/tomasmaciej/ackrelay/internal/security"
	"github.com/tomasmaciej/ackrelay/internal/security/ticket"
	frame "github.com/tomasmaciej/ackrelay/pkg/protocol/tcp"
)

type Endpoint struct {
	Addr              string
	Insecure          bool
	CertFile, KeyFile string
	ClientCAFile      string
}

func (e Endpoint) TLS() (*tls.Config, error) {
	tc, _, err := e.TLSReloader()
	return tc, err
}

type Config struct {
	GRPC, HTTP, TCP                                                     Endpoint
	AdminAddr                                                           string
	WebSocketEnabled, TCPEnabled, MetricsEnabled                        bool
	WSAllowQueryTicket                                                  bool
	ServiceToken                                                        string
	ServiceTokens                                                       []string
	ServiceTokenFile                                                    string
	Keys                                                                ticket.KeySet
	TicketKeysFile                                                      string
	Ticket                                                              ticket.Config
	ACK                                                                 ack.Config
	Registry                                                            registry.Config
	Publish                                                             dispatch.PublishConfig
	WebSocket, Native                                                   connection.Config
	Origins                                                             []string
	TCPMaxFrameBytes                                                    uint32
	TCPMaxInboundFrameBytes                                             uint32
	GRPCSources, WSSources, TCPSources                                  connection.SourceConfig
	RPCMethods                                                          connection.RPCLimits
	GRPCRPCMaxDuration                                                  time.Duration
	GRPCConnection                                                      connection.RPCConnectionConfig
	Traffic                                                             connection.TrafficConfig
	WSMaxMessageBytes                                                   int64
	WSMaxOutboundMessageBytes                                           int64
	EgressBudgetBytes, EgressRingBudgetBytes                            int
	GRPCMaxConnections, GRPCMaxConcurrentRPCs, GRPCMaxConcurrentStreams int
	GRPCMaxRecvBytes, GRPCMaxSendBytes                                  int
	ShutdownTimeout, HTTPHeaderTimeout, HTTPIdleTimeout                 time.Duration
	HTTPMaxHeaderBytes                                                  int
	LogLevel                                                            string
}

func Defaults() Config {
	grpcSources := connection.DefaultSourceConfig()
	grpcSources.MaxConnections = 4
	grpcSources.MaxPending = 4
	grpcSources.MaxSources = 1024
	return Config{
		GRPCSources:               grpcSources,
		WSSources:                 connection.DefaultSourceConfig(),
		TCPSources:                connection.DefaultSourceConfig(),
		RPCMethods:                connection.DefaultRPCLimits(),
		GRPCRPCMaxDuration:        60 * time.Second,
		GRPCConnection:            connection.DefaultRPCConnectionConfig(),
		Traffic:                   connection.DefaultTrafficConfig(),
		TCPMaxInboundFrameBytes:   4096,
		GRPC:                      Endpoint{Addr: "127.0.0.1:50051"},
		HTTP:                      Endpoint{Addr: "127.0.0.1:8080"},
		TCP:                       Endpoint{Addr: "127.0.0.1:9000"},
		AdminAddr:                 "127.0.0.1:9090",
		WebSocketEnabled:          true,
		WSAllowQueryTicket:        true,
		MetricsEnabled:            true,
		Ticket:                    ticket.DefaultConfig(),
		ACK:                       ack.DefaultConfig(),
		Registry:                  registry.DefaultConfig(),
		Publish:                   dispatch.DefaultConfig(),
		WebSocket:                 connection.DefaultConfig(),
		Native:                    connection.DefaultConfig(),
		TCPMaxFrameBytes:          frame.DefaultMaxFrameBytes,
		WSMaxMessageBytes:         4 << 10,
		WSMaxOutboundMessageBytes: 512 << 10,
		EgressBudgetBytes:         256 << 20,
		GRPCMaxConnections:        8,
		GRPCMaxConcurrentRPCs:     256,
		GRPCMaxConcurrentStreams:  128,
		GRPCMaxRecvBytes:          1 << 20,
		GRPCMaxSendBytes:          2 << 20,
		ShutdownTimeout:           40 * time.Second,
		HTTPHeaderTimeout:         5 * time.Second,
		HTTPIdleTimeout:           60 * time.Second,
		HTTPMaxHeaderBytes:        32 << 10,
		LogLevel:                  "info",
	}
}

// Load selects the optional file named by ACKRELAY_CONFIG, then applies environment overrides.
func Load() (Config, error) { return LoadFile(os.Getenv("ACKRELAY_CONFIG")) }

// RingBudgetBytes defaults to half the total unless an explicit cap is supplied.
func (c Config) RingBudgetBytes() int {
	if c.EgressRingBudgetBytes == 0 {
		return c.EgressBudgetBytes / 2
	}
	return c.EgressRingBudgetBytes
}

// EffectiveServiceTokens returns the validated set of active gRPC service tokens.
// ServiceToken and ServiceTokens cannot be combined simultaneously.
func (c Config) EffectiveServiceTokens() ([]string, error) {
	if c.ServiceToken != "" && len(c.ServiceTokens) > 0 {
		return nil, fmt.Errorf("cannot combine service_token with service_tokens")
	}
	var tokens []string
	if c.ServiceToken != "" {
		tokens = []string{c.ServiceToken}
	} else if len(c.ServiceTokens) > 0 {
		tokens = append([]string(nil), c.ServiceTokens...)
	}
	if err := security.ValidateServiceTokens(tokens); err != nil {
		return nil, err
	}
	return tokens, nil
}
