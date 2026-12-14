package grpc

import (
	"crypto/tls"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/delivery/connection"
)

type Config struct {
	ServiceToken                            string
	ServiceTokens                           []string
	MaxRecvBytes, MaxSendBytes              int
	MaxConcurrentRPCs, MaxConcurrentStreams int
	MethodLimits                            connection.RPCLimits
	RPCMaxDuration                          time.Duration
	Connection                              connection.RPCConnectionConfig
	// AdmissionStats, if set, receives a snapshot function before New returns.
	AdmissionStats *func() connection.RPCStats
	// PrepareTokens, if set, receives a two-phase token reloader before New returns.
	// Calling the returned prepare function validates and hashes the new tokens;
	// invoking its apply callback atomically activates them without dropping connections.
	PrepareTokens *func([]string) (func(), error)
	TLS           *tls.Config
	Insecure      bool
}

func DefaultConfig() Config {
	return Config{MaxRecvBytes: 1 << 20, MaxSendBytes: 2 << 20, MaxConcurrentRPCs: 256, MaxConcurrentStreams: 128, MethodLimits: connection.DefaultRPCLimits(), RPCMaxDuration: 60 * time.Second, Connection: connection.DefaultRPCConnectionConfig()}
}
