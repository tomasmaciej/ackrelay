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
	TLS                                     *tls.Config
	Insecure                                bool
}

func DefaultConfig() Config {
	return Config{
		MaxRecvBytes:         1 << 20,
		MaxSendBytes:         2 << 20,
		MaxConcurrentRPCs:    256,
		MaxConcurrentStreams: 128,
		MethodLimits:         connection.DefaultRPCLimits(),
		RPCMaxDuration:       60 * time.Second,
		Connection:           connection.DefaultRPCConnectionConfig(),
	}
}
