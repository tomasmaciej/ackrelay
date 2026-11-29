package tcp

import (
	"crypto/tls"

	"github.com/tomasmaciej/ackrelay/internal/delivery/connection"
	frame "github.com/tomasmaciej/ackrelay/pkg/protocol/tcp"
)

type Config struct {
	Connection             connection.Config
	MaxFrameBytes          uint32
	MaxInboundFrameBytes   uint32
	MaxHandshakeFrameBytes uint32
	TLS                    *tls.Config
	Insecure               bool
}

func DefaultConfig() Config {
	return Config{Connection: connection.DefaultConfig(), MaxFrameBytes: frame.DefaultMaxFrameBytes}
}
