package client

import (
	"crypto/tls"
	"errors"
	"time"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
)

type Client struct {
	pb.NotificationGatewayServiceClient
	conn *grpc.ClientConn
}

// New creates a lazy gRPC connection. Plaintext requires explicit opt-in.
func New(c Config) (*Client, error) { return NewWithLimits(c, DefaultMessageLimits()) }

// NewWithLimits sets default RPC message limits; individual calls may override them.
func NewWithLimits(c Config, limits MessageLimits) (*Client, error) {
	return newClient(c, limits, 0, nil)
}

// NewWithOptions creates a lazy gRPC connection configured via functional options.
// Verified TLS 1.3 using the system root pool is enabled by default.
func NewWithOptions(addr string, opts ...Option) (*Client, error) {
	cfg := clientOptions{
		cfg:    Config{Address: addr},
		limits: DefaultMessageLimits(),
	}
	for _, opt := range opts {
		if opt == nil {
			return nil, errors.New("client option must not be nil")
		}
		if err := opt(&cfg); err != nil {
			return nil, err
		}
	}
	return newClient(cfg.cfg, cfg.limits, cfg.defaultTimeout, cfg.dialOpts)
}

func newClient(c Config, limits MessageLimits, defaultTimeout time.Duration, extraDialOpts []grpc.DialOption) (*Client, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	var creds credentials.TransportCredentials
	if c.Insecure {
		creds = insecure.NewCredentials()
	} else {
		tc := &tls.Config{}
		if c.TLS != nil {
			tc = c.TLS.Clone()
		}
		tc.MinVersion = tls.VersionTLS13
		creds = credentials.NewTLS(tc)
	}

	dialOpts := make([]grpc.DialOption, 0, len(extraDialOpts)+5)
	if defaultTimeout > 0 {
		dialOpts = append(dialOpts, grpc.WithChainUnaryInterceptor(defaultTimeoutInterceptor(defaultTimeout)))
	}
	dialOpts = append(dialOpts, extraDialOpts...)
	dialOpts = append(dialOpts,
		grpc.WithChainUnaryInterceptor(stripAuthorizationInterceptor),
		grpc.WithDefaultCallOptions(
			grpc.MaxCallRecvMsgSize(limits.MaxRecvBytes),
			grpc.MaxCallSendMsgSize(limits.MaxSendBytes),
		),
		grpc.WithTransportCredentials(creds),
		grpc.WithPerRPCCredentials(tokenCredentials{
			provider:   c.tokenProvider(),
			requireTLS: !c.Insecure,
		}),
	)

	conn, err := grpc.NewClient(c.Address, dialOpts...)
	if err != nil {
		return nil, err
	}
	return &Client{NotificationGatewayServiceClient: pb.NewNotificationGatewayServiceClient(conn), conn: conn}, nil
}

// Close closes the underlying gRPC client connection. Safe to call on nil.
func (c *Client) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}
