package client

import (
	"crypto/tls"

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
	conn, err := grpc.NewClient(c.Address, grpc.WithTransportCredentials(creds), grpc.WithUnaryInterceptor(authInterceptor(c.ServiceToken)), grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(limits.MaxRecvBytes), grpc.MaxCallSendMsgSize(limits.MaxSendBytes)))
	if err != nil {
		return nil, err
	}
	return &Client{NotificationGatewayServiceClient: pb.NewNotificationGatewayServiceClient(conn), conn: conn}, nil
}
func (c *Client) Close() error { return c.conn.Close() }
