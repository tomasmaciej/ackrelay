package client

import (
	"context"
	"errors"
	"sync/atomic"

	"github.com/tomasmaciej/ackrelay/internal/security"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

// TokenProvider returns the active gRPC service token for an outgoing RPC.
// Implementations must be safe for concurrent use by multiple goroutines.
type TokenProvider func(ctx context.Context) (string, error)

// StaticToken returns a TokenProvider that always yields token.
func StaticToken(token string) TokenProvider {
	return func(ctx context.Context) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		return token, nil
	}
}

// DynamicToken stores a rotatable service token that can be updated atomically
// at runtime without reconnecting the underlying gRPC HTTP/2 transport.
type DynamicToken struct {
	current atomic.Pointer[string]
}

// NewDynamicToken validates initial and returns a lock-free rotatable token holder.
func NewDynamicToken(initial string) (*DynamicToken, error) {
	t := &DynamicToken{}
	if err := t.Set(initial); err != nil {
		return nil, err
	}
	return t, nil
}

// Set validates token and atomically replaces the active token.
// On validation failure, the previously stored token remains unchanged.
func (t *DynamicToken) Set(token string) error {
	if t == nil {
		return errors.New("dynamic token not initialized")
	}
	if !security.ValidServiceToken(token) {
		return errors.New("invalid service token")
	}
	copyToken := token
	t.current.Store(&copyToken)
	return nil
}

// Token implements TokenProvider, returning the latest stored token.
func (t *DynamicToken) Token(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if t == nil {
		return "", errors.New("dynamic token not initialized")
	}
	p := t.current.Load()
	if p == nil {
		return "", errors.New("dynamic token not initialized")
	}
	return *p, nil
}

type tokenCredentials struct {
	provider   TokenProvider
	requireTLS bool
}

func (c tokenCredentials) GetRequestMetadata(ctx context.Context, _ ...string) (map[string]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	token, err := c.provider(ctx)
	if err != nil {
		return nil, err
	}
	if !security.ValidServiceToken(token) {
		return nil, errors.New("invalid service token")
	}
	return map[string]string{"authorization": "Bearer " + token}, nil
}

func (c tokenCredentials) RequireTransportSecurity() bool {
	return c.requireTLS
}

// stripAuthorizationInterceptor removes any pre-existing outgoing authorization
// header from a copy of the metadata so PerRPCCredentials replaces rather than
// appends to it (preserving v0.2.x behavior without mutating caller metadata).
func stripAuthorizationInterceptor(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
	if ctx != nil {
		if md, ok := metadata.FromOutgoingContext(ctx); ok && len(md.Get("authorization")) > 0 {
			md = md.Copy()
			md.Delete("authorization")
			ctx = metadata.NewOutgoingContext(ctx, md)
		}
	}
	return invoker(ctx, method, req, reply, cc, opts...)
}
