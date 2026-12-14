package grpc

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"sync/atomic"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/delivery/connection"
	"github.com/tomasmaciej/ackrelay/internal/domain"
	"github.com/tomasmaciej/ackrelay/internal/security"
	g "google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/tap"
)

type leaseKey struct{}
type rpcGuard struct {
	hashes    atomic.Pointer[[][sha256.Size]byte]
	admission *connection.RPCAdmission
	timeout   time.Duration
}

func hashServiceTokens(tokens []string) ([][sha256.Size]byte, error) {
	if err := security.ValidateServiceTokens(tokens); err != nil {
		return nil, domain.ErrInvalidLimits
	}
	hashes := make([][sha256.Size]byte, len(tokens))
	for i, tok := range tokens {
		hashes[i] = sha256.Sum256([]byte("Bearer " + tok))
	}
	return hashes, nil
}

func (a *rpcGuard) prepareTokens(tokens []string) (func(), error) {
	hashed, err := hashServiceTokens(tokens)
	if err != nil {
		return nil, err
	}
	return func() { a.hashes.Store(&hashed) }, nil
}

func rpcMethod(full string) connection.RPCMethod {
	switch full {
	case "/notification.v1.NotificationGatewayService/Publish":
		return connection.RPCPublish
	case "/notification.v1.NotificationGatewayService/MintTicket":
		return connection.RPCMintTicket
	case "/notification.v1.NotificationGatewayService/Presence":
		return connection.RPCPresence
	case "/notification.v1.NotificationGatewayService/Disconnect":
		return connection.RPCDisconnect
	case "/notification.v1.NotificationGatewayService/Health":
		return connection.RPCHealth
	default:
		return connection.RPCUnknown
	}
}

// Tap runs on the HTTP/2 reader before receiving the body. Never wait for capacity here.
func (a *rpcGuard) tap(ctx context.Context, info *tap.Info) (context.Context, error) {
	m := rpcMethod(info.FullMethodName)
	md, _ := metadata.FromIncomingContext(ctx)
	v := md.Get("authorization")
	if len(v) != 1 {
		a.admission.RejectAuth(m)
		return ctx, status.Error(codes.Unauthenticated, "unauthorized")
	}
	actual := sha256.Sum256([]byte(v[0]))
	active := a.hashes.Load()
	matched := 0
	if active != nil {
		for _, expected := range *active {
			matched |= subtle.ConstantTimeCompare(expected[:], actual[:])
		}
	}
	if matched != 1 {
		a.admission.RejectAuth(m)
		return ctx, status.Error(codes.Unauthenticated, "unauthorized")
	}
	if m == connection.RPCUnknown {
		a.admission.RejectUnknown()
		return ctx, status.Error(codes.Unimplemented, "unknown RPC")
	}
	bounded, cancel := context.WithTimeout(ctx, a.timeout)
	l, err := a.admission.Acquire(bounded, m, cancel)
	if err != nil {
		cancel()
		if errors.Is(err, domain.ErrCapacity) {
			return ctx, status.Error(codes.ResourceExhausted, "RPC capacity exhausted")
		}
		return ctx, status.FromContextError(err).Err()
	}
	return context.WithValue(bounded, leaseKey{}, l), nil
}
func lease(ctx context.Context) *connection.RPCLease {
	l, _ := ctx.Value(leaseKey{}).(*connection.RPCLease)
	return l
}
func (a *rpcGuard) unary(ctx context.Context, req any, _ *g.UnaryServerInfo, next g.UnaryHandler) (any, error) {
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	if l := lease(ctx); l == nil || !l.Processing() {
		return nil, status.Error(codes.Unauthenticated, "RPC not admitted")
	}
	return next(ctx, req)
}

// Begin transfers the lease to processing before receive/decompression; End
// releases it even on receive or send failure. Pending cancellation covers
// streams never processed. End does not certify peer receipt of the response.
func (*rpcGuard) TagRPC(ctx context.Context, _ *stats.RPCTagInfo) context.Context   { return ctx }
func (*rpcGuard) TagConn(ctx context.Context, _ *stats.ConnTagInfo) context.Context { return ctx }
func (*rpcGuard) HandleConn(context.Context, stats.ConnStats)                       {}
func (*rpcGuard) HandleRPC(ctx context.Context, s stats.RPCStats) {
	l := lease(ctx)
	if l == nil {
		return
	}
	switch v := s.(type) {
	case *stats.Begin:
		l.Begin()
	case *stats.End:
		l.End(v.Error != nil)
	}
}
