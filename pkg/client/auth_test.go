package client

import (
	"context"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

func TestAuthInterceptor(t *testing.T) {
	ctx := metadata.NewOutgoingContext(context.Background(), metadata.Pairs("authorization", "old", "trace", "value"))
	called := false
	err := authInterceptor("secret")(ctx, "method", nil, nil, nil, func(ctx context.Context, _ string, _, _ any, _ *grpc.ClientConn, _ ...grpc.CallOption) error {
		called = true
		md, _ := metadata.FromOutgoingContext(ctx)
		if v := md.Get("authorization"); len(v) != 1 || v[0] != "Bearer secret" {
			t.Fatal(v)
		}
		if v := md.Get("trace"); len(v) != 1 || v[0] != "value" {
			t.Fatal(v)
		}
		return nil
	})
	if err != nil || !called {
		t.Fatal(err)
	}
	md, _ := metadata.FromOutgoingContext(ctx)
	if md.Get("authorization")[0] != "old" {
		t.Fatal("mutated metadata")
	}
}
