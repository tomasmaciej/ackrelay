package client

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

func TestStaticTokenAndPerRPCCredentials(t *testing.T) {
	tok := strings.Repeat("a", 32)
	creds := tokenCredentials{provider: StaticToken(tok), requireTLS: true}
	if !creds.RequireTransportSecurity() {
		t.Fatal("expected TLS requirement")
	}
	md, err := creds.GetRequestMetadata(context.Background())
	if err != nil || md["authorization"] != "Bearer "+tok {
		t.Fatalf("metadata: %v %v", md, err)
	}

	insecureCreds := tokenCredentials{provider: StaticToken(tok), requireTLS: false}
	if insecureCreds.RequireTransportSecurity() {
		t.Fatal("insecure credentials should not require TLS")
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := creds.GetRequestMetadata(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled context: %v", err)
	}
}

func TestStripAuthorizationInterceptorPreservesOtherMetadata(t *testing.T) {
	orig := metadata.Pairs("authorization", "Bearer stale", "trace", "value")
	ctx := metadata.NewOutgoingContext(context.Background(), orig)
	called := false
	err := stripAuthorizationInterceptor(ctx, "method", nil, nil, nil, func(nextCtx context.Context, _ string, _, _ any, _ *grpc.ClientConn, _ ...grpc.CallOption) error {
		called = true
		md, _ := metadata.FromOutgoingContext(nextCtx)
		if v := md.Get("authorization"); len(v) != 0 {
			t.Fatalf("authorization not stripped: %v", v)
		}
		if v := md.Get("trace"); len(v) != 1 || v[0] != "value" {
			t.Fatalf("unrelated metadata altered: %v", v)
		}
		return nil
	})
	if err != nil || !called {
		t.Fatalf("err=%v called=%t", err, called)
	}
	if md, _ := metadata.FromOutgoingContext(ctx); len(md.Get("authorization")) != 1 || md.Get("authorization")[0] != "Bearer stale" {
		t.Fatal("caller outgoing metadata was mutated")
	}
}

func TestTokenCredentialsValidatesProviderOutputWithoutLeakingSecret(t *testing.T) {
	const badSecret = "short-secret-must-not-appear"
	creds := tokenCredentials{
		provider:   func(context.Context) (string, error) { return badSecret, nil },
		requireTLS: true,
	}
	_, err := creds.GetRequestMetadata(context.Background())
	if err == nil || strings.Contains(err.Error(), badSecret) {
		t.Fatalf("missing error or leaked secret: %v", err)
	}

	boom := errors.New("vault unavailable")
	failCreds := tokenCredentials{
		provider:   func(context.Context) (string, error) { return "", boom },
		requireTLS: true,
	}
	if _, err := failCreds.GetRequestMetadata(context.Background()); !errors.Is(err, boom) {
		t.Fatalf("provider error not propagated: %v", err)
	}
}

func TestDynamicTokenRotationAndConcurrency(t *testing.T) {
	var zero DynamicToken
	if _, err := zero.Token(context.Background()); err == nil {
		t.Fatal("uninitialized DynamicToken succeeded")
	}
	var nilToken *DynamicToken
	if _, err := nilToken.Token(context.Background()); err == nil {
		t.Fatal("nil DynamicToken.Token succeeded")
	}
	if err := nilToken.Set(strings.Repeat("a", 32)); err == nil {
		t.Fatal("nil DynamicToken.Set succeeded")
	}
	if _, err := NewDynamicToken("too-short"); err == nil {
		t.Fatal("invalid initial token accepted")
	}

	t1 := strings.Repeat("a", 32)
	t2 := strings.Repeat("b", 32)
	dt, err := NewDynamicToken(t1)
	if err != nil {
		t.Fatal(err)
	}
	got, err := dt.Token(context.Background())
	if err != nil || got != t1 {
		t.Fatalf("initial token: %q %v", got, err)
	}

	// Invalid replacement must leave previous token intact.
	if err := dt.Set("invalid token with space"); err == nil {
		t.Fatal("invalid replacement accepted")
	}
	got, err = dt.Token(context.Background())
	if err != nil || got != t1 {
		t.Fatalf("token corrupted after failed Set: %q %v", got, err)
	}

	// Concurrent reads and writes under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				v, err := dt.Token(context.Background())
				if err != nil || (v != t1 && v != t2) {
					t.Errorf("unexpected token %q err=%v", v, err)
					return
				}
			}
		}()
	}
	for i := 0; i < 100; i++ {
		next := t1
		if i%2 == 1 {
			next = t2
		}
		if err := dt.Set(next); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := dt.Token(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled DynamicToken.Token: %v", err)
	}
}
