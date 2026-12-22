package client

import (
	"context"
	"errors"
	"slices"
	"testing"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	"google.golang.org/grpc"
)

type fakePresenceClient struct {
	pb.NotificationGatewayServiceClient
	calls  []*pb.PresenceRequest
	handle func(ctx context.Context, req *pb.PresenceRequest, opts ...grpc.CallOption) (*pb.PresenceResponse, error)
}

func (f *fakePresenceClient) Presence(ctx context.Context, req *pb.PresenceRequest, opts ...grpc.CallOption) (*pb.PresenceResponse, error) {
	f.calls = append(f.calls, req)
	return f.handle(ctx, req, opts...)
}

func TestPresenceAllEmpty(t *testing.T) {
	f := &fakePresenceClient{
		handle: func(context.Context, *pb.PresenceRequest, ...grpc.CallOption) (*pb.PresenceResponse, error) {
			return &pb.PresenceResponse{}, nil
		},
	}
	c := &Client{NotificationGatewayServiceClient: f}
	var got []string
	for s, err := range c.PresenceAll(context.Background(), &pb.PresenceRequest{Target: &pb.Target{UserId: "u1"}}) {
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, s.GetSessionId())
	}
	if len(got) != 0 || len(f.calls) != 1 {
		t.Fatalf("got=%v calls=%d", got, len(f.calls))
	}
}

func TestPresenceAllMultiplePagesAndReusableSequence(t *testing.T) {
	pages := map[string]*pb.PresenceResponse{
		"":   {Sessions: []*pb.SessionInfo{{SessionId: "s1"}, {SessionId: "s2"}}, NextPageToken: "p2"},
		"p2": {Sessions: []*pb.SessionInfo{{SessionId: "s3"}}, NextPageToken: "p3"},
		"p3": {Sessions: []*pb.SessionInfo{{SessionId: "s4"}}},
	}
	f := &fakePresenceClient{
		handle: func(_ context.Context, req *pb.PresenceRequest, _ ...grpc.CallOption) (*pb.PresenceResponse, error) {
			return pages[req.GetPageToken()], nil
		},
	}
	c := &Client{NotificationGatewayServiceClient: f}
	origReq := &pb.PresenceRequest{Target: &pb.Target{UserId: "u1"}, PageSize: 2}
	seq := c.PresenceAll(context.Background(), origReq)

	for run := 0; run < 2; run++ {
		var got []string
		for s, err := range seq {
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, s.GetSessionId())
		}
		if !slices.Equal(got, []string{"s1", "s2", "s3", "s4"}) {
			t.Fatalf("run %d got=%v", run, got)
		}
	}
	if origReq.PageToken != "" {
		t.Fatalf("caller request was mutated: PageToken=%q", origReq.PageToken)
	}
	if len(f.calls) != 6 || f.calls[0].GetPageSize() != 2 || f.calls[1].GetPageToken() != "p2" || f.calls[2].GetPageToken() != "p3" {
		t.Fatalf("unexpected RPC call sequence: %+v", f.calls)
	}
}

func TestPresenceAllEarlyBreakStopsFetching(t *testing.T) {
	f := &fakePresenceClient{
		handle: func(_ context.Context, req *pb.PresenceRequest, _ ...grpc.CallOption) (*pb.PresenceResponse, error) {
			return &pb.PresenceResponse{
				Sessions:      []*pb.SessionInfo{{SessionId: "s1"}, {SessionId: "s2"}},
				NextPageToken: "p2",
			}, nil
		},
	}
	c := &Client{NotificationGatewayServiceClient: f}
	var got []string
	for s, err := range c.PresenceAll(context.Background(), &pb.PresenceRequest{Target: &pb.Target{UserId: "u1"}}) {
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, s.GetSessionId())
		break
	}
	if !slices.Equal(got, []string{"s1"}) || len(f.calls) != 1 {
		t.Fatalf("got=%v calls=%d", got, len(f.calls))
	}
}

func TestPresenceAllMidIterationError(t *testing.T) {
	boom := errors.New("backend unavailable")
	f := &fakePresenceClient{
		handle: func(_ context.Context, req *pb.PresenceRequest, _ ...grpc.CallOption) (*pb.PresenceResponse, error) {
			if req.GetPageToken() == "" {
				return &pb.PresenceResponse{
					Sessions:      []*pb.SessionInfo{{SessionId: "s1"}},
					NextPageToken: "p2",
				}, nil
			}
			return nil, boom
		},
	}
	c := &Client{NotificationGatewayServiceClient: f}
	var got []string
	var gotErr error
	for s, err := range c.PresenceAll(context.Background(), &pb.PresenceRequest{Target: &pb.Target{UserId: "u1"}}) {
		if err != nil {
			gotErr = err
			break
		}
		got = append(got, s.GetSessionId())
	}
	if !slices.Equal(got, []string{"s1"}) || !errors.Is(gotErr, boom) {
		t.Fatalf("got=%v err=%v", got, gotErr)
	}
}

func TestPresenceAllContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	f := &fakePresenceClient{
		handle: func(_ context.Context, req *pb.PresenceRequest, _ ...grpc.CallOption) (*pb.PresenceResponse, error) {
			cancel()
			return &pb.PresenceResponse{
				Sessions:      []*pb.SessionInfo{{SessionId: "s1"}},
				NextPageToken: "p2",
			}, nil
		},
	}
	c := &Client{NotificationGatewayServiceClient: f}
	var got []string
	var gotErr error
	for s, err := range c.PresenceAll(ctx, &pb.PresenceRequest{Target: &pb.Target{UserId: "u1"}}) {
		if err != nil {
			gotErr = err
			break
		}
		got = append(got, s.GetSessionId())
	}
	if !slices.Equal(got, []string{"s1"}) || !errors.Is(gotErr, context.Canceled) || len(f.calls) != 1 {
		t.Fatalf("got=%v err=%v calls=%d", got, gotErr, len(f.calls))
	}
}

func TestPresenceAllRepeatedPageTokenProtection(t *testing.T) {
	cases := []struct {
		name        string
		startToken  string
		transitions map[string]string
	}{
		{"immediate self loop", "", map[string]string{"": "p1", "p1": "p1"}},
		{"multi-step cycle", "", map[string]string{"": "p1", "p1": "p2", "p2": "p1"}},
		{"repeats starting cursor", "p1", map[string]string{"p1": "p1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakePresenceClient{
				handle: func(_ context.Context, req *pb.PresenceRequest, _ ...grpc.CallOption) (*pb.PresenceResponse, error) {
					return &pb.PresenceResponse{
						Sessions:      []*pb.SessionInfo{{SessionId: "s-" + req.GetPageToken()}},
						NextPageToken: tc.transitions[req.GetPageToken()],
					}, nil
				},
			}
			c := &Client{NotificationGatewayServiceClient: f}
			var gotErr error
			for _, err := range c.PresenceAll(context.Background(), &pb.PresenceRequest{Target: &pb.Target{UserId: "u1"}, PageToken: tc.startToken}) {
				if err != nil {
					gotErr = err
					break
				}
			}
			if !errors.Is(gotErr, ErrRepeatedPageToken) {
				t.Fatalf("want ErrRepeatedPageToken, got %v", gotErr)
			}
		})
	}
}

func TestPresenceAllRejectsInvalidInputs(t *testing.T) {
	var nilClient *Client
	for _, tc := range []struct {
		name string
		c    *Client
		ctx  context.Context
		req  *pb.PresenceRequest
	}{
		{"nil client", nilClient, context.Background(), &pb.PresenceRequest{Target: &pb.Target{UserId: "u1"}}},
		{"nil context", &Client{NotificationGatewayServiceClient: &fakePresenceClient{}}, nil, &pb.PresenceRequest{Target: &pb.Target{UserId: "u1"}}},
		{"nil request", &Client{NotificationGatewayServiceClient: &fakePresenceClient{}}, context.Background(), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotErr := false
			for _, err := range tc.c.PresenceAll(tc.ctx, tc.req) {
				if err != nil {
					gotErr = true
				}
			}
			if !gotErr {
				t.Fatal("expected error")
			}
		})
	}
}
