package client

import (
	"context"
	"errors"
	"iter"
	"slices"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	"google.golang.org/grpc"
)

// ErrRepeatedPageToken is returned by PresenceAll when the server returns a
// pagination cursor that was already observed during the same iteration.
var ErrRepeatedPageToken = errors.New("client: repeated presence page token")

// PresenceAll returns an iterator over every active session matching req across
// all pagination pages. It does not mutate req, stops fetching when iteration
// stops early, honors context cancellation, and fails with ErrRepeatedPageToken
// if the server repeats a cursor.
func (c *Client) PresenceAll(ctx context.Context, req *pb.PresenceRequest, opts ...grpc.CallOption) iter.Seq2[*pb.SessionInfo, error] {
	callOpts := slices.Clone(opts)
	return func(yield func(*pb.SessionInfo, error) bool) {
		if c == nil || c.NotificationGatewayServiceClient == nil {
			yield(nil, errors.New("client: not initialized"))
			return
		}
		if ctx == nil {
			yield(nil, errors.New("client: context required"))
			return
		}
		if req == nil {
			yield(nil, errors.New("client: presence request required"))
			return
		}

		pageToken := req.GetPageToken()
		seenTokens := make(map[string]struct{})
		if pageToken != "" {
			seenTokens[pageToken] = struct{}{}
		}

		for {
			if err := ctx.Err(); err != nil {
				yield(nil, err)
				return
			}
			pageReq := &pb.PresenceRequest{
				Target:    req.GetTarget(),
				PageSize:  req.GetPageSize(),
				PageToken: pageToken,
			}
			resp, err := c.Presence(ctx, pageReq, callOpts...)
			if err != nil {
				yield(nil, err)
				return
			}
			for _, sess := range resp.GetSessions() {
				if !yield(sess, nil) {
					return
				}
			}
			nextToken := resp.GetNextPageToken()
			if nextToken == "" {
				return
			}
			if _, seen := seenTokens[nextToken]; seen {
				yield(nil, ErrRepeatedPageToken)
				return
			}
			seenTokens[nextToken] = struct{}{}
			pageToken = nextToken
		}
	}
}
