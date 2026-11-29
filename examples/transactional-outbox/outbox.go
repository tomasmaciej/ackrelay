package outbox

import (
	"context"
	"errors"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	"google.golang.org/grpc"
)

type Publisher interface {
	Publish(context.Context, *pb.PublishRequest, ...grpc.CallOption) (*pb.PublishResponse, error)
}

// Deliver returns true only when the policy is satisfied. Persist completion separately.
// On errors or false, keep the same EventID and retry with backoff; duplicates are possible.
func Deliver(ctx context.Context, p Publisher, r *pb.PublishRequest) (bool, error) {
	if r == nil || r.Event == nil || r.Event.EventId == "" || r.DeliveryMode != pb.DeliveryMode_DELIVERY_MODE_REQUIRE_ACK {
		return false, errors.New("expected durable event with REQUIRE_ACK")
	}
	res, e := p.Publish(ctx, r)
	if e != nil {
		return false, e
	}
	if res == nil {
		return false, errors.New("empty response")
	}
	return res.PolicySatisfied, nil
}
