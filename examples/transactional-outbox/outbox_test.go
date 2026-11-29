package outbox

import (
	"context"
	"errors"
	"testing"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	"google.golang.org/grpc"
)

type fakePublisher struct {
	res   *pb.PublishResponse
	err   error
	calls int
}

func (p *fakePublisher) Publish(context.Context, *pb.PublishRequest, ...grpc.CallOption) (*pb.PublishResponse, error) {
	p.calls++
	return p.res, p.err
}
func TestDeliver(t *testing.T) {
	req := &pb.PublishRequest{Event: &pb.Event{EventId: "id"}, DeliveryMode: pb.DeliveryMode_DELIVERY_MODE_REQUIRE_ACK}
	failure := errors.New("rpc failed")
	for _, tc := range []struct {
		name    string
		res     *pb.PublishResponse
		err     error
		want    bool
		wantErr bool
	}{{"nil", nil, nil, false, true}, {"rpc", nil, failure, false, true}, {"unsatisfied", &pb.PublishResponse{}, nil, false, false}, {"satisfied", &pb.PublishResponse{PolicySatisfied: true}, nil, true, false}} {
		t.Run(tc.name, func(t *testing.T) {
			p := &fakePublisher{res: tc.res, err: tc.err}
			got, err := Deliver(context.Background(), p, req)
			if got != tc.want || (err != nil) != tc.wantErr || tc.err != nil && !errors.Is(err, tc.err) || p.calls != 1 {
				t.Fatal(got, err, p.calls)
			}
		})
	}
	for _, r := range []*pb.PublishRequest{nil, {}, {Event: &pb.Event{}, DeliveryMode: pb.DeliveryMode_DELIVERY_MODE_REQUIRE_ACK}, {Event: &pb.Event{EventId: "id"}, DeliveryMode: pb.DeliveryMode_DELIVERY_MODE_BEST_EFFORT}} {
		p := &fakePublisher{}
		if ok, err := Deliver(context.Background(), p, r); ok || err == nil || p.calls != 0 {
			t.Fatal(ok, err, p.calls)
		}
	}
}
