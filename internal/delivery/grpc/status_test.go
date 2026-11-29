package grpc

import (
	"context"
	"errors"
	"testing"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	"github.com/tomasmaciej/ackrelay/internal/domain"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestRPCError_MapsDomainFailuresToPublicStatusCodes(t *testing.T) {
	for _, tc := range []struct {
		e error
		c codes.Code
	}{{nil, codes.OK}, {context.Canceled, codes.Canceled}, {context.DeadlineExceeded, codes.DeadlineExceeded}, {domain.ErrCapacity, codes.ResourceExhausted}, {domain.ErrShuttingDown, codes.Unavailable}, {domain.ErrInvalidEvent, codes.InvalidArgument}, {errors.New("private"), codes.Internal}} {
		if c := status.Code(rpcError(tc.e)); c != tc.c {
			t.Fatalf("error %v mapped to %v, want %v", tc.e, c, tc.c)
		}
	}
}

func TestRPCError_DoesNotExposeInternalErrorDetails(t *testing.T) {
	err := rpcError(errors.New("private storage details"))
	if status.Code(err) != codes.Internal || status.Convert(err).Message() != "internal error" {
		t.Fatalf("unexpected public error: %v", err)
	}
}

func TestDeliveryStatusMapping(t *testing.T) {
	for _, tc := range []struct {
		in   domain.DeliveryStatus
		want pb.DeliveryStatus
	}{
		{domain.DeliveryStatusQueued, pb.DeliveryStatus_DELIVERY_STATUS_QUEUED},
		{domain.DeliveryStatusAcknowledged, pb.DeliveryStatus_DELIVERY_STATUS_ACKNOWLEDGED},
		{domain.DeliveryStatusOffline, pb.DeliveryStatus_DELIVERY_STATUS_OFFLINE},
		{domain.DeliveryStatusRejected, pb.DeliveryStatus_DELIVERY_STATUS_REJECTED},
		{domain.DeliveryStatusAckTimeout, pb.DeliveryStatus_DELIVERY_STATUS_ACK_TIMEOUT},
		{domain.DeliveryStatusDisconnected, pb.DeliveryStatus_DELIVERY_STATUS_DISCONNECTED},
		{255, pb.DeliveryStatus_DELIVERY_STATUS_UNSPECIFIED},
	} {
		if got := deliveryStatusPB(tc.in); got != tc.want {
			t.Errorf("%v mapped to %v, want %v", tc.in, got, tc.want)
		}
	}
}
