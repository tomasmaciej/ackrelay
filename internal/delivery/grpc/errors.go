package grpc

import (
	"context"
	"errors"

	"github.com/tomasmaciej/ackrelay/internal/domain"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func rpcError(e error) error {
	if e == nil {
		return nil
	}
	switch {
	case errors.Is(e, context.Canceled):
		return status.Error(codes.Canceled, "canceled")
	case errors.Is(e, context.DeadlineExceeded):
		return status.Error(codes.DeadlineExceeded, "deadline exceeded")
	case errors.Is(e, domain.ErrCapacity):
		return status.Error(codes.ResourceExhausted, "capacity exhausted")
	case errors.Is(e, domain.ErrShuttingDown):
		return status.Error(codes.Unavailable, "shutting down")
	case errors.Is(e, domain.ErrInvalidEvent), errors.Is(e, domain.ErrInvalidRecipients), errors.Is(e, domain.ErrInvalidDeliveryMode), errors.Is(e, domain.ErrInvalidAckTimeout), errors.Is(e, domain.ErrInvalidTransport), errors.Is(e, domain.ErrInvalidClientKind), errors.Is(e, domain.ErrInvalidPageToken), errors.Is(e, domain.ErrTicketInvalid), errors.Is(e, domain.ErrInvalidLimits):
		return status.Error(codes.InvalidArgument, "invalid request")
	default:
		return status.Error(codes.Internal, "internal error")
	}
}
