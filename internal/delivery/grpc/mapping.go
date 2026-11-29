package grpc

import (
	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func target(p *pb.Target) (domain.Target, error) {
	if p == nil {
		return domain.Target{}, domain.ErrInvalidRecipients
	}
	t := domain.Target{UserID: p.UserId}
	switch v := p.Selector.(type) {
	case nil:
	case *pb.Target_DeviceId:
		if v == nil || v.DeviceId == "" {
			return t, domain.ErrInvalidRecipients
		}
		t.DeviceID = v.DeviceId
	case *pb.Target_SessionId:
		if v == nil || v.SessionId == "" {
			return t, domain.ErrInvalidRecipients
		}
		t.SessionID = v.SessionId
	default:
		return t, domain.ErrInvalidRecipients
	}
	return t, nil
}
func targetPB(t domain.Target) *pb.Target {
	p := &pb.Target{UserId: t.UserID}
	if t.DeviceID != "" {
		p.Selector = &pb.Target_DeviceId{DeviceId: t.DeviceID}
	} else if t.SessionID != "" {
		p.Selector = &pb.Target_SessionId{SessionId: t.SessionID}
	}
	return p
}
func transport(p pb.Transport) domain.Transport {
	switch p {
	case pb.Transport_TRANSPORT_TCP:
		return domain.TransportTCP
	case pb.Transport_TRANSPORT_WEBSOCKET:
		return domain.TransportWebSocket
	}
	return ""
}
func transportPB(t domain.Transport) pb.Transport {
	switch t {
	case domain.TransportTCP:
		return pb.Transport_TRANSPORT_TCP
	case domain.TransportWebSocket:
		return pb.Transport_TRANSPORT_WEBSOCKET
	}
	return pb.Transport_TRANSPORT_UNSPECIFIED
}
func deliveryStatusPB(s domain.DeliveryStatus) pb.DeliveryStatus {
	switch s {
	case domain.DeliveryStatusQueued:
		return pb.DeliveryStatus_DELIVERY_STATUS_QUEUED
	case domain.DeliveryStatusAcknowledged:
		return pb.DeliveryStatus_DELIVERY_STATUS_ACKNOWLEDGED
	case domain.DeliveryStatusOffline:
		return pb.DeliveryStatus_DELIVERY_STATUS_OFFLINE
	case domain.DeliveryStatusRejected:
		return pb.DeliveryStatus_DELIVERY_STATUS_REJECTED
	case domain.DeliveryStatusAckTimeout:
		return pb.DeliveryStatus_DELIVERY_STATUS_ACK_TIMEOUT
	case domain.DeliveryStatusDisconnected:
		return pb.DeliveryStatus_DELIVERY_STATUS_DISCONNECTED
	}
	return pb.DeliveryStatus_DELIVERY_STATUS_UNSPECIFIED
}
