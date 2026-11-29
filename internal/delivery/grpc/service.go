package grpc

import (
	"context"
	"time"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	application "github.com/tomasmaciej/ackrelay/internal/dispatch"
	"github.com/tomasmaciej/ackrelay/internal/domain"
	"github.com/tomasmaciej/ackrelay/internal/security/ticket"
)

type Service struct {
	pb.UnimplementedNotificationGatewayServiceServer
	app     *application.PublishService
	tickets *ticket.Manager
	health  func() domain.Health
}

func (s *Service) Publish(ctx context.Context, p *pb.PublishRequest) (*pb.PublishResponse, error) {
	if p == nil || p.Event == nil {
		return nil, rpcError(domain.ErrInvalidEvent)
	}
	if err := ctx.Err(); err != nil {
		return nil, rpcError(err)
	}
	if len(p.Targets) == 0 || len(p.Targets) > s.app.MaxTargets() {
		return nil, rpcError(domain.ErrInvalidRecipients)
	}
	var mode domain.DeliveryMode
	switch p.DeliveryMode {
	case pb.DeliveryMode_DELIVERY_MODE_BEST_EFFORT:
		mode = domain.DeliveryModeBestEffort
	case pb.DeliveryMode_DELIVERY_MODE_REQUIRE_ACK:
		mode = domain.DeliveryModeRequireAck
	default:
		return nil, rpcError(domain.ErrInvalidDeliveryMode)
	}
	r := domain.PublishRequest{Event: domain.Event{ID: p.Event.EventId, Type: p.Event.EventType, PayloadJSON: p.Event.PayloadJson}, Mode: mode, AckTimeout: time.Duration(p.AckTimeoutMs) * time.Millisecond}
	r.Targets = make([]domain.Target, 0, len(p.Targets))
	for _, v := range p.Targets {
		t, e := target(v)
		if e != nil {
			return nil, rpcError(e)
		}
		r.Targets = append(r.Targets, t)
	}
	res, e := s.app.Publish(ctx, r)
	if e != nil {
		return nil, rpcError(e)
	}
	out := &pb.PublishResponse{PolicySatisfied: res.PolicySatisfied, Deliveries: make([]*pb.RecipientDelivery, 0, len(res.Deliveries))}
	for _, d := range res.Deliveries {
		out.Deliveries = append(out.Deliveries, &pb.RecipientDelivery{Target: targetPB(d.Target), Status: deliveryStatusPB(d.Status), MatchedConnections: d.MatchedConnections, QueuedConnections: d.QueuedConnections, AcknowledgedSessionId: d.AcknowledgedSessionID})
	}
	return out, nil
}
func (s *Service) MintTicket(ctx context.Context, p *pb.MintTicketRequest) (*pb.MintTicketResponse, error) {
	if s.app.Stats().Closing {
		return nil, rpcError(domain.ErrShuttingDown)
	}
	if p == nil {
		return nil, rpcError(domain.ErrTicketInvalid)
	}
	token, c, e := s.tickets.Mint(p.UserId, transport(p.Transport), domain.ClientKind(p.ClientKind), p.DeviceId, time.Duration(p.TtlSeconds)*time.Second)
	if e != nil {
		return nil, rpcError(e)
	}
	return &pb.MintTicketResponse{Ticket: token, ExpiresUnix: c.ExpiresAt.Unix()}, nil
}
func (s *Service) Presence(ctx context.Context, p *pb.PresenceRequest) (*pb.PresenceResponse, error) {
	if p == nil {
		return nil, rpcError(domain.ErrInvalidRecipients)
	}
	t, e := target(p.Target)
	if e != nil {
		return nil, rpcError(e)
	}
	r, e := s.app.Presence(domain.PresenceRequest{Target: t, PageSize: p.PageSize, PageToken: p.PageToken})
	if e != nil {
		return nil, rpcError(e)
	}
	out := &pb.PresenceResponse{NextPageToken: r.NextPageToken, Sessions: make([]*pb.SessionInfo, 0, len(r.Sessions))}
	for _, v := range r.Sessions {
		out.Sessions = append(out.Sessions, &pb.SessionInfo{SessionId: v.ID, UserId: v.UserID, DeviceId: v.DeviceID, Transport: transportPB(v.Transport), ClientKind: string(v.ClientKind), ConnectedUnixMs: v.ConnectedAt.UnixMilli()})
	}
	return out, nil
}
func (s *Service) Disconnect(ctx context.Context, p *pb.DisconnectRequest) (*pb.DisconnectResponse, error) {
	if p == nil {
		return nil, rpcError(domain.ErrInvalidRecipients)
	}
	t, e := target(p.Target)
	if e != nil {
		return nil, rpcError(e)
	}
	r, e := s.app.Disconnect(t)
	if e != nil {
		return nil, rpcError(e)
	}
	return &pb.DisconnectResponse{MatchedConnections: r.MatchedConnections, ClosingConnections: r.ClosingConnections}, nil
}
func (s *Service) Health(ctx context.Context, p *pb.HealthRequest) (*pb.HealthResponse, error) {
	h := s.health()
	return &pb.HealthResponse{Ready: h.Ready, ActiveConnections: h.ActiveConnections}, nil
}
