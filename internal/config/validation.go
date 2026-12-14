package config

import (
	"fmt"
	"math"
	"net"
	"strconv"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/delivery/connection"
	"github.com/tomasmaciej/ackrelay/internal/domain"
	"github.com/tomasmaciej/ackrelay/internal/security"
)

func (c Config) Validate() error {
	if !c.WebSocketEnabled && !c.TCPEnabled {
		return fmt.Errorf("enable at least one client transport")
	}
	if _, err := c.EffectiveServiceTokens(); err != nil {
		return fmt.Errorf("GRPC_SERVICE_TOKEN: %w", err)
	}
	check := func(name string, e Endpoint) error {
		if err := validateAddress(e.Addr); err != nil {
			return fmt.Errorf("%s_ADDR: %w", name, err)
		}
		if e.Insecure && (e.CertFile != "" || e.KeyFile != "" || e.ClientCAFile != "") || !e.Insecure && (e.CertFile == "" || e.KeyFile == "") {
			return fmt.Errorf("%s: choose explicit insecure mode or TLS certificate and key", name)
		}
		return nil
	}
	if err := check("GRPC", c.GRPC); err != nil {
		return err
	}
	if c.HTTP.ClientCAFile != "" || c.TCP.ClientCAFile != "" {
		return fmt.Errorf("TLS client CA is only supported on the gRPC endpoint")
	}
	if c.WebSocketEnabled {
		if err := check("HTTP", c.HTTP); err != nil {
			return err
		}
	}
	if c.TCPEnabled {
		if err := check("TCP", c.TCP); err != nil {
			return err
		}
	}
	host, _, err := net.SplitHostPort(c.AdminAddr)
	if err != nil || validateAddress(c.AdminAddr) != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		return fmt.Errorf("ADMIN_ADDR must use a loopback IP")
	}
	if c.ShutdownTimeout < time.Second || c.ShutdownTimeout > 10*time.Minute || c.HTTPHeaderTimeout < 100*time.Millisecond || c.HTTPHeaderTimeout > time.Minute || c.HTTPIdleTimeout < time.Second || c.HTTPIdleTimeout > 10*time.Minute || c.HTTPMaxHeaderBytes <= 0 || c.HTTPMaxHeaderBytes > 1<<20 {
		return fmt.Errorf("invalid HTTP or shutdown limits")
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("invalid LOG_LEVEL")
	}
	if err := c.Ticket.Validate(); err != nil {
		return err
	}
	if err := c.Keys.Validate(c.Ticket.MaxKeys); err != nil {
		return err
	}
	if err := c.ACK.Validate(); err != nil {
		return err
	}
	if c.ACK.MaxTimeout > 10*time.Minute {
		return fmt.Errorf("ACK_MAX_TIMEOUT exceeds 10m")
	}
	if err := c.Registry.Validate(); err != nil {
		return err
	}
	if err := c.Publish.Validate(); err != nil {
		return err
	}
	if c.Ticket.MaxIDBytes > c.Publish.Limits.MaxIDBytes {
		return fmt.Errorf("TICKET_MAX_ID_BYTES exceeds PUBLISH_MAX_ID_BYTES")
	}
	if c.Publish.Limits.MaxAckTimeout > c.ACK.MaxTimeout || c.Publish.Limits.MaxIDBytes > c.ACK.MaxIDBytes || c.Ticket.MaxIDBytes > domain.DefaultLimits().MaxIDBytes || c.ACK.MaxIDBytes < 32 || c.Publish.MaxCandidates > c.ACK.MaxSessionsPerAttempt || c.Publish.MaxCandidates > c.ACK.MaxPendingSessions {
		return fmt.Errorf("inconsistent publish, ticket and ACK limits")
	}
	// Bound integer fields to the range accepted by Parse before arithmetic.
	for _, n := range []int{c.Publish.Limits.MaxPayloadBytes, c.Publish.Limits.MaxEventTypeBytes, c.Publish.Limits.MaxTargets, c.Registry.MaxPageSize} {
		if n > math.MaxInt32 {
			return fmt.Errorf("message limit out of range")
		}
	}
	if c.RingBudgetBytes() <= 0 || c.RingBudgetBytes() >= c.EgressBudgetBytes || c.EgressBudgetBytes < 1<<20 || c.EgressBudgetBytes > 1<<30 || c.GRPCMaxConnections <= 0 || c.GRPCMaxConnections > 1024 || c.GRPCMaxConcurrentRPCs < 2 || c.GRPCMaxConcurrentRPCs > 4096 || c.GRPCMaxConcurrentStreams <= 0 || c.GRPCMaxConcurrentStreams > 1024 {
		return fmt.Errorf("invalid global resource limits")
	}
	for _, sc := range []connection.SourceConfig{c.GRPCSources, c.WSSources, c.TCPSources} {
		if err := sc.Validate(); err != nil {
			return err
		}
	}
	if err := c.RPCMethods.Validate(); err != nil {
		return err
	}
	if err := c.Traffic.Validate(); err != nil {
		return err
	}
	if c.GRPCRPCMaxDuration < time.Second || c.GRPCRPCMaxDuration > 10*time.Minute || c.GRPCRPCMaxDuration <= c.Publish.Limits.MaxAckTimeout {
		return fmt.Errorf("GRPC_RPC_MAX_DURATION must exceed the maximum ACK timeout and be in [1s,10m]")
	}
	if err := c.GRPCConnection.Validate(c.GRPCRPCMaxDuration); err != nil {
		return err
	}
	if c.TCPEnabled && (c.TCPMaxInboundFrameBytes < 128 || c.TCPMaxInboundFrameBytes > c.TCPMaxFrameBytes || int64(c.TCPMaxInboundFrameBytes) < 2*int64(c.Publish.Limits.MaxIDBytes)+128) {
		return fmt.Errorf("invalid TCP_MAX_INBOUND_FRAME_BYTES")
	}
	// Conservative bound for protobuf length prefixes and identifiers.
	size := int64(c.Publish.Limits.MaxPayloadBytes) + int64(c.Publish.Limits.MaxIDBytes) + int64(c.Publish.Limits.MaxEventTypeBytes) + 256
	if c.TCPEnabled && (c.TCPMaxFrameBytes < 1024 || c.TCPMaxFrameBytes > 16<<20 || int64(c.TCPMaxFrameBytes) < size || int64(c.TCPMaxFrameBytes) < int64(c.Ticket.MaxTokenBytes)+64) {
		return fmt.Errorf("TCP_MAX_FRAME_BYTES insufficient or out of range")
	}
	// Allow up to six JSON bytes per ID byte, plus fixed ACK fields and delivery ID.
	if c.WebSocketEnabled && (c.WSMaxMessageBytes < 256 || c.WSMaxMessageBytes > 16<<20 || c.Publish.Limits.MaxIDBytes > int((c.WSMaxMessageBytes-256)/6)) {
		return fmt.Errorf("invalid WS_MAX_MESSAGE_BYTES")
	}
	// JSON escaping can expand each byte to six bytes. The outbound bound is independent of ACK read limits.
	wsSize := 6*(int64(c.Publish.Limits.MaxPayloadBytes)+int64(c.Publish.Limits.MaxIDBytes)+int64(c.Publish.Limits.MaxEventTypeBytes)) + 512
	if c.WebSocketEnabled && (c.WSMaxOutboundMessageBytes < wsSize || c.WSMaxOutboundMessageBytes > 16<<20) {
		return fmt.Errorf("invalid WS_MAX_OUTBOUND_MESSAGE_BYTES")
	}
	// Include repeated targets, recipient outcomes, presence pages and ticket responses.
	idBytes := int64(c.Publish.Limits.MaxIDBytes)
	identityBytes := int64(domain.DefaultLimits().MaxIDBytes)
	targets := int64(c.Publish.Limits.MaxTargets)
	recv := max(size+targets*(2*idBytes+32), 4096+2*idBytes+64, 3*int64(c.Ticket.MaxIDBytes)+64)
	send := max(targets*(2*idBytes+32+64)+64, int64(c.Registry.MaxPageSize)*(2*identityBytes+int64(c.Ticket.MaxIDBytes)+32+64)+4096, int64(c.Ticket.MaxTokenBytes)+64)
	if c.GRPCMaxRecvBytes <= 0 || c.GRPCMaxRecvBytes > 16<<20 || c.GRPCMaxSendBytes <= 0 || c.GRPCMaxSendBytes > 16<<20 || int64(c.GRPCMaxRecvBytes) < recv || int64(c.GRPCMaxSendBytes) < send {
		return fmt.Errorf("invalid gRPC message limits")
	}
	if int64(c.GRPCMaxConnections)*int64(min(c.GRPCMaxConcurrentRPCs, c.GRPCMaxConcurrentStreams))*int64(c.GRPCMaxRecvBytes) > 1<<30 {
		return fmt.Errorf("gRPC inbound resource envelope too large")
	}
	for _, x := range []struct {
		enabled      bool
		cfg          connection.Config
		messageBytes int64
		sources      bool
	}{{c.WebSocketEnabled, c.WebSocket, max(c.WSMaxMessageBytes, int64(c.HTTPMaxHeaderBytes), int64(c.Ticket.MaxTokenBytes)+256), c.WSSources.Enabled}, {c.TCPEnabled, c.Native, max(int64(c.TCPMaxInboundFrameBytes), int64(c.Ticket.MaxTokenBytes)+64), c.TCPSources.Enabled}} {
		if !x.enabled {
			continue
		}
		if err := x.cfg.Validate(); err != nil {
			return err
		}
		if x.cfg.HandshakeTimeout < 100*time.Millisecond || x.cfg.HandshakeTimeout > time.Minute || x.cfg.WriteTimeout < 100*time.Millisecond || x.cfg.WriteTimeout > time.Minute || x.cfg.HeartbeatInterval < 100*time.Millisecond || x.cfg.HeartbeatInterval > 24*time.Hour || x.cfg.HeartbeatTimeout < 2*x.cfg.WriteTimeout || x.cfg.HeartbeatTimeout > 2*time.Minute {
			return fmt.Errorf("invalid transport timeouts: heartbeat timeout must cover two write budgets")
		}
		if int64(x.cfg.InboundByteBurst) < x.messageBytes+4096 || int64(c.Traffic.ByteBurstFor(false, x.sources)) < x.messageBytes+4096 || int64(c.Traffic.ByteBurstFor(true, x.sources)) < x.messageBytes+4096 {
			return fmt.Errorf("inbound byte burst insufficient for configured frame size")
		}
		if int64(x.cfg.Session.MaxQueuedBytes) < size {
			return fmt.Errorf("per-session queue cannot hold a maximum-sized delivery")
		}
		if int64(c.EgressBudgetBytes-c.RingBudgetBytes()) < 8*size+512 || int64(c.RingBudgetBytes()) < int64(x.cfg.Session.QueueSize)*128 {
			return fmt.Errorf("egress pools cannot hold a maximum-sized delivery or queue")
		}
	}
	for _, o := range c.Origins {
		if !security.ValidOrigin(o) {
			return fmt.Errorf("WS_ORIGINS: use explicit host[:port] values")
		}
	}
	return nil
}

func validateAddress(addr string) error {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid address")
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return fmt.Errorf("invalid numeric port")
	}
	return nil
}
