package config

import (
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/delivery/connection"
	"github.com/tomasmaciej/ackrelay/internal/security/ticket"
)

// Parse applies environment-style settings to defaults using the supplied lookup.
func Parse(lookup func(string) (string, bool)) (Config, error) {
	return parseSources(lookup, nil)
}

func parseSources(lookup func(string) (string, bool), file map[string]fileValue) (Config, error) {
	c := Defaults()
	var err error
	popFile := func(k string, kind valueKind) (fileValue, bool) {
		f, found := file[k]
		if found {
			delete(file, k)
			if f.kind != kind && err == nil {
				err = fmt.Errorf("configuration file: invalid type for %s", k)
			}
		}
		return f, found
	}
	value := func(k string, kind valueKind) (string, bool) {
		f, found := popFile(k, kind)
		if v, ok := lookup(k); ok {
			return v, true
		}
		return f.text, found
	}
	str := func(k string, p *string) {
		if v, ok := value(k, stringValue); ok {
			*p = v
		}
	}
	integer := func(k string, p *int) {
		if v, ok := value(k, integerValue); ok {
			n, e := strconv.ParseInt(v, 10, 32)
			if e != nil || n <= 0 {
				if err == nil {
					err = fmt.Errorf("%s: expected positive integer", k)
				}
			} else {
				*p = int(n)
			}
		}
	}
	boolean := func(k string, p *bool) {
		if v, ok := value(k, booleanValue); ok {
			n, e := strconv.ParseBool(v)
			if e != nil {
				if err == nil {
					err = fmt.Errorf("%s: invalid boolean", k)
				}
			} else {
				*p = n
			}
		}
	}
	duration := func(k string, p *time.Duration) {
		if v, ok := value(k, stringValue); ok {
			n, e := time.ParseDuration(v)
			if e != nil || n < 0 {
				if err == nil {
					err = fmt.Errorf("%s: invalid duration", k)
				}
			} else {
				*p = n
			}
		}
	}
	endpoint := func(k string, p *Endpoint) {
		str(k+"_ADDR", &p.Addr)
		boolean(k+"_INSECURE", &p.Insecure)
		str(k+"_TLS_CERT_FILE", &p.CertFile)
		str(k+"_TLS_KEY_FILE", &p.KeyFile)
	}
	endpoint("GRPC", &c.GRPC)
	str("GRPC_TLS_CLIENT_CA_FILE", &c.GRPC.ClientCAFile)
	endpoint("HTTP", &c.HTTP)
	endpoint("TCP", &c.TCP)
	str("ADMIN_ADDR", &c.AdminAddr)

	// Service token sources: environment overrides the entire JSON token group,
	// and within the active layer at most one of token / tokens / token_file may be set.
	fTok, _ := popFile("GRPC_SERVICE_TOKEN", stringValue)
	fToks, _ := popFile("GRPC_SERVICE_TOKENS", tokensValue)
	fTokFile, _ := popFile("GRPC_SERVICE_TOKEN_FILE", stringValue)
	eTok, hasETok := lookup("GRPC_SERVICE_TOKEN")
	eToks, hasEToks := lookup("GRPC_SERVICE_TOKENS")
	eTokFile, hasETokFile := lookup("GRPC_SERVICE_TOKEN_FILE")
	if hasETok || hasEToks || hasETokFile {
		count := 0
		if hasETok && eTok != "" {
			count++
		}
		if hasEToks && len(strings.Fields(eToks)) > 0 {
			count++
		}
		if hasETokFile && eTokFile != "" {
			count++
		}
		if count > 1 {
			return c, fmt.Errorf("GRPC_SERVICE_TOKEN: specify only one of GRPC_SERVICE_TOKEN, GRPC_SERVICE_TOKENS or GRPC_SERVICE_TOKEN_FILE")
		}
		c.ServiceToken = eTok
		if hasEToks {
			c.ServiceTokens = strings.Fields(eToks)
		}
		c.ServiceTokenFile = eTokFile
	} else {
		count := 0
		if fTok.text != "" {
			count++
		}
		if len(fToks.list) > 0 {
			count++
		}
		if fTokFile.text != "" {
			count++
		}
		if count > 1 {
			return c, fmt.Errorf("configuration file: specify only one of grpc.service_token, grpc.service_tokens or grpc.service_token_file")
		}
		c.ServiceToken = fTok.text
		c.ServiceTokens = append([]string(nil), fToks.list...)
		c.ServiceTokenFile = fTokFile.text
	}
	if c.ServiceTokenFile != "" {
		tokens, e := loadServiceTokensFile(c.ServiceTokenFile)
		if e != nil {
			return c, e
		}
		c.ServiceTokens = tokens
	}

	str("LOG_LEVEL", &c.LogLevel)
	boolean("WS_ENABLED", &c.WebSocketEnabled)
	boolean("WS_ALLOW_QUERY_TICKET", &c.WSAllowQueryTicket)
	boolean("TCP_ENABLED", &c.TCPEnabled)
	boolean("METRICS_ENABLED", &c.MetricsEnabled)
	var origins string
	if v, ok := value("WS_ORIGINS", originsValue); ok {
		origins = v
	}
	for _, v := range strings.Split(origins, ",") {
		if v = strings.TrimSpace(v); v != "" {
			c.Origins = append(c.Origins, v)
		}
	}

	// Ticket key sources: environment overrides the JSON ticket key group.
	// TICKET_KEYS_FILE cannot be combined with inline keys or active_key in the same layer.
	fKeys, _ := popFile("TICKET_KEYS", keysValue)
	fActive, hasFActive := popFile("TICKET_ACTIVE_KEY", stringValue)
	fKeysFile, _ := popFile("TICKET_KEYS_FILE", stringValue)
	eKeys, hasEKeys := lookup("TICKET_KEYS")
	eActive, hasEActive := lookup("TICKET_ACTIVE_KEY")
	eKeysFile, hasEKeysFile := lookup("TICKET_KEYS_FILE")

	c.Keys = ticket.KeySet{ActiveID: "primary", Keys: map[string][]byte{}}
	var keys string
	if hasEKeys || hasEKeysFile {
		if hasEKeysFile && eKeysFile != "" {
			if (hasEKeys && eKeys != "") || (hasEActive && eActive != "") {
				return c, fmt.Errorf("TICKET_KEYS_FILE: cannot combine with TICKET_KEYS or TICKET_ACTIVE_KEY")
			}
			c.TicketKeysFile = eKeysFile
		} else {
			keys = eKeys
			if hasEActive {
				c.Keys.ActiveID = eActive
			} else if hasFActive && fActive.text != "" {
				c.Keys.ActiveID = fActive.text
			}
		}
	} else if fKeysFile.text != "" {
		if fKeys.text != "" || (hasFActive && fActive.text != "") || (hasEActive && eActive != "") {
			return c, fmt.Errorf("TICKET_KEYS_FILE: cannot combine with TICKET_KEYS or TICKET_ACTIVE_KEY")
		}
		c.TicketKeysFile = fKeysFile.text
	} else {
		keys = fKeys.text
		if hasEActive {
			c.Keys.ActiveID = eActive
		} else if hasFActive && fActive.text != "" {
			c.Keys.ActiveID = fActive.text
		}
	}

	if c.TicketKeysFile != "" {
		ks, e := loadTicketKeysFile(c.TicketKeysFile)
		if e != nil {
			return c, e
		}
		c.Keys = ks
	} else if keys != "" {
		for _, part := range strings.Split(keys, ",") {
			id, raw, ok := strings.Cut(part, ":")
			b, e := base64.StdEncoding.DecodeString(raw)
			_, duplicate := c.Keys.Keys[id]
			if !ok || e != nil || id == "" || duplicate {
				return c, fmt.Errorf("TICKET_KEYS: invalid key entry")
			}
			c.Keys.Keys[id] = b
		}
	}

	duration("TICKET_DEFAULT_TTL", &c.Ticket.DefaultTTL)
	duration("TICKET_MAX_TTL", &c.Ticket.MaxTTL)
	duration("TICKET_CLOCK_SKEW", &c.Ticket.ClockSkew)
	integer("TICKET_MAX_TOKEN_BYTES", &c.Ticket.MaxTokenBytes)
	integer("TICKET_MAX_ID_BYTES", &c.Ticket.MaxIDBytes)
	integer("TICKET_MAX_CONSUMED", &c.Ticket.MaxConsumed)
	integer("TICKET_MAX_REVOCATIONS", &c.Ticket.MaxRevocations)
	integer("TICKET_MAX_KEYS", &c.Ticket.MaxKeys)
	boolean("TICKET_ALLOW_REUSE", &c.Ticket.AllowReuse)
	integer("ACK_MAX_ATTEMPTS", &c.ACK.MaxAttempts)
	integer("ACK_MAX_SESSIONS_PER_ATTEMPT", &c.ACK.MaxSessionsPerAttempt)
	integer("ACK_MAX_PENDING_SESSIONS", &c.ACK.MaxPendingSessions)
	integer("ACK_MAX_ID_BYTES", &c.ACK.MaxIDBytes)
	duration("ACK_MAX_TIMEOUT", &c.ACK.MaxTimeout)
	integer("REGISTRY_MAX_CONNECTIONS", &c.Registry.MaxConnections)
	integer("REGISTRY_MAX_PER_USER", &c.Registry.MaxPerUser)
	integer("REGISTRY_DEFAULT_PAGE_SIZE", &c.Registry.DefaultPageSize)
	integer("REGISTRY_MAX_PAGE_SIZE", &c.Registry.MaxPageSize)
	boolean("REGISTRY_REPLACE_DEVICE", &c.Registry.ReplaceDevice)
	integer("PUBLISH_MAX_ID_BYTES", &c.Publish.Limits.MaxIDBytes)
	integer("PUBLISH_MAX_EVENT_TYPE_BYTES", &c.Publish.Limits.MaxEventTypeBytes)
	integer("PUBLISH_MAX_PAYLOAD_BYTES", &c.Publish.Limits.MaxPayloadBytes)
	integer("PUBLISH_MAX_TARGETS", &c.Publish.Limits.MaxTargets)
	duration("PUBLISH_MAX_ACK_TIMEOUT", &c.Publish.Limits.MaxAckTimeout)
	duration("PUBLISH_DEFAULT_ACK_TIMEOUT", &c.Publish.DefaultAckTimeout)
	integer("PUBLISH_MAX_CONCURRENT", &c.Publish.MaxConcurrentPublishes)
	integer("PUBLISH_MAX_CANDIDATES", &c.Publish.MaxCandidates)
	integer("PUBLISH_MAX_TARGET_MATCHES", &c.Publish.MaxTargetMatches)
	conn := func(k string, p *connection.Config) {
		integer(k+"_MAX_CONNECTIONS", &p.MaxConnections)
		integer(k+"_MAX_HANDSHAKES", &p.MaxHandshakes)
		duration(k+"_HANDSHAKE_TIMEOUT", &p.HandshakeTimeout)
		duration(k+"_WRITE_TIMEOUT", &p.WriteTimeout)
		duration(k+"_HEARTBEAT_INTERVAL", &p.HeartbeatInterval)
		duration(k+"_HEARTBEAT_TIMEOUT", &p.HeartbeatTimeout)
		integer(k+"_MAX_ACKS_PER_SECOND", &p.MaxAcksPerSecond)
		integer(k+"_ACK_BURST", &p.AckBurst)
		integer(k+"_MAX_INBOUND_BYTES_PER_SECOND", &p.MaxInboundBytesPerSecond)
		integer(k+"_INBOUND_BYTE_BURST", &p.InboundByteBurst)
		integer(k+"_MAX_CONTROL_FRAMES_PER_SECOND", &p.MaxControlFramesPerSecond)
		integer(k+"_CONTROL_FRAME_BURST", &p.ControlFrameBurst)
		integer(k+"_QUEUE_SIZE", &p.Session.QueueSize)
		integer(k+"_MAX_QUEUED_BYTES", &p.Session.MaxQueuedBytes)
	}
	conn("WS", &c.WebSocket)
	conn("TCP", &c.Native)
	source := func(k string, p *connection.SourceConfig) {
		boolean(k+"_SOURCE_LIMITS_ENABLED", &p.Enabled)
		integer(k+"_MAX_CONNECTIONS_PER_IP", &p.MaxConnections)
		if k != "GRPC" {
			integer(k+"_MAX_PENDING_PER_IP", &p.MaxPending)
		}
		integer(k+"_MAX_ACCEPTS_PER_IP_PER_SECOND", &p.Rate)
		integer(k+"_ACCEPT_BURST_PER_IP", &p.Burst)
		integer(k+"_MAX_TRACKED_SOURCES", &p.MaxSources)
	}
	source("GRPC", &c.GRPCSources)
	source("WS", &c.WSSources)
	source("TCP", &c.TCPSources)
	integer("GRPC_MAX_PUBLISH_RPCS", &c.RPCMethods.Publish)
	integer("GRPC_MAX_MINT_TICKET_RPCS", &c.RPCMethods.MintTicket)
	integer("GRPC_MAX_PRESENCE_RPCS", &c.RPCMethods.Presence)
	integer("GRPC_MAX_DISCONNECT_RPCS", &c.RPCMethods.Disconnect)
	integer("GRPC_MAX_HEALTH_RPCS", &c.RPCMethods.Health)
	duration("GRPC_RPC_MAX_DURATION", &c.GRPCRPCMaxDuration)
	duration("GRPC_CONNECTION_IDLE_TIMEOUT", &c.GRPCConnection.IdleTimeout)
	duration("GRPC_CONNECTION_MAX_AGE", &c.GRPCConnection.MaxAge)
	duration("GRPC_CONNECTION_AGE_GRACE", &c.GRPCConnection.AgeGrace)
	duration("GRPC_KEEPALIVE_INTERVAL", &c.GRPCConnection.KeepaliveInterval)
	duration("GRPC_KEEPALIVE_TIMEOUT", &c.GRPCConnection.KeepaliveTimeout)
	integer("INGRESS_MAX_BYTES_PER_SECOND", &c.Traffic.BytesRate)
	integer("INGRESS_BYTE_BURST", &c.Traffic.BytesBurst)
	integer("INGRESS_SOURCE_SHARE_PERCENT", &c.Traffic.SourceSharePercent)
	integer("INGRESS_MAX_ACKS_PER_SECOND", &c.Traffic.ACKRate)
	integer("INGRESS_ACK_BURST", &c.Traffic.ACKBurst)
	integer("INGRESS_MAX_CONTROL_FRAMES_PER_SECOND", &c.Traffic.ControlRate)
	integer("INGRESS_CONTROL_FRAME_BURST", &c.Traffic.ControlBurst)
	inbound := int(c.TCPMaxInboundFrameBytes)
	integer("TCP_MAX_INBOUND_FRAME_BYTES", &inbound)
	c.TCPMaxInboundFrameBytes = uint32(inbound)
	frame := int(c.TCPMaxFrameBytes)
	integer("TCP_MAX_FRAME_BYTES", &frame)
	c.TCPMaxFrameBytes = uint32(frame)
	msg := int(c.WSMaxMessageBytes)
	integer("WS_MAX_MESSAGE_BYTES", &msg)
	c.WSMaxMessageBytes = int64(msg)
	outbound := int(c.WSMaxOutboundMessageBytes)
	integer("WS_MAX_OUTBOUND_MESSAGE_BYTES", &outbound)
	c.WSMaxOutboundMessageBytes = int64(outbound)
	integer("EGRESS_BUDGET_BYTES", &c.EgressBudgetBytes)
	integer("EGRESS_RING_BUDGET_BYTES", &c.EgressRingBudgetBytes)
	integer("GRPC_MAX_CONNECTIONS", &c.GRPCMaxConnections)
	integer("GRPC_MAX_CONCURRENT_RPCS", &c.GRPCMaxConcurrentRPCs)
	integer("GRPC_MAX_CONCURRENT_STREAMS", &c.GRPCMaxConcurrentStreams)
	integer("GRPC_MAX_RECV_BYTES", &c.GRPCMaxRecvBytes)
	integer("GRPC_MAX_SEND_BYTES", &c.GRPCMaxSendBytes)
	duration("SHUTDOWN_TIMEOUT", &c.ShutdownTimeout)
	duration("HTTP_HEADER_TIMEOUT", &c.HTTPHeaderTimeout)
	duration("HTTP_IDLE_TIMEOUT", &c.HTTPIdleTimeout)
	integer("HTTP_MAX_HEADER_BYTES", &c.HTTPMaxHeaderBytes)
	if err != nil {
		return c, err
	}
	for k := range file {
		return c, fmt.Errorf("configuration file: unknown field %s", k)
	}
	// Propagate MaxIDBytes before Validate() so -check-config and runtime agree.
	c.Registry.MaxIDBytes = c.Publish.Limits.MaxIDBytes
	c.WebSocket.Session.MaxIDBytes = c.Publish.Limits.MaxIDBytes
	c.Native.Session.MaxIDBytes = c.Publish.Limits.MaxIDBytes
	return c, c.Validate()
}
