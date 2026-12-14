# Protocols & Go SDK

The language-independent contract is [`api/proto/notification/v1/gateway.proto`](../api/proto/notification/v1/gateway.proto). Go bindings are under `api/gen/notification/v1`.

## Delivery and disconnect semantics

| Policy | Meaning |
| --- | --- |
| `BEST_EFFORT` | Attempt to enqueue without waiting for ACKs. `QUEUED`, `OFFLINE` and `REJECTED` satisfy this policy; inspect per-target outcomes and `queued_connections` to distinguish them. |
| `REQUIRE_ACK` | At least one eligible session must acknowledge the event for every target. `OFFLINE`, `REJECTED`, `ACK_TIMEOUT` and `DISCONNECTED` do not satisfy this policy. |

- A successful RPC is not necessarily a successful delivery. Check `policy_satisfied` and individual recipient results.
- `QUEUED` means accepted into an outbound queue, not transmitted or processed. An ACK is an application-level confirmation, not evidence that a person read a notification.
- ACK admission is serialized with logical session close; no ACK is accepted after that close, while a previously accepted ACK is not revoked. Asynchronous tracker disconnect observation can still race an ACK timeout.
- Overlapping targets share one enqueue per session, while their policies are evaluated independently. A user-wide target does not require every connected device to acknowledge.
- **Session lifecycle ordering:** a session is reserved and made routable to its bounded queue before the server writes `Ready`; the delivery writer starts only after successful `Ready` and commit. Until commit, a previous device session remains routable, so overlapping targets may reach both sessions. `Presence` includes prepared sessions. Failure rolls back the prepared session and its queue without replacing the previous device session. `Ready` is not a guarantee against concurrent disconnect, shutdown or queue exhaustion.
- **Administrative `Disconnect` and ticket revocation:**
  - `Disconnect` covers matching reserved, prepared and committed sessions at its linearization point.
  - User-wide (`user_id`) and device-scoped (`user_id` + `device_id`) disconnects also record an in-memory revocation watermark that invalidates previously minted, unused tickets for that scope (including concurrent handshakes between `Verify` and session preparation).
  - Session-scoped (`user_id` + `session_id`) disconnects close only that session and do not revoke unused tickets.
  - Fresh tickets minted strictly after `Disconnect` remain valid immediately.
  - Revocation entries expire after `TICKET_MAX_TTL + TICKET_CLOCK_SKEW` and are bounded by `TICKET_MAX_REVOCATIONS` (fail-closed; unexpired entries are never evicted). If the revocation table is at capacity, matching sessions are still closed while the RPC returns `ResourceExhausted`.

## Go backend SDK (`pkg/client`)

Install the Go SDK:

```sh
go get github.com/tomasmaciej/ackrelay@v0.2.0
```

Use an available version from [GitHub Releases](https://github.com/tomasmaciej/ackrelay/releases).

```go
import (
    "context"
    "errors"
    "time"

    pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
    "github.com/tomasmaciej/ackrelay/pkg/client"
)

func checkGateway(addr, token string) error {
    c, err := client.New(client.Config{Address: addr, ServiceToken: token})
    if err != nil {
        return err
    }
    defer c.Close()
    ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
    defer cancel()
    res, err := c.Health(ctx, &pb.HealthRequest{})
    if err != nil {
        return err
    }
    if !res.GetReady() {
        return errors.New("gateway not ready")
    }
    return nil
}
```

- `pkg/client` exposes the generated `Publish`, `MintTicket`, `Presence`, `Disconnect` and `Health` RPCs.
- It attaches service-token authentication and defaults to verified TLS 1.3 using the system trust store.
- Supply a custom `tls.Config` for a private CA or client certificate authentication (gRPC mTLS via `Certificates` / `GetClientCertificate`). `InsecureSkipVerify` is rejected. `Insecure: true` opts into plaintext for trusted development environments.
- `New` is lazy and does not prove connectivity; check an RPC result (and `HealthResponse.Ready` for readiness). Durable retry policy belongs to the backend.
- `client.NewWithLimits(config, client.MessageLimits{MaxRecvBytes: 8 << 20, MaxSendBytes: 4 << 20})` sets bounded default call limits (1 byte–16 MiB each). `New` defaults to 4 MiB in both directions. Match the SDK receive limit to gateway send and vice versa; individual RPC call options can override these defaults.

## Native TCP protocol (`pkg/protocol/tcp`)

The public [`pkg/protocol/tcp`](../pkg/protocol/tcp) package provides the same framing and Protobuf codec used by the gateway.

```go
import (
    pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
    tcp "github.com/tomasmaciej/ackrelay/pkg/protocol/tcp"
)

// conn is an already established, verified TLS connection.
hello := &pb.ClientHello{ProtocolVersion: tcp.ProtocolVersion, Ticket: ticket}
if err := tcp.WriteMessage(conn, hello, tcp.DefaultMaxFrameBytes); err != nil {
    return err
}
var frame pb.ServerFrame
if err := tcp.ReadMessage(conn, &frame, tcp.DefaultMaxFrameBytes); err != nil {
    return err
}
// Validate frame.GetReady() before handling subsequent deliveries.
```

This is a fragment of a client, not a complete connection lifecycle. See [`examples/native-client`](../examples/native-client) for TLS, deadlines, handshake, heartbeat and ACK handling.

- **Wire format:** 4-byte unsigned big-endian payload length followed by exactly that many Protobuf payload bytes. Empty frames are invalid; the limit excludes the header.
- **Handshake and session frames:** the first client message is `ClientHello` (`protocol_version = 1` and `ticket`); the first server message is `ServerFrame` containing `Ready`. Subsequent server frames contain `Delivery` or `Ping`; clients send `ClientFrame` containing `Ack` or `Pong`. Echo the ping nonce in the pong and include both `delivery_id` and `event_id` in an ACK. Session identity is taken from the authenticated connection.
- **Codec usage:** `ReadFrame` and `WriteFrame` support raw payloads; `ReadMessage` and `WriteMessage` handle Protobuf (`WriteMessage` encodes directly after the 4-byte header in a single allocation and single `Write` call). The caller owns TLS, deadlines, application-level validation, heartbeat and reconnection. Serialize writes when the writer cannot guarantee complete-frame writes. Discard the stream after malformed or incomplete reads and I/O write failures. Public errors can be checked with `errors.Is`. The default frame limit is `tcp.DefaultMaxFrameBytes`; align it with `TCP_MAX_FRAME_BYTES`.

## WebSocket protocol

Connect to `/ws` using `ws://` for explicit local development or `wss://` for production. Configure allowed browser `Origin` hosts explicitly via `WS_ORIGINS` / `websocket.origins`.

### Authentication methods

1. **First-frame `hello` authentication (recommended):** connect to `/ws` without query parameters, then send a single JSON text frame before `WS_HANDSHAKE_TIMEOUT`:

```json
{"type":"hello","protocol_version":1,"ticket":"<short-lived-ticket>"}
```

`protocol_version` is optional and defaults to `1`; if supplied it must be the integer `1`. Keeping the ticket out of the request URL prevents accidental credential exposure in reverse-proxy, load-balancer and browser access logs. During the `hello` read, the gateway temporarily applies a dedicated handshake read limit (`max(WS_MAX_MESSAGE_BYTES, TICKET_MAX_TOKEN_BYTES + 256)`) and immediately tightens it back to `WS_MAX_MESSAGE_BYTES` before entering the established read loop. Failed pre-auth handshakes use a short bounded close handshake (`<= 250ms` or the remaining handshake deadline) so silent peers cannot hold handshake slots.

2. **Query-string authentication (legacy / compatibility):** pass the ticket in `/ws?ticket=<token>`. Do not log URLs containing tickets. Enabled by default (`WS_ALLOW_QUERY_TICKET=true`) for backward compatibility; once all clients migrate to first-frame `hello` (verified via `ackrelay_ws_auth_total`), set `WS_ALLOW_QUERY_TICKET=false` (`websocket.allow_query_ticket: false`) to reject query-string tickets with HTTP `401 Unauthorized` before upgrade.

### Session messages

Server messages are JSON text frames:

```json
{"type":"ready","protocol_version":1,"session_id":"session-id"}
```

```json
{"type":"event","delivery_id":"delivery-id","ack_required":true,"event":{"id":"event-id","type":"demo.created","payload":{"message":"hello"}}}
```

After successful application processing, if `ack_required` is `true`, the client sends:

```json
{"type":"ack","delivery_id":"delivery-id","event_id":"event-id"}
```

- Protocol field names in both `hello` and `ack` are canonical and case-sensitive; duplicate top-level keys, case-variant aliases, invalid UTF-8 and trailing JSON are rejected. Unknown extension fields are ignored.
- Wait for `ready` before processing events; the same reservation/activation ordering as TCP applies.
- WebSocket heartbeat uses protocol-level ping/pong (handled automatically by browser WebSocket implementations).
- Reconnect with a fresh ticket; the browser example in [`examples/web-client`](../examples/web-client) intentionally does not auto-reconnect.
