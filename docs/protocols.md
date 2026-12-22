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
go get github.com/tomasmaciej/ackrelay@v0.3.0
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

func checkGateway(addr, initialToken, caFile string) error {
    token, err := client.NewDynamicToken(initialToken)
    if err != nil {
        return err
    }
    c, err := client.NewWithOptions(
        addr,
        client.WithTokenProvider(token.Token),
        client.WithRootCA(caFile),
        client.WithTimeout(5*time.Second),
    )
    if err != nil {
        return err
    }
    defer c.Close()

    // Rotate the token atomically during gateway SIGHUP overlap without reconnecting:
    // _ = token.Set(nextToken)

    res, err := c.Health(context.Background(), &pb.HealthRequest{})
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
- **Constructors:** `client.NewWithOptions(addr, opts...)` is the recommended entry point; `client.New(client.Config{...})` and `client.NewWithLimits(config, limits)` remain supported for backward compatibility. All constructors are lazy and do not prove connectivity; check an RPC result (and `HealthResponse.Ready` for readiness). Durable retry policy belongs to the backend.
- **Functional options:** `WithServiceToken`, `WithTokenProvider`, `WithTLSConfig`, `WithRootCA(caFile)`, `WithMTLS(certFile, keyFile, caFile)`, `WithInsecure` (development only), `WithMessageLimits`, `WithTimeout` (applied only when the caller context has no deadline, before custom interceptors supplied via `WithDialOptions`), and `WithDialOptions`. Conflicting options (such as combining `WithServiceToken` with `WithTokenProvider`, or mixing `WithInsecure`, `WithTLSConfig`, `WithRootCA`, and `WithMTLS`) are rejected at construction time. Any pre-existing outgoing `authorization` header in `ctx` metadata is replaced cleanly on a copy without mutating caller metadata.
- **Dynamic service-token rotation:** pass `TokenProvider func(context.Context) (string, error)` (via `WithTokenProvider` or `Config.TokenProvider`), `StaticToken`, or the lock-free `DynamicToken` (`NewDynamicToken`, `Set`, `Token`). Tokens are fetched per RPC via `credentials.PerRPCCredentials` without reconnecting the underlying HTTP/2 connection, matching gateway `SIGHUP` token overlap rotation. `ServiceToken` and `TokenProvider` cannot be combined.
- **Transport security:** verified TLS 1.3 using the system root pool is enabled by default. `WithRootCA` and `WithMTLS` read PEM files with a 1 MiB bound and strictly validate CA bundles. `InsecureSkipVerify` and TLS < 1.3 are rejected.
- **Message limits:** default call limits are 4 MiB in both directions (configurable in `[1, 16 MiB]` via `WithMessageLimits` or `NewWithLimits`). Match the SDK receive limit to gateway send and vice versa; individual RPC call options can override these defaults.
- **Presence pagination iterator:** `(*Client).PresenceAll(ctx, req, opts...)` returns an `iter.Seq2[*pb.SessionInfo, error]` that traverses all pages without mutating `req`, stops fetching on early `break` or context cancellation, and returns `client.ErrRepeatedPageToken` if the server repeats a cursor:

```go
for sess, err := range c.PresenceAll(ctx, &pb.PresenceRequest{
    Target: &pb.Target{UserId: "demo"},
}) {
    if err != nil {
        return err
    }
    _ = sess.GetSessionId()
}
```

## High-level native TCP client (`pkg/tcpclient`)

For Go services consuming native TCP events, use [`pkg/tcpclient`](../pkg/tcpclient), built directly on `pkg/protocol/tcp` with no additional external dependencies.

```go
import (
    "context"

    pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
    "github.com/tomasmaciej/ackrelay/pkg/tcpclient"
)

func runReceiver(ctx context.Context, addr, caFile string, fetchTicket tcpclient.TicketProvider) error {
    cl, err := tcpclient.New(
        addr,
        fetchTicket,
        tcpclient.WithRootCA(caFile),
        tcpclient.WithDefaultReconnect(),
    )
    if err != nil {
        return err
    }
    return cl.Run(ctx, func(ctx context.Context, sess *tcpclient.Session, d *pb.Delivery) error {
        // Perform durable or idempotent application processing before acknowledging.
        return sess.AckDelivery(ctx, d)
    })
}
```

- **Two entry points:**
  - `tcpclient.Dial(ctx, addr, ticket, opts...) (*Session, error)` establishes a single authenticated session, performs `ClientHello` → `Ready` within `HandshakeTimeout`, answers server `Ping` frames automatically, and exposes `SessionID()`, `Deliveries()`, `Ack(ctx, deliveryID, eventID)`, `AckDelivery(ctx, delivery)`, `Close(ctx)`, `Done()`, and `Err()`.
  - `tcpclient.New(addr, ticketProvider, opts...)` + `(*Client).Run(ctx, handler)` drives a callback loop with optional automatic reconnection (`WithReconnect(BackoffConfig)` / `WithDefaultReconnect()`), minting a fresh single-use ticket through `TicketProvider` on every attempt. Returning an error wrapping `ErrClosed` from `handler` (such as `AckDelivery` failing when the connection drops mid-handler) is treated as a session disconnect and triggers reconnection when enabled; returning any other non-nil error stops `Run` cleanly without reconnecting.
- **Concurrency and lifecycle safety:** all outbound writes (`Pong` and `Ack`) are serialized on an internal writer goroutine, prioritizing `Pong` keepalive responses over queued ACKs. `Deliveries()` is bounded (`WithDeliveryBuffer`, default 64) to apply TCP backpressure. `Close(ctx)` is idempotent, drains already-queued writes within `ctx`, closes the socket, and joins internal goroutines.
- **Security and defaults:** verified TLS 1.3 is required by default (`WithRootCA`, `WithTLSConfig`, or explicit `WithInsecure()` for local development only). Defaults include 5s dial/handshake/write/close timeouts, 60s per-frame read timeout (`WithReadTimeout`, detecting silent peers), 128 KiB max frame size (`WithMaxFrameBytes`), and 256 max pending outbound writes (`WithMaxPendingWrites`).
- **Reconnect backoff & hooks:** `BackoffConfig` (`DefaultBackoffConfig()`: 250ms initial, 30s max, 2x multiplier, 25% jitter, 30s `ResetAfter`, unlimited retries) resets consecutive failure counts only after a session stays connected for at least `ResetAfter` (defaulting to `Max`), supports `MaxRetries` (returning `ErrMaxRetriesExceeded`), and provides lifecycle callbacks `WithOnConnect`, `WithOnDisconnect`, and `WithOnReconnectError`. Sentinel errors (`ErrClosed`, `ErrInvalidAck`, `ErrWriteQueueFull`, `ErrMaxRetriesExceeded`) can be checked with `errors.Is`.
- See [`examples/native-client`](../examples/native-client) for a complete runnable CLI receiver using `pkg/tcpclient`.

## Native TCP protocol (`pkg/protocol/tcp`)

The public [`pkg/protocol/tcp`](../pkg/protocol/tcp) package provides the low-level framing and Protobuf codec used by both the gateway and `pkg/tcpclient` (useful when building custom transports or non-standard client loops).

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

This is a low-level framing fragment, not a complete connection lifecycle. Most Go callers should prefer [`pkg/tcpclient`](../pkg/tcpclient) above.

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
