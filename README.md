# AckRelay

Lightweight, self-hosted real-time event delivery gateway written in Go.

**Your backend owns the data. AckRelay owns the connections.**

AckRelay routes events published by a backend over gRPC to connected WebSocket and native TCP clients. It provides application-level acknowledgements, presence and administrative disconnects without requiring a database or external message broker.

## Architecture

```mermaid
flowchart TD
    B[Backend / durable outbox] -->|gRPC / Protobuf| G
    subgraph G[AckRelay]
        D[Dispatch] --> R[Session registry]
        D --> A[ACK tracker]
        R --> W[WebSocket transport]
        R --> T[TCP transport]
    end
    W -->|WSS / JSON| C[Browser or WebSocket client]
    T -->|TLS / Protobuf| N[Native client]
    C -. ACK .-> W
    N -. ACK .-> T
```

- Route to a user, a specific device or a session.
- Authenticate backend RPCs with a service token and client connections with short-lived HMAC-signed tickets.
- Bound connections, handshakes, outbound queues, publication fan-out and pending acknowledgements.
- Keep connection and replay state in memory; expose health, readiness and metrics on a private administration listener.
- Use verified TLS 1.3 for production listeners and Go clients.

AckRelay is not a durable queue, an identity provider, or a replacement for backend authorization. A publication reaches only sessions connected to the receiving gateway instance. There is no shared session registry or replay cache between instances.

## Delivery semantics

| Policy | Meaning |
| --- | --- |
| `BEST_EFFORT` | Attempt to enqueue without waiting for ACKs. `QUEUED`, `OFFLINE` and `REJECTED` satisfy this policy; inspect per-target outcomes to distinguish them. |
| `REQUIRE_ACK` | At least one eligible session must acknowledge the event for every target. `OFFLINE`, `REJECTED`, `ACK_TIMEOUT` and `DISCONNECTED` do not satisfy this policy. |

A successful RPC is not necessarily a successful delivery. Check `policy_satisfied` and the individual recipient results. `QUEUED` means accepted into an outbound queue, not transmitted or processed. An ACK is an application-level confirmation, not evidence that a person read a notification. In BEST_EFFORT, OFFLINE and REJECTED also satisfy the policy: inspect `queued_connections` to determine if any enqueue happened. ACK admission is serialized with logical session close; no ACK is accepted after that close, while a previously accepted ACK is not revoked. Asynchronous tracker disconnect observation can still race an ACK timeout.

Overlapping targets share one enqueue per session, while their policies are evaluated independently. A user-wide target does not require every connected device to acknowledge.

For durable delivery, persist the event in a backend-owned transactional outbox, publish with `REQUIRE_ACK` and mark completion only when the policy is satisfied. Retry with backoff and the same `EventID` on an RPC error or an unsatisfied policy. Clients should deduplicate business effects by `EventID` and acknowledge the current `DeliveryID` after successful or already-completed processing. In `REQUIRE_ACK`, each eligible session receives its own unpredictable receipt in `DeliveryID`; it is valid only for that session and the current attempt. Never reuse another session’s receipt. `BEST_EFFORT` does not require ACKs. Cancellation cannot undo already queued events; duplicates are possible. Exactly-once delivery is not guaranteed.

## Quickstart

Run from the repository root. Use Go 1.27.4 for the qualified development build, or a compatible supported patch release. The `go` directive in `go.mod` defines the minimum toolchain; it is not a production security guarantee. The examples below require Bash, OpenSSL and, for the browser demo, Python 3.

Generated Go bindings in `api/gen` and `go.sum` are required for normal builds. You do not need Protocol Buffers compiler tools for a normal build with these files present.

### Development prerequisites

Install Go using the [official installation instructions](https://go.dev/doc/install). For regenerating bindings, install `protoc`. The following are examples of package-manager commands for development tools:

| Platform | Command |
| --- | --- |
| Debian / Ubuntu | `sudo apt install protobuf-compiler openssl python3 curl` |
| Fedora / RHEL-compatible distributions (where available) | `sudo dnf install protobuf-compiler openssl python3 curl` |
| Arch Linux | `sudo pacman -S protobuf openssl python curl` |
| openSUSE | `sudo zypper install protobuf-devel openssl python3 curl` |
| macOS (Homebrew) | `brew install protobuf openssl python` |
| Windows | Install Go, then use WSL with the appropriate Linux instructions for the Bash-based workflow. |

Alternatively, obtain `protoc` from the [official Protocol Buffers installation guide](https://protobuf.dev/installation/). Ensure Bash and the required commands are available on `PATH`. Python 3 is only needed for the browser demo. Docker and Docker Compose are optional for native development.

When bindings need to be generated or regenerated, run:

```bash
bash scripts/generate-proto.sh
go mod tidy
```

Commit generated bindings and `go.sum` before using CI. The Go application is not tied to Fedora; native builds and the local Docker Compose workflow have different platform requirements. The commands below use Bash (on Windows, use WSL or adapt the commands to your shell).

```sh
go mod download
go build -mod=readonly -o ackrelay ./cmd/ackrelay
```

Use `.env.example` as the environment reference. Create a private development environment file with independent random secrets (this replaces an existing `.env`; do not run it against production credentials):

```sh
umask 077
token=$(openssl rand -hex 32)
key=$(openssl rand -base64 32)
{
    printf 'ACKRELAY_CONFIG=configs/ackrelay.dev.json\n'
    printf 'GRPC_SERVICE_TOKEN=%s\n' "$token"
    printf 'TICKET_ACTIVE_KEY=primary\n'
    printf 'TICKET_KEYS=primary:%s\n' "$key"
} > .env
chmod 600 .env
unset token key
set -a; source .env; set +a
./ackrelay -config configs/ackrelay.dev.json
```

The development configuration enables plaintext gRPC, WebSocket and TCP on loopback only. Never expose it to untrusted networks.

### WebSocket demo

Start the static server in a separate terminal, from the repository root:

```sh
python3 -m http.server 3000 --bind 127.0.0.1 --directory examples/web-client
```

Open <http://127.0.0.1:3000>, then mint a fresh ticket in another terminal:

```sh
set -a; source .env; set +a
go run ./examples/go-backend -insecure -user demo mint-ws
```

Use the endpoint `ws://127.0.0.1:8080/ws`, paste the ticket and connect before it expires (default TTL: 30 seconds). Wait for `Ready`.

In another terminal:

```sh
set -a; source .env; set +a
go run ./examples/go-backend -insecure -user demo publish
```

The browser displays the event and sends an ACK. The backend prints the policy result and recipient outcomes. An unsatisfied policy produces a nonzero exit status.

### Native TCP demo

```sh
set -a; source .env; set +a
ACKRELAY_TICKET="$(go run ./examples/go-backend -insecure -user demo mint-tcp)" \
    go run ./examples/native-client -insecure
```

Wait for `ready`, then publish from another terminal as above. If compilation takes too long for the ticket TTL, build the native example first and execute its binary with a freshly minted ticket. The native client validates the handshake, replies to protocol pings and sends ACKs after displaying events. Its demonstration read timeout is 60 seconds; adjust it if using a longer server heartbeat interval. Mint a new ticket for every connection. Tickets are bound to their issuing gateway process, so a restart or different instance invalidates them even if signing keys are unchanged. For production use verified TLS; the TCP example supports `-addr`, `-ca` and `-max-frame-bytes`. Both Go examples default to TLS rather than plaintext.

### Administration

```sh
curl -f http://127.0.0.1:9090/healthz
curl -f http://127.0.0.1:9090/readyz
curl -f http://127.0.0.1:9090/metrics
```

The administration listener is restricted to a loopback IP. Metrics are available when enabled. Readiness is cleared during shutdown. New publications, MintTicket and Disconnect are rejected by the application during drain; already-admitted work may complete. Pending sessions are cancelled while committed sessions may still acknowledge in-flight publications. Presence and Health are read-only while their RPCs can still reach the service; gRPC graceful stop can reject new streams.

## Configuration

| Source | Priority |
| --- | --- |
| Built-in defaults | Lowest |
| Optional JSON file | Overrides defaults |
| Environment variables | Override file values |

Use `./ackrelay -config /path/to/config.json` or set `ACKRELAY_CONFIG`. An explicit `-config` takes precedence over that variable. If no file is selected, configuration comes from defaults and the environment. AckRelay does not parse `.env` files itself.

- [`configs/ackrelay.dev.json`](configs/ackrelay.dev.json): local, plaintext loopback example.
- [`configs/ackrelay.example.json`](configs/ackrelay.example.json): full configuration reference; supply real TLS certificates, secrets, addresses and allowed origins before use.

The JSON parser rejects unknown and duplicate fields, incorrect types and files larger than 1 MiB. Durations use Go duration strings such as `5s` or `40s`. Relative paths, including TLS certificate paths, resolve from the process working directory.

| JSON section / field | Environment prefix or variable | Purpose |
| --- | --- | --- |
| `grpc` | `GRPC_` | Backend listener, TLS, token and RPC message limits |
| `http` | `HTTP_` | WebSocket HTTP listener, TLS and HTTP limits |
| `websocket` | `WS_` | Enable WebSocket, origins, ACK message and session limits |
| `tcp` | `TCP_` | Enable native transport, TLS, frame and session limits |
| `ticket` | `TICKET_` | Signing keys, TTL, replay limits |
| `ack` | `ACK_` | Pending ACK tracking limits |
| `registry` | `REGISTRY_` | Connection capacity and presence pagination |
| `publish` | `PUBLISH_` | Event, fan-out and concurrency limits |
| `ingress` | `INGRESS_` | Shared raw byte, ACK and control frame rates and bursts |
| `egress_budget_bytes` | `EGRESS_BUDGET_BYTES` | Total egress reservation limit |
| `egress_ring_budget_bytes` | `EGRESS_RING_BUDGET_BYTES` | Independent queue storage pool (defaults to half of total) |
| `admin_addr` | `ADMIN_ADDR` | Loopback administration address |
| `metrics_enabled` | `METRICS_ENABLED` | Metrics endpoint |
| `shutdown_timeout` | `SHUTDOWN_TIMEOUT` | Cooperative shutdown budget |
| `log_level` | `LOG_LEVEL` | Structured logging level |

Important defaults include a 30-second ticket TTL, 5-second default publication ACK timeout (30-second maximum), 128 KiB native TCP frame payload limit, 4 KiB incoming WebSocket message limit, and 40-second shutdown budget.

| Resource | Environment setting | Default |
| --- | --- | --- |
| Total egress reservations | `EGRESS_BUDGET_BYTES` | 256 MiB |
| Queue storage pool | `EGRESS_RING_BUDGET_BYTES` | 128 MiB (half of total unless configured) |
| Outbound WebSocket message | `WS_MAX_OUTBOUND_MESSAGE_BYTES` | 512 KiB |
| Raw gRPC sockets | `GRPC_MAX_CONNECTIONS` | 8 |
| Concurrent authenticated RPCs, including decoding | `GRPC_MAX_CONCURRENT_RPCS` | 256 |
| Concurrent streams per gRPC connection | `GRPC_MAX_CONCURRENT_STREAMS` | 128 |
| Inbound raw bytes per client socket | `WS_MAX_INBOUND_BYTES_PER_SECOND`, `TCP_MAX_INBOUND_BYTES_PER_SECOND` | 1 MiB/s each |
| Inbound raw byte burst | `WS_INBOUND_BYTE_BURST`, `TCP_INBOUND_BYTE_BURST` | 2 MiB each |

Queue storage is reserved from an independent ring pool when a session is created, including pending replacements. The rest of the total budget is reserved for deliveries. Idle queues cannot consume the delivery pool. Ring exhaustion may reject new sessions before the connection count limit; size the ring pool for the desired number of sessions plus pending replacements. Each queued delivery reserves a conservative logical charge for retained data and serialization work (including while its writer is in flight). Fan-out shares a frozen payload; transport encoding can still allocate. The budget counts work per recipient, not unique payload bytes. It is not a process RSS limit and does not include every allocation, TLS buffer or kernel buffer. Global capacity exhaustion rejects new enqueue attempts without closing healthy sessions; local queue exhaustion closes a slow consumer. Partial fan-out is possible: inspect recipient counts and policy results, and retry durable work from the backend. A large fan-out may reach the byte budget well before the connection limit.

### Admission and ingress limits

| Resource | Environment setting | Default |
| --- | --- | --- |
| Per-source socket limits enabled | `GRPC_SOURCE_LIMITS_ENABLED`, `WS_SOURCE_LIMITS_ENABLED`, `TCP_SOURCE_LIMITS_ENABLED` | `true` |
| Sockets per direct IP | `{GRPC,WS,TCP}_MAX_CONNECTIONS_PER_IP` | 4 / 256 / 256 |
| Pending pre-session sockets per direct IP | `{WS,TCP}_MAX_PENDING_PER_IP` | 16 each |
| New socket attempts per source | `{GRPC,WS,TCP}_MAX_ACCEPTS_PER_IP_PER_SECOND` | 32/s each |
| New socket burst per source | `{GRPC,WS,TCP}_ACCEPT_BURST_PER_IP` | 64 each |
| Tracked sources per listener | `{GRPC,WS,TCP}_MAX_TRACKED_SOURCES` | 1,024 / 16,384 / 16,384 |
| RPC method limits | `GRPC_MAX_PUBLISH_RPCS`, `GRPC_MAX_MINT_TICKET_RPCS`, `GRPC_MAX_PRESENCE_RPCS`, `GRPC_MAX_DISCONNECT_RPCS`, `GRPC_MAX_HEALTH_RPCS` | 192 / 32 / 16 / 8 / 8 |
| RPC duration | `GRPC_RPC_MAX_DURATION` | 60s |
| Idle gRPC connection timeout | `GRPC_CONNECTION_IDLE_TIMEOUT` | 2m |
| Maximum gRPC connection age | `GRPC_CONNECTION_MAX_AGE` | 0s (disabled) |
| gRPC connection age grace | `GRPC_CONNECTION_AGE_GRACE` | 1m |
| Server gRPC keepalive interval | `GRPC_KEEPALIVE_INTERVAL` | 2m |
| Server gRPC keepalive timeout | `GRPC_KEEPALIVE_TIMEOUT` | 20s |
| Established native inbound frame | `TCP_MAX_INBOUND_FRAME_BYTES` | 4 KiB |
| Per-connection control frame rate / burst | `{WS,TCP}_MAX_CONTROL_FRAMES_PER_SECOND`, `{WS,TCP}_CONTROL_FRAME_BURST` | 32/s / 64 |
| Direct source share of each client ingress class | `INGRESS_SOURCE_SHARE_PERCENT` | 25% |
| Shared raw client byte rate / burst | `INGRESS_MAX_BYTES_PER_SECOND`, `INGRESS_BYTE_BURST` | 64 MiB/s / 128 MiB |
| Shared ACK rate / burst | `INGRESS_MAX_ACKS_PER_SECOND`, `INGRESS_ACK_BURST` | 100,000/s / 100,000 |
| Shared control frame rate / burst | `INGRESS_MAX_CONTROL_FRAMES_PER_SECOND`, `INGRESS_CONTROL_FRAME_BURST` | 10,000/s / 20,000 |

Brace notation denotes separate environment keys, not a literal key. All settings also have JSON equivalents in `configs/ackrelay.example.json`.

Client socket admission precedes TLS and HTTP parsing. The raw pending cap uses each transport's `max_handshakes`; a slot is held until Ready is written and the session activated, or the socket closes. Failed HTTP upgrades do not retain HTTP keep-alive connections. The listener limits admitted sockets, not the kernel's accept backlog. Per-source limits use the direct TCP peer IP (IPv4-mapped addresses are normalized), never forwarding headers. Idle source entries expire after the retention interval and quota refill. At capacity, idle entries can be reclaimed before the retention interval only if their connection and traffic buckets have fully refilled. Reclaim and periodic pruning use independent bounded scan cursors, each examining at most 32 entries per scan. A single admission may fail even when an eligible entry exists beyond the scan window; later attempts continue the scan. Active or depleted sources cannot be evicted to reset their quotas. Behind NAT or a trusted proxy, tune the source limits for shared addresses or disable them only when equivalent upstream protection exists.

The gRPC transport tap authenticates and reserves global and method admission before body decoding; rejected streams receive an RPC status. Reservations cover decoding, mapping, execution and response processing. An authenticated RPC has a bounded server-side context; choose a duration greater than the maximum publication ACK timeout. At least two global RPC slots are required. The administrative reserve is max(1, global/16), with a minimum of two when global is at least three. Non-admin methods collectively cannot use that reserve. With two slots, Health and Disconnect share one administrative slot; otherwise they have independent caps within the reserve. This does not reserve raw sockets or HTTP/2 streams. Idle connection expiry and server keepalive help reclaim unused connections; optional maximum connection age is disabled by default. These policies do not guarantee administrative access during transport saturation. Keep gRPC private.

The two client transports share raw-byte, ACK and control-frame budgets. One eighth of the byte rate and burst (at least one unit) is reserved for pre-authentication traffic and the remainder for established sockets; the pools cannot borrow from each other. When source limits are enabled on both listeners, a direct IP shares its ingress quota across WebSocket and TCP. Socket and connection-attempt limits remain per listener. Shares are ceilings, not guarantees. A raw read is limited to at most 4 KiB (or less for smaller bursts) before it is charged. Global raw-byte exhaustion paces the read without a separate 100 ms cutoff or idle-socket reservation; caller deadlines and socket closure still terminate waiting. Per-source exhaustion can close the offending socket if the source cannot refill within 100 ms; local per-socket byte violations also close it. ACK pacing remains bounded to 100 ms, and shared/source ACK exhaustion discards the ACK rather than closing an otherwise healthy session. Backend retry may be necessary. Matching native PONGs and received WebSocket PONGs remain subject to local control and raw-byte limits, but do not compete for the unsolicited control-frame budget. Unsolicited WebSocket PING responses may be suppressed when shared capacity is exhausted. This does not guarantee fairness or heartbeat survival under aggregate saturation. Established TCP uses a smaller inbound frame cap; ClientHello has a separate bound. Protect public ingress at the network layer and qualify mixed traffic under the intended load.

Configuration validation bounds shutdown to 1s–10m, HTTP header timeout to 100ms–1m, HTTP idle timeout to 1s–10m, ACK maximum timeout to 10m, and enabled transport handshake/write timeouts to 100ms–1m. Heartbeat interval must be 100ms–24h; heartbeat timeout must cover two write budgets and cannot exceed 2m. These are safety bounds, not SLO recommendations.

Provide `GRPC_SERVICE_TOKEN` (32–1024 printable ASCII characters without whitespace), `TICKET_ACTIVE_KEY` and `TICKET_KEYS` (comma-separated `id:standard-base64` entries, at least 32 decoded bytes per key). Use independent random secrets. The JSON equivalents are `grpc.service_token`, `ticket.active_key` and `ticket.keys` (an object mapping key IDs to base64 secrets). Do not commit populated configuration or environment files.

## Go backend SDK

The Go module is `github.com/tomasmaciej/ackrelay`. Once a public release is available, use `go get github.com/tomasmaciej/ackrelay@v0.1.0` to install the SDK at the first release tag (or select a newer release explicitly).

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

`pkg/client` exposes the generated `Publish`, `MintTicket`, `Presence`, `Disconnect` and `Health` RPCs. It adds authentication and defaults to verified TLS 1.3 using the system trust store. Supply a custom `tls.Config` for a private CA; `InsecureSkipVerify` is rejected. `Insecure: true` opts into plaintext for trusted development environments. `New` is lazy and does not prove connectivity; check an RPC result (and `HealthResponse.Ready` for readiness). Durable retry policy belongs to the backend. `client.NewWithLimits(config, client.MessageLimits{MaxRecvBytes: 8 << 20, MaxSendBytes: 4 << 20})` sets bounded default call limits (1 byte–16 MiB each). `New` defaults to 4 MiB in both directions. Match the SDK receive limit to gateway send and vice versa; individual RPC call options can override these defaults.

## Native TCP protocol

The public [`pkg/protocol/tcp`](pkg/protocol/tcp) package provides the same framing and Protobuf codec used by the gateway. Other Go applications do not need to implement them independently.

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

This is a fragment of a client, not a complete connection lifecycle. See [`examples/native-client`](examples/native-client) for TLS, deadlines, handshake, heartbeat and ACK handling.

The wire format is a four-byte unsigned big-endian length followed by exactly that many Protobuf payload bytes. Empty frames are invalid; the limit excludes the header. The first client message is `ClientHello` (protocol version 1 and ticket); the first server message is `ServerFrame` containing `Ready`. Subsequent server frames contain `Delivery` or `Ping`; clients send `ClientFrame` containing `Ack` or `Pong`. Echo the ping nonce in the pong and include both delivery and event IDs in an ACK. The session identity is bound to the connection. A session is reserved and made routable to its bounded queue before the server writes `Ready`; the writer starts only after successful Ready and commit. Until commit, the previous device session remains routable, so overlapping targets may reach both sessions. Presence includes prepared sessions. Failure rolls back the prepared session and its queue without replacing the previous device session. Ready is not a guarantee against concurrent disconnect, shutdown or queue exhaustion. Administrative Disconnect includes matching pending reservations at its linearization point; it does not revoke unused tickets or permanently ban future connections.

`ReadFrame` and `WriteFrame` support raw payloads; `ReadMessage` and `WriteMessage` handle Protobuf. The caller owns TLS, deadlines, application-level validation, heartbeat and reconnection. Serialize writes when the writer cannot guarantee complete-frame writes. Discard the stream after malformed or incomplete reads and I/O write failures. Public errors can be checked with `errors.Is`. The current default frame limit is `tcp.DefaultMaxFrameBytes`; align it with the configured server limit.

The language-independent contract is [`api/proto/notification/v1/gateway.proto`](api/proto/notification/v1/gateway.proto). Go bindings are under `api/gen/notification/v1`.

## WebSocket protocol

Connect to `/ws` using `ws://` for explicit local development or `wss://` for production. Pass a short-lived ticket in the `ticket` query parameter; configure the allowed browser Origin hosts explicitly. Do not log the URL containing the ticket.

Server messages are JSON text frames:

```json
{"type":"ready","protocol_version":1,"session_id":"session-id"}
```

```json
{"type":"event","delivery_id":"delivery-id","ack_required":true,"event":{"id":"event-id","type":"demo.created","payload":{"message":"hello"}}}
```

After successful processing, if `ack_required` is true, the client sends:

```json
{"type":"ack","delivery_id":"delivery-id","event_id":"event-id"}
```

ACK field names are canonical and case-sensitive; duplicate top-level keys, invalid UTF-8 and trailing JSON are rejected. Unknown extension fields are ignored. Wait for `ready` before processing events; the same reservation/activation ordering as TCP applies. WebSocket heartbeat uses protocol-level ping/pong (handled by browser WebSocket implementations). Reconnect with a fresh ticket; the browser example intentionally does not auto-reconnect. See [`examples/web-client`](examples/web-client).

## Examples

| Directory | Purpose |
| --- | --- |
| `examples/go-backend` | Mint tickets and publish through the Go gRPC SDK |
| `examples/native-client` | Reference TCP client using the public protocol package |
| `examples/web-client` | Dependency-free browser receiver |
| `examples/transactional-outbox` | Durable backend delivery decision, not a database or retry worker |

The receivers demonstrate processing by displaying events. Replace that logic with your application processing before acknowledging. Never expose service tokens or signing keys to end clients. The examples deliberately display payloads and print minted tickets for demonstration; do not copy this logging into production. The native sample processes events inline with heartbeat handling. A production receiver should separate control frames from long-running business work using a bounded worker queue, serialize writes, and reconnect with backoff and fresh tickets.

## Docker (local development with Linux host networking)

Create `.env` as described above, then run:

```sh
docker compose config --quiet
docker compose up --build
```

Check the administration endpoints shown above from another terminal. Stop and remove the container with `docker compose down` after use.

The Compose example uses Linux host networking to preserve loopback-only listeners, including administration. It mounts the development JSON file read-only, injects only the required secret settings, drops Linux capabilities and uses a non-root image user. The `Z` mount option supports SELinux environments such as Fedora; it relabels the mounted file for private container use. Host networking is not a portable default for all Docker environments and provides less network isolation than a bridge. The supplied Compose file targets Linux Docker Engine. On macOS or Windows, use the native Quickstart (or a suitable Linux environment); a bridge-network deployment needs a separate listener and port-publishing configuration. Do not simply publish ports for listeners bound to container loopback. Do not use this plaintext setup in production.

For a standalone build, `docker build -t ackrelay:local .` expects committed `go.sum` and generated bindings. It does not regenerate Protobuf or run `go mod tidy`. The Dockerfile defaults to Go 1.27.4 and disables automatic toolchain switching in the build stage. Compose inherits that default; override it explicitly with `docker compose build --build-arg GO_VERSION=<version>` followed by `docker compose up`, or use `docker build --build-arg GO_VERSION=<version> ...`. Use a compatible, supported patch release and rebuild with refreshed base images for production. Mount a private configuration and readable certificate/key files at runtime, grant the non-root UID appropriate access, and use verified TLS. Keep backend and admin endpoints restricted. Set the orchestrator's termination grace period longer than `shutdown_timeout`; the local Compose example uses 45 seconds for the default 40-second budget. The shutdown budget starts before stopping admission, and readiness is cleared during shutdown. The gateway drains publications and force-closes raw sockets near the deadline; process termination is still cooperative, not a hard real-time guarantee. A second SIGINT or SIGTERM after signal handling has been restored uses the default process termination behavior.

## Admission observability

The admin metrics include raw admitted and pending sockets, pre-session closures, source table occupancy, admission rejections, handshake outcomes, RPC active/limit/accepted/rejected/completed counts by method, and per-connection/global ingress rejection counts. Queue gauges distinguish logical queued bytes, messages and in-flight deliveries from conservative egress reservations. Separate ring/delivery pool gauges and the administrative RPC reserve are exposed. Ingress rejections distinguish local, direct-source and global reasons; `bytes` is established raw traffic and `preauth_bytes` is pre-authentication raw traffic. `ackrelay_ingress_paced_reads_total` counts raw reads that wait for capacity, not dropped frames. `ackrelay_registry_connections_by_phase` separates reserved, prepared and committed entries. Session close reasons include `capacity`. `ackrelay_rpc_completed_total` describes server-side completion, not receipt by the peer. The tracker exports bounded rejection reasons, unique eligible ACK observations (including provisional ones), and duplicates. Once a receipt is removed, an unknown and a late receipt are indistinguishable; no additional receipt history is retained. Write and heartbeat duration histograms and timeout/error counters are per transport; `publish_partial_errors_total` records failed publications with at least one successful enqueue. Shutdown duration is emitted in the final structured lifecycle log. Metric labels never contain credentials or peer/session/user/event IDs. Gauges sampled from independent atomics are not a transactional snapshot.

## Performance

Local pre-release tests (AMD Ryzen 5 5500U, Fedora x86-64, Docker, generator on the same host, mixed TCP/WebSocket clients):

| Scenario | Observed result |
| --- | ---: |
| REQUIRE_ACK, fan-out 1 | 5,000 publications/s (including TLS 1.3) |
| BEST_EFFORT, fan-out 1 | ~10,000 publications/s |
| REQUIRE_ACK, fan-out 100 | 25,000 deliveries/s (5.375 ms RPC p99) |
| REQUIRE_ACK, raised ACK budget, fan-out 100 | ~30,000 deliveries/s |
| Fan-out / concurrent sessions | 1,000 recipients / 10,000 sessions |
| 64 KiB payload, REQUIRE_ACK | 500 publications/s |
| One-hour soak, REQUIRE_ACK | ~1,000 publications/s |

Throughput scenarios generally used 100 clients, 128-byte payloads and 120-second windows; large-session and fan-out tests used raised connection limits. Approximate rates denote scenarios with skipped generator slots; all started publications in these rows met their expected outcomes. BEST_EFFORT receipt counts are observations, not delivery guarantees. The private test suite measured the pre-release implementation before module-path migration. These are local results, not production capacity guarantees; qualify your own workload and network conditions.

## Development

```sh
go vet ./...
go test -race -count=1 ./...
go test -race -v -run='^TestGateway' ./internal/app
go test ./pkg/protocol/tcp -run='^$' -bench=. -benchmem
```

Admission regression tests also live in `internal/delivery/{connection,grpc,tcp,websocket}`. Integration tests live in `internal/app/gateway_integration_test.go`; the gateway uses actual network listeners and the tests cover WebSocket, native TCP, mixed transports, verified TLS, ACK timeouts, presence and graceful shutdown. See [CONTRIBUTING.md](CONTRIBUTING.md) for regeneration and CI checks.

See [SECURITY.md](SECURITY.md) for deployment constraints and vulnerability reporting. Local test results do not replace production capacity testing or independent security review.

## License

AckRelay is licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for details. Third-party license and attribution information is available in [THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES).
