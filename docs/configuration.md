# Configuration & Live Reload

AckRelay loads configuration from built-in defaults, an optional JSON file, and environment variables.

| Source | Priority |
| --- | --- |
| Built-in defaults | Lowest |
| Optional JSON file | Overrides defaults |
| Environment variables | Override file values |

Use `./ackrelay -config /path/to/config.json` or set `ACKRELAY_CONFIG`. An explicit `-config` takes precedence over `ACKRELAY_CONFIG`. If no file is selected, configuration comes from defaults and the environment. AckRelay does not parse `.env` files itself.

- [`configs/ackrelay.dev.json`](../configs/ackrelay.dev.json): local, plaintext loopback example.
- [`configs/ackrelay.example.json`](../configs/ackrelay.example.json): full configuration reference; supply real TLS certificates, secrets, addresses and allowed origins before use.

The JSON parser rejects unknown and duplicate fields, incorrect types, invalid UTF-8 and files larger than 1 MiB. Durations use Go duration strings such as `5s` or `40s`. Relative paths, including TLS certificate and secret file paths, resolve from the process working directory.

## CLI flags

| Flag | Purpose |
| --- | --- |
| `-config <path>` | Path to optional JSON configuration file (defaults to `ACKRELAY_CONFIG`). |
| `-check-config` | Validate configuration, secret files, TLS certificates/keys and client CA bundles without binding network listeners; exits `0` on success, `1` on validation failure. |
| `-version` | Print build version metadata (injected `-ldflags` or Go build info) and exit `0`. Cannot be combined with `-check-config`. |

## Sections overview

| JSON section / field | Environment prefix or variable | Purpose |
| --- | --- | --- |
| `grpc` | `GRPC_` | Backend listener, TLS, optional mTLS client CA, service tokens and RPC limits |
| `http` | `HTTP_` | WebSocket HTTP listener, TLS and HTTP header/idle limits |
| `websocket` | `WS_` | Enable WebSocket, `allow_query_ticket`, origins, message and session limits |
| `tcp` | `TCP_` | Enable native transport, TLS, frame and session limits |
| `ticket` | `TICKET_` | Signing keys or `keys_file`, TTL, replay and revocation cache limits |
| `ack` | `ACK_` | Pending ACK tracking limits |
| `registry` | `REGISTRY_` | Connection capacity and presence pagination |
| `publish` | `PUBLISH_` | Event, identifier, fan-out and concurrency limits |
| `ingress` | `INGRESS_` | Shared raw byte, ACK and control frame rates and bursts |
| `egress_budget_bytes` | `EGRESS_BUDGET_BYTES` | Total egress reservation limit |
| `egress_ring_budget_bytes` | `EGRESS_RING_BUDGET_BYTES` | Independent queue storage pool (defaults to half of total) |
| `admin_addr` | `ADMIN_ADDR` | Loopback administration address |
| `metrics_enabled` | `METRICS_ENABLED` | Prometheus metrics endpoint |
| `shutdown_timeout` | `SHUTDOWN_TIMEOUT` | Cooperative shutdown budget |
| `log_level` | `LOG_LEVEL` | Structured logging level (`debug`, `info`, `warn`, `error`) |

## Secrets and authentication

Use independent random secrets and do not commit populated configuration or environment files.

### gRPC service tokens

Each token must be 32–1024 printable ASCII characters without whitespace. Up to 4 distinct tokens can be active simultaneously to support overlap during rotation.

| Source | JSON field | Environment variable | Format |
| --- | --- | --- | --- |
| Single token | `grpc.service_token` | `GRPC_SERVICE_TOKEN` | Single secret string |
| Multiple tokens | `grpc.service_tokens` | `GRPC_SERVICE_TOKENS` | JSON array of strings; **whitespace-separated** in env (commas are valid token characters) |
| Secret file | `grpc.service_token_file` | `GRPC_SERVICE_TOKEN_FILE` | UTF-8 text file (<= 64 KiB), 1–4 tokens, one per non-empty line |

Setting any `GRPC_SERVICE_TOKEN*` environment variable replaces the entire JSON token group (values are never merged across layers). Within the active layer, specify at most one of single token, token list, or token file.

### Ticket signing keys

Each key must be at least 32 decoded bytes (up to 1024 bytes) with a valid key ID (`[A-Za-z0-9_-]`, 1–64 bytes).

| Source | JSON field | Environment variable | Format |
| --- | --- | --- | --- |
| Inline keys | `ticket.active_key`, `ticket.keys` | `TICKET_ACTIVE_KEY`, `TICKET_KEYS` | JSON object mapping key ID to standard base64; env uses comma-separated `id:standard-base64` |
| Secret file | `ticket.keys_file` | `TICKET_KEYS_FILE` | Atomic JSON file (<= 64 KiB): `{"active_key":"k1","keys":{"k1":"<base64>"}}` |

Setting `TICKET_KEYS` or `TICKET_KEYS_FILE` in the environment overrides the JSON ticket key group (including any JSON `ticket.active_key`). Within the active layer, `TICKET_KEYS_FILE` / `ticket.keys_file` cannot be combined with inline keys or `TICKET_ACTIVE_KEY` / `ticket.active_key` (and `TICKET_ACTIVE_KEY` cannot be combined with JSON `ticket.keys_file`).

### gRPC mutual TLS (mTLS)

Set `grpc.tls_client_ca_file` or `GRPC_TLS_CLIENT_CA_FILE` to enable TLS 1.3 client certificate verification (`RequireAndVerifyClientCert`) on the private gRPC listener.

- mTLS is supported only on the gRPC endpoint and cannot be combined with `GRPC_INSECURE=true`.
- mTLS complements rather than replaces `GRPC_SERVICE_TOKEN`; authenticated backends must present both a trusted client certificate and a valid service token.
- The CA bundle (<= 1 MiB) is parsed strictly: empty bundles, non-certificate PEM blocks, corrupted certificates and truncated trailing PEM data are all rejected. Multi-certificate bundles are supported for CA overlap during rotation.
- TLS session tickets are disabled on the dynamic gRPC TLS config so TLS 1.3 resumption cannot bypass a rotated client CA pool.
- Client CA updates apply to new TLS handshakes. Because `GRPC_CONNECTION_MAX_AGE` defaults to `0s` (disabled), configure a bounded `GRPC_CONNECTION_MAX_AGE` (for example `30m` or `1h`, with `GRPC_CONNECTION_AGE_GRACE` >= `GRPC_RPC_MAX_DURATION`) if your deployment relies on live CA retirement expiring existing HTTP/2 connections.

## Zero-downtime reload (`SIGHUP`)

On Unix systems, sending `SIGHUP` triggers a live, two-phase atomic reload without dropping established WebSocket, TCP or gRPC connections:

1. **Reloaded live:**
   - TLS certificate and private key pairs for gRPC, HTTP/WebSocket and TCP (each file bounded to 1 MiB).
   - gRPC client CA bundle (`grpc.tls_client_ca_file` / `GRPC_TLS_CLIENT_CA_FILE`), including enabling, rotating or disabling mTLS live.
   - Active gRPC service tokens (when loaded from the JSON config file or `GRPC_SERVICE_TOKEN_FILE`).
   - Ticket signing key ring via `ticket.Manager.Rotate` (when loaded from the JSON config file or `TICKET_KEYS_FILE`). Retain old keys during the overlap window (`TICKET_MAX_TTL + TICKET_CLOCK_SKEW`); retired key IDs cannot be reactivated inside that window and existing key IDs cannot change their secret.
2. **All-or-nothing atomicity:** configuration validation, TLS/CA parsing, token hashing and ticket key rotation are validated before any active pointer is swapped. If any step fails, all previously active certificates, CAs, tokens and ticket keys remain untouched, `gateway reload failed` is logged, and `ackrelay_reloads_total{outcome="error"}` is incremented.
3. **Non-blocking execution:** reloads run asynchronously on a coalescing background worker so slow or stalled storage never delays `SIGTERM` handling or listener failure detection.
4. **Static settings (restart required):** changing TLS vs `insecure` mode or disabling an already-active WebSocket/TCP transport causes the reload to fail. Changes to listener addresses, `WS_ORIGINS`, `WS_ALLOW_QUERY_TICKET`, `LOG_LEVEL`, `METRICS_ENABLED`, `SHUTDOWN_TIMEOUT` or resource limits are ignored with a warning log until restart.
5. **Container note:** environment variables of a running process cannot be updated externally on `SIGHUP`. For zero-downtime secret rotation in containers, store secrets in mounted files (`GRPC_SERVICE_TOKEN_FILE`, `TICKET_KEYS_FILE`) or in the mounted JSON config file and replace them atomically before sending `SIGHUP`.

## Resource budgets and limits

Important defaults include a 30-second ticket TTL, 5-second default publication ACK timeout (30-second maximum), 128 KiB native TCP frame payload limit, 4 KiB incoming established WebSocket message limit, 100,000 ticket revocation watermarks (`TICKET_MAX_REVOCATIONS`), and 40-second shutdown budget.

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
| Publish & ACK identifier length limit | `PUBLISH_MAX_ID_BYTES`, `ACK_MAX_ID_BYTES` | 128 bytes (range 32–4096) |
| Ticket identifier length limit | `TICKET_MAX_ID_BYTES` | 128 bytes (range 1–4096, `<= PUBLISH_MAX_ID_BYTES`) |
| Active ticket revocation watermarks | `TICKET_MAX_REVOCATIONS` | 100,000 (range 1–1,000,000) |
| Query-string ticket auth on `/ws` | `WS_ALLOW_QUERY_TICKET` | `true` |

`PUBLISH_MAX_ID_BYTES` is propagated consistently to session and registry validation (including `-check-config`) and must satisfy `TICKET_MAX_ID_BYTES <= PUBLISH_MAX_ID_BYTES <= ACK_MAX_ID_BYTES`. Note that `Presence` pagination cursors are bounded to 4096 base64url bytes (`maxPageTokenBytes`); if you configure very large identifier limits (above ~512 bytes with heavy JSON escaping), keep cursor size in mind when paginating.

Queue storage is reserved from an independent ring pool when a session is created, including pending replacements. The rest of the total budget is reserved for deliveries. Idle queues cannot consume the delivery pool. Ring exhaustion may reject new sessions before the connection count limit; size the ring pool for the desired number of sessions plus pending replacements. Each queued delivery reserves a conservative logical charge for retained data and serialization work (including while its writer is in flight). Fan-out shares a frozen payload; transport encoding can still allocate. The budget counts work per recipient, not unique payload bytes. It is not a process RSS limit and does not include every allocation, TLS buffer or kernel buffer. Global capacity exhaustion rejects new enqueue attempts without closing healthy sessions; local queue exhaustion closes a slow consumer. Partial fan-out is possible: inspect recipient counts and policy results, and retry durable work from the backend. A large fan-out may reach the byte budget well before the connection limit.

## Admission and ingress limits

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

Brace notation denotes separate environment keys, not a literal key. All settings also have JSON equivalents in [`configs/ackrelay.example.json`](../configs/ackrelay.example.json).

Client socket admission precedes TLS and HTTP parsing. The raw pending cap uses each transport's `max_handshakes`; a slot is held until Ready is written and the session activated, or the socket closes. Failed HTTP upgrades do not retain HTTP keep-alive connections. The listener limits admitted sockets, not the kernel's accept backlog. Per-source limits use the direct TCP peer IP (IPv4-mapped addresses are normalized), never forwarding headers. Idle source entries expire after the retention interval and quota refill. At capacity, idle entries can be reclaimed before the retention interval only if their connection and traffic buckets have fully refilled. Reclaim and periodic pruning use independent bounded scan cursors, each examining at most 32 entries per scan. A single admission may fail even when an eligible entry exists beyond the scan window; later attempts continue the scan. Active or depleted sources cannot be evicted to reset their quotas. Behind NAT or a trusted proxy, tune the source limits for shared addresses or disable them only when equivalent upstream protection exists.

The gRPC transport tap authenticates and reserves global and method admission before body decoding; rejected streams receive an RPC status. Reservations cover decoding, mapping, execution and response processing. An authenticated RPC has a bounded server-side context; choose a duration greater than the maximum publication ACK timeout. At least two global RPC slots are required. The administrative reserve is `max(1, global/16)`, with a minimum of two when global is at least three. Non-admin methods collectively cannot use that reserve. With two slots, Health and Disconnect share one administrative slot; otherwise they have independent caps within the reserve. This does not reserve raw sockets or HTTP/2 streams. Idle connection expiry and server keepalive help reclaim unused connections; optional maximum connection age is disabled by default. These policies do not guarantee administrative access during transport saturation. Keep gRPC private.

The two client transports share raw-byte, ACK and control-frame budgets. One eighth of the byte rate and burst (at least one unit) is reserved for pre-authentication traffic and the remainder for established sockets; the pools cannot borrow from each other. When source limits are enabled on both listeners, a direct IP shares its ingress quota across WebSocket and TCP. Socket and connection-attempt limits remain per listener. Shares are ceilings, not guarantees. A raw read is limited to at most 4 KiB (or less for smaller bursts) before it is charged. Global raw-byte exhaustion paces the read without a separate 100 ms cutoff or idle-socket reservation; caller deadlines and socket closure still terminate waiting. Per-source exhaustion can close the offending socket if the source cannot refill within 100 ms; local per-socket byte violations also close it. ACK pacing remains bounded to 100 ms, and shared/source ACK exhaustion discards the ACK rather than closing an otherwise healthy session. Backend retry may be necessary. Matching native PONGs and received WebSocket PONGs remain subject to local control and raw-byte limits, but do not compete for the unsolicited control-frame budget. Unsolicited WebSocket PING responses may be suppressed when shared capacity is exhausted. This does not guarantee fairness or heartbeat survival under aggregate saturation. Established TCP uses a smaller inbound frame cap; ClientHello has a separate bound. Protect public ingress at the network layer and qualify mixed traffic under the intended load.

Configuration validation bounds shutdown to `1s`–`10m`, HTTP header timeout to `100ms`–`1m`, HTTP idle timeout to `1s`–`10m`, ACK maximum timeout to `10m`, and enabled transport handshake/write timeouts to `100ms`–`1m`. Heartbeat interval must be `100ms`–`24h`; heartbeat timeout must cover two write budgets and cannot exceed `2m`. These are safety bounds, not SLO recommendations.
