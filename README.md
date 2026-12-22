# AckRelay

Lightweight, self-hosted real-time event delivery gateway written in Go.

**Your backend owns the data. AckRelay owns the connections.**

AckRelay routes events published by a backend over gRPC to connected WebSocket and native TCP clients. It provides application-level acknowledgements, presence, administrative disconnects with unused-ticket revocation, and zero-downtime TLS/credential reloads without requiring a database or external message broker.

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
- Authenticate backend RPCs with rotatable service tokens (and optional gRPC mTLS) and client connections with short-lived HMAC-signed tickets.
- Reload TLS certificates, gRPC client CAs, service tokens and ticket signing keys on `SIGHUP` without dropping established sessions.
- Bound connections, handshakes, outbound queues, publication fan-out and pending acknowledgements.
- Keep connection, replay and revocation state in memory; expose health, readiness and Prometheus metrics on a private administration listener.
- Use verified TLS 1.3 for production listeners and Go clients.

AckRelay is not a durable queue, an identity provider, or a replacement for backend authorization. A publication reaches only sessions connected to the receiving gateway instance. There is no shared session registry, replay cache or revocation table between instances.

## Documentation

| Guide | Topics |
| --- | --- |
| [Configuration & live reload](docs/configuration.md) | JSON and environment reference, file-based secrets, gRPC mTLS, `SIGHUP` reloads, egress budgets, admission and ingress limits |
| [Protocols & Go SDK](docs/protocols.md) | Delivery and disconnect semantics, `pkg/client` Go SDK, `pkg/tcpclient` high-level native TCP client, `pkg/protocol/tcp` framing, WebSocket `hello` and query-ticket authentication |
| [Observability & performance](docs/observability.md) | Admin endpoints, structured logs, Prometheus metrics reference, local benchmark results |
| [Container deployment](docs/deployment.md) | Running the `scratch` container image, file-based secret rotation with `SIGHUP`, pre-flight `-check-config`, artifact verification |

## Delivery semantics

| Policy | Meaning |
| --- | --- |
| `BEST_EFFORT` | Attempt to enqueue without waiting for ACKs. `QUEUED`, `OFFLINE` and `REJECTED` satisfy this policy; inspect per-target outcomes and `queued_connections` to distinguish them. |
| `REQUIRE_ACK` | At least one eligible session must acknowledge the event for every target. `OFFLINE`, `REJECTED`, `ACK_TIMEOUT` and `DISCONNECTED` do not satisfy this policy. |

A successful RPC is not necessarily a successful delivery: check `policy_satisfied` and individual recipient results. `QUEUED` means accepted into an outbound queue, not transmitted or processed, and an ACK is an application-level confirmation rather than proof of user action. User-wide and device-scoped `Disconnect` calls also revoke previously minted unused tickets for the target. See [docs/protocols.md](docs/protocols.md) for the complete delivery and lifecycle contract.

## Container image

```sh
docker pull ghcr.io/tomasmaciej/ackrelay:v0.3.0
```

Select a published version from [GitHub Releases](https://github.com/tomasmaciej/ackrelay/releases). Docker automatically selects `linux/amd64` or `linux/arm64`. The image is based on `scratch`, runs as `65532:65532`, and contains the gateway and license notices. It has no shell or system CA bundle; provide TLS certificates, configuration and secrets at runtime. Go is not required to run the image.

See the [deployment guide](docs/deployment.md) for running the image, rotating credentials without downtime, and verifying release artifacts.

## Quickstart

Run the following commands from the repository root. You will need Go 1.27.5, Bash and OpenSSL. Python 3 is required for the browser example. Use the committed `go.sum` and generated Protobuf bindings. You only need `protoc` to regenerate the bindings (see [CONTRIBUTING.md](CONTRIBUTING.md)).

```sh
go mod download
go build -mod=readonly -o ackrelay ./cmd/ackrelay
./ackrelay -version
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
./ackrelay -check-config -config configs/ackrelay.dev.json
./ackrelay -config configs/ackrelay.dev.json
```

The development configuration enables plaintext gRPC, WebSocket and TCP on loopback only. Never expose it to untrusted networks.

### WebSocket demo

Start the static server in a separate terminal from the repository root:

```sh
python3 -m http.server 3000 --bind 127.0.0.1 --directory examples/web-client
```

Open <http://127.0.0.1:3000>, then mint a fresh ticket in another terminal:

```sh
set -a; source .env; set +a
go run ./examples/go-backend -insecure -user demo mint-ws
```

Use the endpoint `ws://127.0.0.1:8080/ws`, paste the ticket and connect before it expires (default TTL: 30 seconds). The browser example authenticates using the first-frame `hello` message rather than placing the ticket in the URL. Wait for `Ready`, then publish from another terminal:

```sh
set -a; source .env; set +a
go run ./examples/go-backend -insecure -user demo publish
```

The browser displays the event and sends an ACK. The backend prints the policy result and recipient outcomes; an unsatisfied policy produces a nonzero exit status.

### Native TCP demo

```sh
set -a; source .env; set +a
ACKRELAY_TICKET="$(go run ./examples/go-backend -insecure -user demo mint-tcp)" \
    go run ./examples/native-client -insecure
```

Wait for `ready`, then publish from another terminal as above. If compilation takes too long for the ticket TTL, build the native example first and execute its binary with a freshly minted ticket. Mint a new ticket for every connection; tickets are bound to their issuing gateway process. For production use verified TLS; both Go examples default to TLS rather than plaintext.

### Administration

```sh
curl -f http://127.0.0.1:9090/healthz
curl -f http://127.0.0.1:9090/readyz
curl -f http://127.0.0.1:9090/metrics
```

The administration listener is restricted to a loopback IP. See [docs/observability.md](docs/observability.md) for shutdown drain semantics and the metrics reference.

## Examples

| Directory | Purpose |
| --- | --- |
| `examples/go-backend` | Mint tickets, inspect presence and publish through the Go gRPC SDK (`pkg/client`) |
| `examples/native-client` | Reference TCP client using `pkg/tcpclient` |
| `examples/web-client` | Dependency-free browser receiver using first-frame `hello` auth |
| `examples/transactional-outbox` | Durable backend delivery decision, not a database or retry worker |

The receivers demonstrate processing by displaying events. Replace that logic with your application processing before acknowledging. Never expose service tokens or signing keys to end clients, and do not copy demonstration payload or ticket logging into production. For production native Go receivers, use `pkg/tcpclient` (which serializes writes, handles `Ping`/`Pong` keepalive, bounds incoming delivery backpressure, and supports jittered reconnect backoff with fresh tickets via `TicketProvider`) and keep long-running business work decoupled from control frames.

## Docker Compose (development)

Create `.env` as in the Quickstart, then run:

```sh
docker compose config --quiet
docker compose up --build
```

Stop with `docker compose down`. The example uses Linux host networking and plaintext loopback listeners; it is not a production deployment. On macOS or Windows, use the native Quickstart or a Linux environment. For production, see [docs/deployment.md](docs/deployment.md).

Build from source with `docker build -t ackrelay:local .`. Generated bindings and `go.sum` must be present. Override the builder with `--build-arg GO_VERSION=<version>` if needed.

## Development

```sh
go vet ./...
go test -race -count=1 ./...
go test -race -v -run='^TestGateway' ./internal/app
go test ./pkg/protocol/tcp -run='^$' -bench=. -benchmem
```

Run the container smoke test with Docker, Go, Bash and OpenSSL:

```sh
bash scripts/smoke-container.sh
# Test an existing local image:
bash scripts/smoke-container.sh ackrelay:local
```

For development guidelines, see [CONTRIBUTING.md](CONTRIBUTING.md). See [SECURITY.md](SECURITY.md) for security guidance and [CHANGELOG.md](CHANGELOG.md) for release history.

## License

AckRelay is licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for details. Third-party license and attribution information is available in [THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES).
