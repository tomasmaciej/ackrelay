# Observability & Performance

## Administration listener

The administration listener (`ADMIN_ADDR`, default `127.0.0.1:9090`) is restricted to a loopback IP and exposes:

```sh
curl -f http://127.0.0.1:9090/healthz
curl -f http://127.0.0.1:9090/readyz
curl -f http://127.0.0.1:9090/metrics
```

- `/healthz` returns `204 No Content` while the process is running.
- `/readyz` returns `204 No Content` when all configured listeners are bound and serving, and `503 Service Unavailable` during startup or graceful drain.
- `/metrics` serves Prometheus text exposition (`version=0.0.4`) when `METRICS_ENABLED=true`.

During shutdown drain, readiness is cleared immediately. New `Publish`, `MintTicket` and `Disconnect` RPCs are rejected by the application while already-admitted work may complete within the drain budget. Pending sessions are cancelled while committed sessions may still acknowledge in-flight publications. `Presence` and `Health` remain read-only while their RPCs can still reach the service; gRPC graceful stop can reject new streams.

## Structured logs

Logs are written as JSON to `stderr` at the configured `LOG_LEVEL`. Lifecycle logs never include tokens, signing keys or client tickets:

- `gateway ready`: includes `grpc_mtls` (`true`/`false`).
- `gateway reloaded`: includes `grpc_mtls`, and when reloaded from config, `service_tokens` (count) and `active_ticket_key` (key ID).
- `gateway reload failed`: includes the sanitized validation or I/O error while keeping all active credentials unchanged.
- `gateway stopped`: emits final clean-shutdown status and total drain duration.

## Prometheus metrics

Metric labels never contain credentials or peer/session/user/event IDs. Gauges sampled from independent atomics are not a transactional snapshot.

### Reloads and credentials

| Metric | Type | Description |
| --- | --- | --- |
| `ackrelay_reloads_total{outcome}` | Counter | Live `SIGHUP` TLS and credential reload attempts (`outcome`: `success`, `error`) |
| `ackrelay_last_reload_success` | Gauge | `1` if the last live reload succeeded; `0` if it failed or none has run |
| `ackrelay_last_reload_timestamp_seconds` | Gauge | Unix timestamp (seconds) of the last reload attempt, or `0` |
| `ackrelay_ticket_verified_total` | Counter | Successful ticket verifications |
| `ackrelay_ticket_rejected_total{reason}` | Counter | Failed ticket checks/verifications (`invalid`, `expired`, `replay`, `revoked`, `capacity`) |
| `ackrelay_ticket_replay_entries` | Gauge | Retained consumed ticket nonces (purged lazily and periodically) |
| `ackrelay_ticket_revocation_entries` | Gauge | Retained active ticket revocation watermarks (purged lazily and periodically) |
| `ackrelay_ticket_retired_keys` | Gauge | Retired signing key IDs still inside their validity window |
| `ackrelay_ws_auth_total{method}` | Counter | Authenticated WebSocket handshakes by credential method (`method`: `query`, `hello`) |

### Sessions, deliveries, admission and budgets

- **Sessions & registry:** `ackrelay_sessions_opened_total`, `ackrelay_sessions_closed_total` (including `capacity`), `ackrelay_active_sessions`, `ackrelay_registry_connections`, `ackrelay_registry_connections_by_phase` (`reserved`, `prepared`, `committed`), `ackrelay_registry_users`, `ackrelay_registry_devices`.
- **Publications & ACK tracker:** `ackrelay_publishes_total`, `ackrelay_publish_errors_total`, `ackrelay_publish_partial_errors_total` (failed publications with at least one successful enqueue), `ackrelay_publish_duration_seconds`, `ackrelay_deliveries_total`, `ackrelay_active_publishes`, `ackrelay_ack_attempts`, `ackrelay_ack_pending_sessions`, `ackrelay_acks_accepted_total` (unique eligible observations including provisional ACKs), `ackrelay_acks_duplicate_total`, `ackrelay_acks_rejected_total`, `ackrelay_acks_rejected_by_reason_total`. Once a receipt is removed, an unknown and a late receipt are indistinguishable; no additional receipt history is retained.
- **Transport I/O:** `ackrelay_transport_io_total` and `ackrelay_transport_io_duration_seconds` per transport (`websocket`, `tcp`) and operation (`write`, `ping`).
- **Egress budgets:** `ackrelay_egress_reserved_bytes`, `ackrelay_egress_limit_bytes`, `ackrelay_egress_pool_reserved_bytes` and `ackrelay_egress_pool_limit_bytes` (`pool`: `ring`, `delivery`), `ackrelay_egress_rejected_total`, `ackrelay_egress_queued_messages`, `ackrelay_egress_queued_bytes`, `ackrelay_egress_in_flight_messages`.
- **Listeners, handshakes & RPC admission:** `ackrelay_admitted_connections`, `ackrelay_active_handshakes`, `ackrelay_admission_rejected_total`, `ackrelay_handshake_results_total`, `ackrelay_listener_*` (raw admitted/pending sockets, pre-session closures, source table occupancy, pre-TLS rejections), and `ackrelay_rpc_*` (active, limit, administrative reserve, accepted, rejected, completed, cancelled before start). `ackrelay_rpc_completed_total` describes server-side completion, not peer receipt.
- **Shared ingress budgets:** `ackrelay_ingress_units_total`, `ackrelay_ingress_paced_reads_total` (raw reads waiting for capacity, not dropped frames), and `ackrelay_ingress_rejected_total` distinguishing `global`, `connection` and `source` scopes as well as `bytes` (established) vs `preauth_bytes` (pre-authentication).

## Performance

Local pre-release tests (AMD Ryzen 5 5500U, Fedora x86-64, Docker, generator on the same host, mixed TCP/WebSocket clients):

| Scenario | Observed result |
| --- | ---: |
| `REQUIRE_ACK`, fan-out 1 | 5,000 publications/s (including TLS 1.3) |
| `BEST_EFFORT`, fan-out 1 | ~10,000 publications/s |
| `REQUIRE_ACK`, fan-out 100 | 25,000 deliveries/s (5.375 ms RPC p99) |
| `REQUIRE_ACK`, raised ACK budget, fan-out 100 | ~30,000 deliveries/s |
| Fan-out / concurrent sessions | 1,000 recipients / 10,000 sessions |
| 64 KiB payload, `REQUIRE_ACK` | 500 publications/s |
| One-hour soak, `REQUIRE_ACK` | ~1,000 publications/s |

Throughput scenarios generally used 100 clients, 128-byte payloads and 120-second windows; large-session and fan-out tests used raised connection limits. Approximate rates denote scenarios with skipped generator slots; all started publications in these rows met their expected outcomes. `BEST_EFFORT` receipt counts are observations, not delivery guarantees. These are local results, not production capacity guarantees; qualify your own workload and network conditions.
