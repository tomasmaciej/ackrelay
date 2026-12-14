# Changelog

## v0.2.0

This release focuses on zero-downtime production operations, transport security hardening, and operational ergonomics while maintaining backward compatibility with v0.1.x clients and configurations. No external Go dependencies were added.

### Zero-downtime live reload (`SIGHUP`)
- Atomic two-phase live reload on `SIGHUP` (Unix) for TLS 1.3 certificates across gRPC, HTTP/WebSocket and TCP, gRPC client CA bundles, gRPC service tokens, and ticket signing keys (`ticket.Manager.Rotate`) without disconnecting established sessions.
- Multi-token gRPC authentication (up to 4 active tokens via `GRPC_SERVICE_TOKENS` / `grpc.service_tokens`) and file-based secrets (`GRPC_SERVICE_TOKEN_FILE` / `grpc.service_token_file`, `TICKET_KEYS_FILE` / `ticket.keys_file`) with strict conflict and precedence validation.
- Non-blocking coalescing reload worker so slow storage never delays `SIGTERM` handling, non-secret startup baseline so retired secrets are not retained in memory, and bounded TLS file reads (1 MiB).
- Reload observability: `ackrelay_reloads_total`, `ackrelay_last_reload_success`, `ackrelay_last_reload_timestamp_seconds`, and structured `gateway reloaded` / `gateway reload failed` logs.

### Optional gRPC mutual TLS (mTLS)
- Optional TLS 1.3 client certificate verification on the private gRPC listener via `GRPC_TLS_CLIENT_CA_FILE` / `grpc.tls_client_ca_file` (`RequireAndVerifyClientCert`).
- Strict PEM CA bundle parsing rejecting empty files, non-certificate blocks, corrupted certificates and truncated trailing PEM data.
- Pre-built immutable TLS 1.3 `h2` configs per reload epoch (with TLS session tickets disabled) supporting live mTLS enablement, CA rotation and disablement without per-handshake allocations.

### Unused-ticket revocation on `Disconnect`
- User-wide and device-scoped `Disconnect` RPCs now revoke previously minted unused tickets via a bounded in-memory revocation cache (`TICKET_MAX_REVOCATIONS`, default `100000`, fail-closed) with periodic expiry purging and a handshake linearization barrier closing the race between `Verify` and session registration.
- Session-scoped `Disconnect` calls continue to close only the targeted session without revoking unused tickets; fresh tickets minted after `Disconnect` remain valid immediately.
- `PublishService.Disconnect` releases the publish admission lock before invoking revocation and registry disconnects.
- Added `ackrelay_ticket_revocation_entries` gauge and `reason="revoked"` in `ackrelay_ticket_rejected_total`; updated `DisconnectRequest` contract comments in `gateway.proto`.

### WebSocket first-frame `hello` authentication
- Added first-frame JSON `hello` authentication (`{"type":"hello","protocol_version":1,"ticket":"..."}`) so browsers and WebSocket clients can authenticate without placing tickets in URLs or proxy logs.
- Dedicated handshake frame limit tightened immediately to `WS_MAX_MESSAGE_BYTES` after authentication, bounded pre-auth close handshakes (`<= 250ms`), and `WS_ALLOW_QUERY_TICKET` / `websocket.allow_query_ticket` (default `true`) to disable legacy `?ticket=` authentication once clients migrate.
- Added `ackrelay_ws_auth_total{method}` migration counter (`query`, `hello`) and updated `examples/web-client` to use `hello` authentication.

### CLI, identifier limits, framing & documentation
- Added `-version` (supporting `-ldflags` injection and Go build info) and `-check-config` (validating configuration, secret files and TLS/CA files without binding ports).
- Propagated configured `MaxIDBytes` (`[32, 4096]` for publish/ACK/registry/session; `[1, 4096]` bounded by `<= PUBLISH_MAX_ID_BYTES` for tickets) consistently prior to `Config.Validate()`.
- Reduced `pkg/protocol/tcp.WriteMessage` to a single allocation and single `Write` call via `proto.MarshalOptions{}.MarshalAppend`.
- Reorganized documentation into a concise `README.md` with dedicated guides in `docs/configuration.md`, `docs/protocols.md`, `docs/observability.md`, and `docs/deployment.md`, and updated `SECURITY.md`, `.env.example`, `Dockerfile` and release/CI workflows.

## v0.1.1

This release focuses on container distribution and release automation. Gateway behavior, the public API, SDK, protocols and Go dependencies remain unchanged.

- Minimal non-root `scratch` image with OCI metadata and license notices.
- Native Linux AMD64 and ARM64 builds and distribution smoke tests.
- Automated publication to GHCR and GitHub Releases using separate RC and stable Git tags.
- Trivy vulnerability checks, CycloneDX SBOMs, SHA256SUMS and verification of public images.
- Documentation for container deployment and release maintenance.

## v0.1.0

Initial release. See [release notes](https://github.com/tomasmaciej/ackrelay/releases/tag/v0.1.0).
