# Security

## Reporting vulnerabilities

Report suspected vulnerabilities privately using [GitHub private vulnerability reporting](https://github.com/tomasmaciej/ackrelay/security/advisories/new) once enabled. If the private reporting form is unavailable, contact the maintainer privately to arrange a secure reporting channel. Do not disclose exploitable details in public issues or pull requests. Include affected versions or commits, a minimal reproduction, expected behavior, observed behavior and impact. Remove service tokens, signing keys, tickets, sensitive URLs and customer data from the report.

## Supported versions

Security fixes are intended for the latest public release on a best-effort basis. Earlier releases and development snapshots are not guaranteed backports or ongoing support. No response-time or support-duration commitment is made. Until the first public release there is no supported release version.

The pre-release implementation has undergone source review, local load and lifecycle testing, including verified TLS, resource recovery and a one-hour soak. These checks do not replace an independent security assessment, distributed load testing or deployment-specific capacity qualification.

## Trust boundaries

The backend is responsible for authenticating end users and authorizing ticket issuance, publication and administrative actions. Treat the gRPC service token as privileged: a holder can invoke backend RPCs. A client ticket authorizes a connection with the identity and transport encoded in it; it does not replace business-level authorization.

Do not deliver a signing key or service token to end clients. End clients receive only the short-lived ticket appropriate for their connection.

## Transport security

- Use verified TLS 1.3 for gRPC, HTTPS/WSS and native TCP. Do not disable certificate validation. Provide a trusted private CA when necessary.
- Plaintext examples are for loopback development only; never expose them to public or untrusted networks.
- Restrict backend listeners to trusted networks. Keep the loopback administration listener private; do not proxy it publicly without access control. Health and metrics may disclose operational information.
- Configure explicit WebSocket origin hosts (`host` or `host:port`, no scheme or wildcard). Origin checks are not authentication and do not constrain non-browser clients in the same way.

## Credentials and tickets

Generate independent, unpredictable secrets (for example `openssl rand -hex 32` for a service token and `openssl rand -base64 32` for a signing key). Service tokens must contain 32–1024 printable ASCII bytes without whitespace; signing keys must contain at least 32 decoded bytes. Use unique key IDs and replace compromised keys promptly. Coordinate key changes across the gateway deployment; backends obtain tickets through gRPC and do not need signing keys. Do not assume live configuration reload or persistent key history.

Protect secrets at rest and in transit. Environment variables can be visible to privileged processes and container inspection tools; use a protected deployment secret mechanism or private configuration file when appropriate. Keep private files out of version control and build contexts, restrict their permissions, and ensure the runtime user can read only what it needs. Never treat ignore files as a complete secret-management solution.

Tickets are short-lived and single-use by default. A random process-local signing epoch binds every ticket to its issuing manager; another manager or a restart rejects old tickets even with identical signing keys. Replay tracking is bounded and fail-closed when capacity is exhausted. Route the connection to the gateway instance that minted its ticket; mint a new ticket after restart or failover. Keep reuse disabled unless the deployment explicitly accepts the weaker guarantee. The ticket lifetime governs admission, not the lifetime of an established session. Expiry is calculated from full-precision issue time; the Unix-second RPC expiry is an advisory timestamp rounded down. Retired key IDs are retained for the acceptance window and rotation fails closed at the history limit. Never reuse key IDs or rely on process-local key history as a persistent rotation policy.

WebSocket tickets are passed as query parameters. Redact them from proxy/access logs, tracing, error reporting and diagnostic captures. Do not include raw event payloads or credentials in logs unless a separate controlled policy explicitly allows it.

## Resource limits and deployment

Configure connection and handshake capacity, frame and message sizes, queue counts and byte limits, ACK rate limits, pending ACK tracking, publication concurrency and fan-out. Independent ring and delivery pools share a fixed total egress budget, including pending queue reservations and in-flight deliveries. This is logical accounting, not an RSS bound. Raw socket and pending-session limits apply before TLS and HTTP parsing; direct-peer quotas limit active sockets, pending handshakes and new attempts. Source tables are bounded and scan a limited number of idle entries per attempt. Only fully refilled idle entries can be reclaimed under pressure; a single attempt may fail closed even if an eligible entry exists beyond the scan window. Never trust arbitrary forwarding headers. Tune shared-address limits behind NAT or a trusted proxy; disable them only with equivalent ingress protection. Client byte budgets are split into pre-authentication and established pools. ACK/control quotas are separate. Direct-IP traffic shares are common to TCP and WebSocket when both listeners have source limits enabled; socket and connection-attempt quotas remain per listener. Shared ACK saturation can discard ACKs without closing sessions. Global raw-byte saturation paces bounded reads; per-source exhaustion, local byte violations, actual read deadlines or heartbeat timeouts can still close sessions. These mechanisms do not guarantee isolation under sustained aggregate load. gRPC uses early authentication and admission before body decoding, global and per-method quotas with an administrative reserve, stream/socket bounds and a server-side RPC deadline. This uses the experimental grpc-go transport tap; verify admission and cancellation tests when upgrading grpc-go. Idle gRPC connection expiry and server keepalive help reclaim transport capacity, but the administrative RPC reserve does not reserve sockets or HTTP/2 streams. These limits cannot guarantee fairness or resources for a particular legitimate client. These controls do not provide comprehensive denial-of-service protection or a hard RSS bound. Use network-level rate limiting, firewalling and workload-specific capacity tests. Monitor source-table saturation, admission failures, pending sockets, ingress rejections and pacing, write/heartbeat latency, rejected ACKs, partial publish failures and egress saturation. Keep attacker-controlled values out of metric labels and logs.

Use non-root containers, a read-only filesystem where practical, and minimal privileges. Mount configuration and TLS files read-only, with permissions suitable for the runtime UID. The provided Compose example uses host networking and plaintext loopback and is only for local development. Use supported patched Go and runtime dependencies for production, and review dependency advisories. Scan both Go sources and the release executable with govulncheck. A clean reachable-symbol result does not establish that the dependency graph or container operating system is free of vulnerabilities; review module-level results and separately scan the final image.

## Delivery guarantees

AckRelay maintains transient state, not a durable queue. It cannot guarantee exactly-once delivery, prove that a human read a message or share presence and replay state across instances. ACK-required deliveries use unpredictable session-specific receipts; the tracker accepts them only for the corresponding authenticated session after enqueue has started and counts them only when enqueue succeeds. Admission of ACKs is serialized with logical session close. A prepared session can be routed to before Ready; failed Ready rolls back its queue and does not commit replacement. Disconnect includes pending reservations but does not revoke unused tickets. Acknowledgements remain assertions from authenticated client sessions, not independent proof of business processing. The backend must own durable retries and consumers must handle duplicate events idempotently.
