// Package tcpclient provides a high-level Go client for AckRelay's native TCP
// protocol built on top of pkg/protocol/tcp.
//
// Two entry points are provided:
//   - Dial establishes a single authenticated Session over verified TLS 1.3
//     (or explicit plaintext for local development), performs the ClientHello /
//     Ready handshake, replies to server Ping frames automatically, and exposes
//     serialized Ack writes alongside a bounded Deliveries channel.
//   - New constructs a managed Client whose Run method drives a Handler callback
//     with optional automatic reconnection (exponential backoff + jitter) using
//     a TicketProvider to mint fresh single-use tickets on every attempt.
//
// Acknowledgements remain explicit: call Session.Ack or Session.AckDelivery
// only after successful application processing.
package tcpclient
