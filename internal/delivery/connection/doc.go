// Package connection owns the lifecycle of a single client connection:
//
//   - Gate admits connections (global and in-handshake limits) and coordinates
//     graceful shutdown;
//   - PrepareSession reserves a session; successful Ready is followed by activation;
//   - Run drives an established connection (acks in, deliveries out,
//     heartbeat) until it ends and guarantees that both the session and the
//     wire are closed afterwards.
package connection
