// Package tcp implements AckRelay's public native TCP framing and protobuf codec.
// A frame consists of a four-byte unsigned big-endian payload length followed by
// that many bytes. Zero-length payloads are not allowed. The limit excludes the
// header. The caller owns the stream, deadlines, TLS, handshake and heartbeat.
// ReadMessage and WriteMessage do not validate application-level message fields.
package tcp
