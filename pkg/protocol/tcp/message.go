package tcp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"

	"google.golang.org/protobuf/proto"
)

var ErrInvalidMessage = errors.New("tcp: invalid protobuf message")

// ReadMessage reads one frame and unmarshals it into dst. dst must be a non-nil
// mutable protobuf message. On a decoding error dst may be partially modified.
// A malformed frame or message is a protocol violation; discard the stream after
// any read or decoding error. An invalid destination is rejected before reading.
// The caller chooses the expected message type for the current protocol phase.
func ReadMessage(r io.Reader, dst proto.Message, maxFrameBytes uint32) error {
	if dst == nil || !dst.ProtoReflect().IsValid() {
		return ErrInvalidMessage
	}
	payload, err := ReadFrame(r, maxFrameBytes)
	if err != nil {
		return err
	}
	if err := proto.Unmarshal(payload, dst); err != nil {
		return fmt.Errorf("%w: decode protobuf: %w", ErrProtocolViolation, err)
	}
	return nil
}

// WriteMessage marshals a message directly after the four-byte length prefix
// and writes the complete frame in a single Write call. Invalid, empty or
// oversized messages are rejected without writing to w. As with WriteFrame,
// an I/O failure requires discarding the stream. Calls must be serialized if
// the underlying writer does not support concurrent complete-frame writes.
func WriteMessage(w io.Writer, message proto.Message, maxFrameBytes uint32) error {
	if message == nil || !message.ProtoReflect().IsValid() {
		return ErrInvalidMessage
	}
	size := proto.Size(message)
	if size < 0 {
		return ErrInvalidMessage
	}
	if size == 0 {
		return ErrEmptyFrame
	}
	if uint64(size) > uint64(maxFrameBytes) || size > math.MaxInt-headerSize {
		return ErrFrameTooLarge
	}
	buf := make([]byte, headerSize, headerSize+size)
	buf, err := proto.MarshalOptions{}.MarshalAppend(buf, message)
	if err != nil {
		return fmt.Errorf("%w: encode protobuf: %w", ErrInvalidMessage, err)
	}
	payloadLen := len(buf) - headerSize
	if payloadLen == 0 {
		return ErrEmptyFrame
	}
	if uint64(payloadLen) > uint64(maxFrameBytes) {
		return ErrFrameTooLarge
	}
	binary.BigEndian.PutUint32(buf[:headerSize], uint32(payloadLen))
	n, err := w.Write(buf)
	if err != nil {
		return err
	}
	if n != len(buf) {
		return io.ErrShortWrite
	}
	return nil
}
