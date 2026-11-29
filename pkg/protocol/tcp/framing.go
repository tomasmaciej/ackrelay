package tcp

import (
	"encoding/binary"
	"errors"
	"io"
	"math"
)

const (
	ProtocolVersion = 1
	// DefaultMaxFrameBytes is the default gateway payload limit (excluding the length prefix).
	DefaultMaxFrameBytes uint32 = 128 << 10
	headerSize                  = 4
)

var (
	ErrEmptyFrame        = errors.New("tcp: empty frame")
	ErrFrameTooLarge     = errors.New("tcp: frame too large")
	ErrProtocolViolation = errors.New("tcp: protocol violation")
)

// ReadFrame reads one length-prefixed frame (4-byte big-endian length, then payload).
// It returns io.EOF only if the stream ended cleanly before a frame started.
// After any other error, the caller should discard the stream.
func ReadFrame(r io.Reader, maxLen uint32) ([]byte, error) {
	var hdr [headerSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(hdr[:])
	switch {
	case length == 0:
		return nil, ErrProtocolViolation
	case length > maxLen || uint64(length) > uint64(math.MaxInt):
		return nil, ErrFrameTooLarge
	}
	payload := make([]byte, int(length))
	if _, err := io.ReadFull(r, payload); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return payload, nil
}

// WriteFrame writes a length-prefixed frame in a single Write call.
// Concurrent calls must respect the concurrency contract of w.
// Validation errors leave the stream unchanged. After an I/O error,
// the caller should discard the stream.
func WriteFrame(w io.Writer, payload []byte, maxLen uint32) error {
	switch {
	case len(payload) == 0:
		return ErrEmptyFrame
	case uint64(len(payload)) > uint64(maxLen) || len(payload) > math.MaxInt-headerSize:
		return ErrFrameTooLarge
	}
	buf := make([]byte, headerSize+len(payload))
	binary.BigEndian.PutUint32(buf[:headerSize], uint32(len(payload)))
	copy(buf[headerSize:], payload)

	n, err := w.Write(buf)
	if err != nil {
		return err
	}
	if n != len(buf) {
		return io.ErrShortWrite
	}
	return nil
}
