package tcpclient

import "errors"

var (
	// ErrClosed is returned when an operation is attempted on a closed or closing session.
	ErrClosed = errors.New("tcpclient: session closed")
	// ErrInvalidAck is returned when an acknowledgement is missing required identifiers.
	ErrInvalidAck = errors.New("tcpclient: invalid acknowledgement")
	// ErrWriteQueueFull is returned when too many outbound acknowledgements are queued.
	ErrWriteQueueFull = errors.New("tcpclient: outbound write queue full")
	// ErrMaxRetriesExceeded is returned by Client.Run when consecutive reconnect
	// attempts exceed BackoffConfig.MaxRetries.
	ErrMaxRetriesExceeded = errors.New("tcpclient: maximum reconnect attempts exceeded")
)
