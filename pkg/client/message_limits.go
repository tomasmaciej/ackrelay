package client

import "errors"

// MessageLimits bounds RPC messages in bytes, excluding transport framing.
// Match the receiver to the gateway's send limit and vice versa.
type MessageLimits struct{ MaxRecvBytes, MaxSendBytes int }

// DefaultMessageLimits accepts the default gateway profile with extra receive headroom.
func DefaultMessageLimits() MessageLimits {
	return MessageLimits{MaxRecvBytes: 4 << 20, MaxSendBytes: 4 << 20}
}

func (l MessageLimits) Validate() error {
	if l.MaxRecvBytes < 1 || l.MaxRecvBytes > 16<<20 || l.MaxSendBytes < 1 || l.MaxSendBytes > 16<<20 {
		return errors.New("RPC message limits must be in [1,16777216] bytes")
	}
	return nil
}
