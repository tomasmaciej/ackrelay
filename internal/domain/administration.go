package domain

// PresenceRequest selects active sessions and an optional page cursor.
type PresenceRequest struct {
	Target    Target
	PageSize  uint32
	PageToken string
}

// PresenceResult contains a page of matching sessions and the next cursor, if any.
type PresenceResult struct {
	Sessions      []SessionInfo
	NextPageToken string
}

// DisconnectResult reports matched sessions and those selected for closure.
// ClosingConnections does not confirm that network connections have terminated.
type DisconnectResult struct {
	MatchedConnections uint32
	ClosingConnections uint32
}

// Health describes gateway readiness and the number of active connections.
type Health struct {
	Ready             bool
	ActiveConnections uint32
}
