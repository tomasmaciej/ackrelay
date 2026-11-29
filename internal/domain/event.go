package domain

import "slices"

// Event represents a business notification whose durable state belongs to
// the publishing backend. ID remains stable across delivery retries.
type Event struct {
	ID          string
	Type        string
	PayloadJSON []byte
}

func (e Event) Clone() Event {
	e.PayloadJSON = slices.Clone(e.PayloadJSON)
	return e
}
