package connector

import "time"

// Health reports whether the connector can issue right now
// (docs/connectors.md).
type Health struct {
	OK        bool      `json:"ok"`
	Detail    string    `json:"detail"` // one line, no secrets
	CheckedAt time.Time `json:"checked_at"`
}
