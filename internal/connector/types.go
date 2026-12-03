package connector

// Row is one line of the scope block on the approval screen
// (docs/connectors.md).
type Row struct {
	Key   string `json:"key"`
	Value string `json:"value"`
	Write bool   `json:"write"` // true for a mutating operation; the page shows it in red
}

// Description is how a scope reads to a human (docs/connectors.md). Each connector returns a Description from Prepare, and the
// server serves it to the page in place of a per-kind rendering. The
// description is a rendering of the scope, and the grant bytes are built
// from the same scope, so it cannot widen what is approved.
type Description struct {
	Sentence string `json:"sentence"` // one line: "SSH to web1 as deploy for 30 minutes"
	Rows     []Row  `json:"rows"`     // the scope block, in the connector's order
}
