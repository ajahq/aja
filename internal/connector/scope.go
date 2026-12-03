package connector

// Scope is the typed description of a request: what is asked for, in the
// connector's own shape (docs/connectors.md).
//
// The scope is also what the grant bytes are built from: every value the
// grant carries about the access comes from the scope, and the server
// completes the scope with the grant's identity once the grant exists
// (docs/connectors.md).
type Scope struct {
	// Kind is the connector kind this scope is for.
	Kind Kind `json:"kind"`
	// TTLSeconds is the lifetime the request asks for.
	TTLSeconds int `json:"ttl_seconds"`
	// GrantID and GrantDigest identify the signed grant bytes the scope
	// was issued under. The server fills them in once the grant is built
	// (docs/connectors.md). A connector records
	// the digest with the credential it mints. Neither field is part of
	// the canonical plan, which is why the plan digest stays the same
	// across the grant being built (docs/connectors.md).
	GrantID     string `json:"grant_id,omitempty"`
	GrantDigest []byte `json:"grant_digest,omitempty"`
	// RuleNames are the policy requirement rule names, in file order, and
	// PolicyVersion is the policy version evaluated at submission. Both
	// are part of the signed grant bytes.
	RuleNames     []string `json:"rule_names"`
	PolicyVersion int      `json:"policy_version"`
	// AWS is the per-kind field; it is set when Kind is KindAWS
	// (docs/connectors.md).
	AWS *AWSScope `json:"aws,omitempty"`
}
