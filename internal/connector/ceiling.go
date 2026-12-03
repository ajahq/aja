package connector

// Ceiling is what a connector can reach (docs/connectors.md). The policy compiler asks it what the connector can reach, so that
// no per-kind table is needed in the policy package.
type Ceiling interface {
	// Target returns the named target and whether it exists.
	Target(name string) (Target, bool)
	// Allowed reports whether op=value is inside the target's ceiling.
	Allowed(t Target, op, value string) bool
	// MaxTTLSeconds is the connector's TTL ceiling: the longest lifetime
	// a rule may ask for on this connector. A rule whose max_ttl is above
	// it is refused with exceeds_connector (docs/connectors.md).
	MaxTTLSeconds() int
}

// Target is one reachable thing: a host, a cluster, a secrets engine
// (docs/connectors.md).
type Target struct {
	Name string `json:"name"`
	// Ops maps an operation name to its permitted values, for example
	// "login" to {"deploy", "ops"} or "namespace" to {"prod", "staging"}.
	Ops map[string][]string `json:"ops"`
}
