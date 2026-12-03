// Package connector holds the vocabulary the connectors and the server
// share: the connector kind, the typed scope, the ceiling, the lease and the
// Connector interface itself (docs/connectors.md). The concrete connectors
// live in sub-packages (today only aws); SSH certificates and Kubernetes
// access are issued by the server directly.
package connector

// Kind identifies a connector type: the word the policy file uses for a
// connector's block ("aws") (docs/connectors.md).
type Kind string

const (
	// KindAWS is the AWS connector's kind: STS AssumeRoleWithSAML with a generated
	// session policy (docs/connectors.md).
	KindAWS Kind = "aws"
)
