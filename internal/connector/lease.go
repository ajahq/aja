package connector

import (
	"encoding/json"
	"time"
)

// The states of a lease (docs/connectors.md). The id and
// the state are the server's own: the server writes the record with the
// state "issuing" before it calls Issue and sets it to "active" when the
// issue succeeded. The cleanup's outcome "cleaned" is an audit outcome
// (docs/connectors.md), not a state.
const (
	// LeaseStateIssuing is the state of a lease whose issue has not
	// succeeded yet (docs/connectors.md).
	LeaseStateIssuing = "issuing"
)

// Lease is the record of one issuance (docs/connectors.md).
type Lease struct {
	ID        string    `json:"id"`
	Connector Kind      `json:"connector"`
	Scope     Scope     `json:"scope"`
	IssuedAt  time.Time `json:"issued_at"`
	NotAfter  time.Time `json:"not_after"`
	// State is the lease's state. The id and the state are the server's
	// own: the server writes the record with the state "issuing"
	// (LeaseStateIssuing) before it calls Issue.
	State string `json:"state"`
	// ConnectorData is the connector's own data for this issuance: the
	// Kubernetes object names, the Vault lease id, the lifetime Vault
	// granted and the request id, the serial number of a PKI
	// certificate, the KV path and the copy's id. It is a JSON object
	// the connector chooses; the server stores it and hands it back in
	// Issue, Revoke, Cleanup and AuditFields, and never interprets it
	// (docs/connectors.md).
	ConnectorData json.RawMessage `json:"connector_data,omitempty"`
	// PlanDigest and GrantDigest tie this issuance to the plan that was
	// approved and to the signed grant bytes
	// (docs/connectors.md).
	PlanDigest  [32]byte `json:"plan_digest"`
	GrantDigest []byte   `json:"grant_digest,omitempty"`
}
