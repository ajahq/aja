package connector

import (
	"encoding/json"
	"time"
)

// Prepared is the plan Issue will follow. The approval covers it
// (docs/connectors.md).
type Prepared struct {
	Description Description `json:"description"` // what the approver is told
	TTLSeconds  int         `json:"ttl_seconds"` // how long the credential will live
	PlanDigest  [32]byte    `json:"plan_digest"` // SHA-256 over the canonical plan
}

// Issued is the credential a connector produced (docs/connectors.md).
type Issued struct {
	// Public is the non-secret part of the credential: the SSH
	// certificate and known_hosts, the Kubernetes object names, the Vault
	// lease id (under the key "vault_lease_id", docs/connectors.md).
	Public map[string]string `json:"public"`
	// Secret is secret material, when the connector produces any and does
	// not seal it. It is used only inside the process that produced it:
	// it is never written to the state file and never written to a log.
	// It reaches the agent in the clear only in the plaintext delivery
	// mode of docs/connectors.md, and then only over
	// the authenticated channel; the server holds it in memory only until
	// it is delivered.
	Secret []byte `json:"secret,omitempty"`
	// Sealed is Secret sealed to the agent's key, when the agent sent
	// one. When Sealed is set, Secret is empty. The plaintext existed
	// only in the process that sealed it, and only for the duration of
	// the Issue call (docs/connectors.md).
	Sealed []byte `json:"sealed,omitempty"`
	// NotAfter is when the credential stops being valid.
	NotAfter time.Time `json:"not_after"`
	// The lease id is not here: the server mints it, writes the lease
	// record before it calls Issue and passes the lease in
	// (docs/connectors.md), so there is one lease id
	// and the server owns it (docs/connectors.md).
	// ConnectorData is the connector's own data for this issuance: the
	// Vault lease id, the lifetime Vault granted and the request id,
	// the Kubernetes object names, the serial number of a PKI
	// certificate, the KV path and the copy's id. It is a JSON object
	// the connector chooses; the server stores it in the lease record
	// and hands it back to the connector, and never interprets it
	// (docs/connectors.md).
	ConnectorData json.RawMessage `json:"connector_data,omitempty"`
}
