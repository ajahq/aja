package connector

// Delivery is how the credential reaches the agent (docs/connectors.md).
type Delivery struct {
	// SealedTo is the agent's X25519 public key (standard base64), when
	// the agent sent one. When it is set, the connector seals the secret
	// to that key and the sealed blob is what leaves the connector.
	SealedTo string `json:"sealed_to"`
}
