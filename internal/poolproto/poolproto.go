// Package poolproto is what the aja server and the aja client agree on for
// agent pools (0.3.14): the fleet key file, the key ids and the exact bytes
// of a join that the fleet key and the agent's own key sign. Both sides use
// this code, so the two cannot drift apart.
//
// A pool's fleet key admits an agent to the pool; it never identifies one.
// A join is signed twice over the same canonical document, once with the
// fleet key ("I am a member of the pool") and once with the key the agent
// made for itself ("I hold the key I name"). The two signatures have
// different role tags, so one cannot stand in for the other.
package poolproto

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
)

const (
	// Domain tags every signed join document and every signature message.
	Domain = "aja-pool-join-v1"
	// KeyFileFormat is the "format" of an exported fleet key file.
	KeyFileFormat = "aja-fleet-key-v1"
	// RoleFleet and RoleAgent are the role tags of the two signatures.
	RoleFleet = "fleet"
	RoleAgent = "agent"
)

// KeyFile is the file the Export button downloads and `aja join --pool`
// reads. PrivateKey is the 32-byte ed25519 seed in standard base64. The file
// is a secret: whoever holds it can add agents to the pool.
type KeyFile struct {
	Format     string `json:"format"`
	Pool       string `json:"pool"`
	PoolID     string `json:"pool_id"`
	KeyID      string `json:"key_id"`
	URL        string `json:"url"`
	PrivateKey string `json:"private_key"`
}

// JoinDoc is the canonical document of a join. The server rebuilds it from
// the request fields and verifies both signatures over its bytes.
type JoinDoc struct {
	Domain      string   `json:"domain"`
	URL         string   `json:"url"`
	Pool        string   `json:"pool"`
	FleetKeyID  string   `json:"fleet_key_id"`
	Nonce       string   `json:"nonce"`
	AgentKey    string   `json:"agent_key"`
	TokenSHA256 string   `json:"token_sha256"`
	Description string   `json:"description"`
	Labels      []string `json:"labels"`
}

// Bytes returns the canonical bytes of the document (compact JSON, fixed key
// order, labels sorted and never null).
func (d JoinDoc) Bytes() []byte {
	d.Domain = Domain
	l := append([]string{}, d.Labels...)
	sort.Strings(l)
	d.Labels = l
	b, _ := json.Marshal(d)
	return b
}

// Message is what a role signs: the domain, the role and the document.
func Message(role string, doc []byte) []byte {
	m := make([]byte, 0, len(Domain)+len(role)+len(doc)+2)
	m = append(m, Domain...)
	m = append(m, 0)
	m = append(m, role...)
	m = append(m, 0)
	return append(m, doc...)
}

// KeyID is the id of a public key: the first 16 hex characters of its SHA256 hash.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])[:16]
}

// AgentInst is the incarnation of a pool agent: "key:" and the key id of the
// agent's own public key.
func AgentInst(pub ed25519.PublicKey) string { return "key:" + KeyID(pub) }

// EncodeKey and DecodePublic read and write keys as standard base64.
func EncodeKey(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// DecodePublic parses a base64 ed25519 public key.
func DecodePublic(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("not an ed25519 public key")
	}
	return ed25519.PublicKey(b), nil
}

// PrivateFromSeed parses a base64 32-byte seed.
func PrivateFromSeed(s string) (ed25519.PrivateKey, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.SeedSize {
		return nil, errors.New("not an ed25519 seed")
	}
	return ed25519.NewKeyFromSeed(b), nil
}

// Verify checks a base64 signature of role over doc.
func Verify(pub ed25519.PublicKey, role string, doc []byte, sigB64 string) bool {
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != ed25519.SignatureSize || len(pub) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(pub, Message(role, doc), sig)
}

// Sign returns the base64 signature of role over doc.
func Sign(priv ed25519.PrivateKey, role string, doc []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, Message(role, doc)))
}
