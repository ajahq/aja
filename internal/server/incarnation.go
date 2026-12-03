package server

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
)

// An agent incarnation is what tells two agents of the same name apart. A
// name can be used again (an agent removed and enrolled again, or a config
// agent whose token was replaced), so the audit trail, the requests and the
// webhooks carry the incarnation next to the name:
//
//	enrolled:<enrollment id>   an enrolled agent (one per enrolment)
//	key:<16 hex>               a pool agent: the key id of the public key the
//	                           agent made for itself (0.3.14; a key is used once)
//	config:<16 hex>            a config agent: a fingerprint of its token hash
//	config                     a config agent in a record from before 0.3.12
//	charter:<charter id>       a helper agent: its charter
const (
	// legacyConfigInst is the incarnation that records from before 0.3.12
	// store for every config agent.
	legacyConfigInst = "config"
	// configInstTag is mixed into the fingerprint of a config agent, so the
	// value is not the fingerprint of the token hash used anywhere else.
	configInstTag = "aja-agent-incarnation-v1"
	// clientMaxLen is the longest client string that is recorded.
	clientMaxLen = 80
)

// configAgentInst returns the incarnation of a config agent: "config:" and
// the first 16 hex characters of SHA-256 over a domain tag and the hash of
// the agent's token (the identity-bearing credential in the config). A new
// token in the config is a new incarnation. The raw token is never involved:
// the config only holds its hash.
func configAgentInst(tokenSHA256 string) string {
	sum := sha256.Sum256([]byte(configInstTag + "\x00" + tokenSHA256))
	return "config:" + hex.EncodeToString(sum[:])[:16]
}

// instMatches reports whether an audit event's incarnation (rec) is the one
// asked for (cur). An event from before 0.3.12 holds "config" for every
// config agent and cannot be rewritten, so it matches any config incarnation.
// Stored records (requests, standings, charters) are not compared this way:
// the legacy "config" is replaced at load by the current incarnation
// (migrateLegacyConfigInst) and then compared for equality.
func instMatches(cur, rec string) bool {
	if cur == rec {
		return true
	}
	return rec == legacyConfigInst && strings.HasPrefix(cur, "config:")
}

// agentIdentityLocked returns the current incarnation of the named agent
// whether or not it is suspended, "" when the agent is unknown. Caller holds
// s.mu.
func (s *Server) agentIdentityLocked(name string) string {
	if isWorkerName(name) {
		ch, _ := s.workerCharterLocked(name)
		if ch == "" {
			return ""
		}
		return "charter:" + ch
	}
	if ea, ok := s.enrolledAgents[name]; ok {
		return enrolledInst(ea)
	}
	if a, ok := s.cfg.Agents[name]; ok {
		return configAgentInst(a.TokenSHA256)
	}
	return ""
}

// sanitizeClient returns the client string of a request header for the
// record: printable ASCII only (anything else is dropped) and at most 80
// characters. "" when the header is absent.
func sanitizeClient(v string) string {
	var b strings.Builder
	for i := 0; i < len(v) && b.Len() < clientMaxLen; i++ {
		if c := v[i]; c >= 0x20 && c < 0x7f {
			b.WriteByte(c)
		}
	}
	return strings.TrimSpace(b.String())
}

// callerInfo is where an agent call came from: the client IP and the client
// version. It is evidence, not identity: an address can be shared (NAT, a
// pod network, a proxy) and a client string is only what the client says.
type callerInfo struct {
	IP     string
	Client string
	// Peer is the address that opened the connection: behind a proxy, the
	// proxy. Next to IP it lets an admin judge how far IP can be believed.
	Peer string
}

// callerOf returns the source of an agent call.
func (s *Server) callerOf(r *http.Request) callerInfo {
	return callerInfo{IP: s.clientIP(r), Client: sanitizeClient(r.Header.Get(clientHeader)), Peer: peerIP(r.RemoteAddr)}
}

// clientHeader is the header internal/client sends with its version.
const clientHeader = "X-Aja-Client" // the same as client.ClientHeader

// ipPtr returns the IP for an audit event's ip field (nil when unknown).
func (c callerInfo) ipPtr() *string {
	if c.IP == "" {
		return nil
	}
	return strPtr(c.IP)
}

// instTag returns the short tag shown next to an agent name: the last 4
// characters of the enrollment id, charter id or config fingerprint, "legacy"
// for the config incarnation of a record from before 0.3.12, and "" when the
// incarnation is unknown. The full value stays in the audit event and in the
// tag's title. static/util.js has the same function (aja.instTag).
func instTag(inst string) string {
	if inst == legacyConfigInst {
		return "legacy"
	}
	_, id, ok := strings.Cut(inst, ":")
	if !ok || id == "" {
		return ""
	}
	if len(id) > 4 {
		id = id[len(id)-4:]
	}
	return id
}

// agentWithTag is "<agent> · <tag>" for a human-readable line, or the agent
// when the incarnation is unknown.
func agentWithTag(agent, inst string) string {
	if t := instTag(inst); t != "" {
		return agent + " · " + t
	}
	return agent
}

// peerPtr returns the peer for an audit event's peer field (nil when unknown).
func (c callerInfo) peerPtr() *string {
	if c.Peer == "" {
		return nil
	}
	return strPtr(c.Peer)
}
