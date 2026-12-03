// Agent enrollment: an agent asks to join, an owner approves it
// with a passkey signature over the exact enrollment document.
//
// The principles: deterministic, passkey-signed, nothing granted
// without a signature.
//
//   - the agent generates its own random token and sends only its SHA-256;
//     the plaintext never travels before the agent uses it (the enrollment
//     request carries the hash, and the token is used afterwards as the
//     bearer token, exactly like a configured agent's token);
//   - nothing is granted without a signature: an enrollment becomes an
//     agent only when an owner signs the canonical enrollment document
//     with their passkey (the same flow as the request grants: the
//     document's bytes are served, the page hashes them, the assertion
//     carries the signature);
//   - the approval grants no access by itself: the policy rules still have
//     to name the agent.

package server

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/passkey"

	"golang.org/x/crypto/ssh"
	"golang.org/x/time/rate"
)

const (
	// enrollPending is the state of an enrollment nobody has decided yet.
	enrollPending = "pending"
	// enrollApproved is the state of an enrollment an owner signed.
	enrollApproved = "approved"
	// enrollDenied is the state of an enrollment an admin refused.
	enrollDenied = "denied"
	// enrollExpired is the state of a pending enrollment that was not
	// decided within its window.
	enrollExpired = "expired"
	// enrollRemoved and enrollSuspended are what the status endpoint reports
	// for an approved enrollment whose agent was removed or is suspended.
	enrollRemoved   = "removed"
	enrollSuspended = "suspended"

	// maxPendingEnrollments is the number of pending enrollments the
	// server keeps at once: the next request is refused with 429
	// too_many_pending.
	maxPendingEnrollments = 20
	// enrollRateLimit is the number of enrollment requests one client IP
	// may make in a minute; the next one is refused with 429 rate_limited.
	enrollRateLimit = 5
	// enrollRateWindow is the window of the per-IP rate limit.
	enrollRateWindow = time.Minute
	// enrollRateMaxIPs is the number of client IPs the rate limiter keeps
	// before it evicts the oldest entries.
	enrollRateMaxIPs = 1000
	// enrollTTL is how long a pending enrollment waits for a decision
	// (24 hours). After that it is expired.
	enrollTTL = 24 * time.Hour
	// enrollTokenFingerprintLen is the number of hex characters of the
	// token hash that the audit log and the pending list show.
	enrollTokenFingerprintLen = 12
)

// agentNameRe is the grammar of an agent's name (^[a-z][a-z0-9-]{0,31}$). It
// is the expression of the config validation, so the two cannot differ.
var agentNameRe = config.AgentNameRe

// enrollmentDoc is the exact JSON document an owner signs to approve an
// enrollment. The keys are in exactly this order and the bytes are
// marshalled once and never re-marshalled: the digest of these bytes is
// the WebAuthn challenge.
type enrollmentDoc struct {
	// Version labels the kind of document, as every other signed document
	// carries a version or an action, so an approval of an enrollment can
	// never be read as any other kind.
	Version     string `json:"version"`
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	TokenSHA256 string `json:"token_sha256"`
	ApproverKey string `json:"approver_key"`
	// Labels are the labels the agent asked for (sorted, never null): the
	// owner's signature approves exactly this set (0.3.13).
	Labels      []string `json:"labels"`
	RequestedAt int64    `json:"requested_at"`
}

// enrollmentDocVersion is the version of the enrollment document.
const enrollmentDocVersion = "aja/enrollment/1"

// enrollment is one enrollment request. Document is the exact
// canonical document the owner's passkey signs.
type enrollment struct {
	ID          string
	Name        string
	Description string
	TokenSHA256 string
	ApproverKey string
	// Labels are the requested labels (sorted); they are also in Document.
	Labels      []string
	IP          string
	RequestedAt int64
	ExpiresAt   int64
	State       string
	DecidedBy   string
	DecidedAt   int64
	Assertion   *stateAssertion
	Document    []byte
}

// enrolledAgent is one agent the owners enrolled: from the moment
// it is enrolled it authenticates with its token exactly like a configured
// agent.
type enrolledAgent struct {
	Name        string
	Description string
	TokenSHA256 string
	ApproverKey string
	ApprovedBy  string
	ApprovedAt  int64
	// EnrollmentID is the ID of the enrollment that produced this agent
	//: it is unique to this agent instance, so the remove
	// signature is bound to the exact enrollment and cannot be replayed
	// against a later re-enrolled agent with the same name.
	EnrollmentID string
	Assertion    *stateAssertion
	// Suspended is the suspension record; nil while the agent is
	// active. The suspension lives in the state file (stateEnrolledAgent),
	// so it survives a restart.
	Suspended *stateSuspension
	// DisplayName is the display name; empty means "use the name".
	DisplayName string
	// Labels are the agent's labels (sorted); read them only through
	// agentLabelsLocked, the one place that decides which labels an agent
	// carries (0.3.14 pools add theirs there). LabelsRev counts the owner's
	// changes; LabelsSource is where the set came from (labelSource*).
	Labels       []string
	LabelsRev    int64
	LabelsSource string
	// Pool agents (0.3.14), see stateEnrolledAgent. Inst is the incarnation
	// when it is not "enrolled:<EnrollmentID>"; read it through enrolledInst.
	Pool       string
	PoolID     string
	FleetKeyID string
	AgentKey   string
	Inst       string
	ExpiresAt  int64
}

// enrolledInst returns the incarnation of an enrolled agent: "enrolled:<id>"
// for an agent a person approved, "key:<fingerprint>" for a pool agent.
func enrolledInst(ea *enrolledAgent) string {
	if ea.Inst != "" {
		return ea.Inst
	}
	return enrolledInstOf(ea.EnrollmentID)
}

// enrolledInstOf is the incarnation of the agent a person approved through
// the enrollment with this id.
func enrolledInstOf(enrollmentID string) string { return "enrolled:" + enrollmentID }

// agentSuspended is the 401 error code a suspended agent's token is
// refused with: everywhere agent tokens are accepted.
const agentSuspended = "agent_suspended"

// enrollBody is the body of POST /api/agents/enroll.
type enrollBody struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	TokenSHA256 string `json:"token_sha256"`
	// Token is the agent's own token, sent over TLS like the Authorization
	// header of every later call. aja hashes it, compares the hash with
	// token_sha256 and never stores or logs it: it proves the caller holds
	// the token that the owner is asked to approve.
	Token       string `json:"token"`
	ApproverKey string `json:"approver_key"`
	// Labels are the labels the agent asks for (optional).
	Labels []string `json:"labels"`
}

// enrollmentSummary is one pending enrollment in the list the admins see.
type enrollmentSummary struct {
	ID                     string `json:"id"`
	Name                   string `json:"name"`
	Description            string `json:"description"`
	TokenFingerprint       string `json:"token_fingerprint"`
	ApproverKeyFingerprint string `json:"approver_key_fingerprint,omitempty"`
	// Labels are the labels the agent asks for; approving the join approves
	// exactly these.
	Labels []string `json:"labels"`
	// Rules are the rules of the policy in force that cover an agent by one
	// of those labels: approving the join puts the agent under them. An allow
	// rule means access without approval.
	Rules       []labelRuleRef `json:"rules"`
	IP          string         `json:"ip"`
	RequestedAt int64          `json:"requested_at"`
	ExpiresAt   int64          `json:"expires_at"`
	// CanApprove tells the viewer whether they may approve this
	// enrollment: an owner may (the recovery owner too, and the
	// bootstrap person while the policy has no roles block); an admin may
	// see the list but not approve.
	CanApprove bool `json:"can_approve"`
}

// loadEnrollments rebuilds the enrollment requests and the enrolled agents
// from the state file records.
func loadEnrollments(stored []*stateEnrollment, agents []*stateEnrolledAgent, log *slog.Logger) (map[string]*enrollment, map[string]*enrolledAgent) {
	enrollments := make(map[string]*enrollment, len(stored))
	for _, se := range stored {
		if se == nil || se.ID == "" {
			continue
		}
		state := se.State
		switch state {
		case enrollPending, enrollApproved, enrollDenied, enrollExpired:
		default:
			// An unknown state decides nothing: it is a denied enrollment,
			// never a pending or an approved one.
			log.Warn("enrollment with an unknown state treated as denied", "id", se.ID, "state", se.State)
			state = enrollDenied
		}
		enrollments[se.ID] = &enrollment{
			ID:          se.ID,
			Name:        se.Name,
			Description: se.Description,
			TokenSHA256: se.TokenSHA256,
			ApproverKey: se.ApproverKey,
			Labels:      se.Labels,
			IP:          se.IP,
			RequestedAt: se.RequestedAt,
			ExpiresAt:   se.ExpiresAt,
			State:       state,
			DecidedBy:   se.DecidedBy,
			DecidedAt:   se.DecidedAt,
			Assertion:   se.Assertion,
			Document:    []byte(se.Document),
		}
	}
	enrolled := make(map[string]*enrolledAgent, len(agents))
	for _, sa := range agents {
		if sa == nil || sa.Name == "" {
			continue
		}
		ensureSuspensionID(sa.Suspended)
		enrolled[sa.Name] = &enrolledAgent{
			Name:         sa.Name,
			Description:  sa.Description,
			TokenSHA256:  sa.TokenSHA256,
			ApproverKey:  sa.ApproverKey,
			ApprovedBy:   sa.ApprovedBy,
			ApprovedAt:   sa.ApprovedAt,
			EnrollmentID: sa.EnrollmentID,
			Assertion:    sa.Assertion,
			Suspended:    sa.Suspended,
			DisplayName:  sa.DisplayName,
			Labels:       sa.Labels,
			LabelsRev:    sa.LabelsRev,
			LabelsSource: sa.LabelsSource,
			Pool:         sa.Pool,
			PoolID:       sa.PoolID,
			FleetKeyID:   sa.FleetKeyID,
			AgentKey:     sa.AgentKey,
			Inst:         sa.Inst,
			ExpiresAt:    sa.ExpiresAt,
		}
	}
	return enrollments, enrolled
}

// enrollmentDocsLocked returns the enrollment requests as state file
// records, oldest first (the order is total, so the file is deterministic).
// Caller holds s.mu.
func (s *Server) enrollmentDocsLocked() []*stateEnrollment {
	out := make([]*stateEnrollment, 0, len(s.enrollments))
	for _, enr := range s.enrollments {
		out = append(out, &stateEnrollment{
			ID:          enr.ID,
			Name:        enr.Name,
			Description: enr.Description,
			TokenSHA256: enr.TokenSHA256,
			ApproverKey: enr.ApproverKey,
			Labels:      enr.Labels,
			IP:          enr.IP,
			RequestedAt: enr.RequestedAt,
			ExpiresAt:   enr.ExpiresAt,
			State:       enr.State,
			DecidedBy:   enr.DecidedBy,
			DecidedAt:   enr.DecidedAt,
			Assertion:   enr.Assertion,
			Document:    json.RawMessage(enr.Document),
		})
	}
	slices.SortFunc(out, func(a, b *stateEnrollment) int {
		return cmp.Or(cmp.Compare(a.RequestedAt, b.RequestedAt), cmp.Compare(a.ID, b.ID))
	})
	return out
}

// enrolledAgentsSorted returns the enrolled agents as a list sorted by name
// (the order is total, so the policy ceilings built from it are
// deterministic).
func enrolledAgentsSorted(agents map[string]*enrolledAgent) []*enrolledAgent {
	out := make([]*enrolledAgent, 0, len(agents))
	for _, ea := range agents {
		if ea == nil {
			continue
		}
		out = append(out, ea)
	}
	slices.SortFunc(out, func(a, b *enrolledAgent) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

// enrolledAgentsLocked returns the enrolled agents as a list sorted by name.
// Caller holds s.mu.
func (s *Server) enrolledAgentsLocked() []*enrolledAgent {
	return enrolledAgentsSorted(s.enrolledAgents)
}

// enrolledAgentDocsLocked returns the enrolled agents as state file
// records, by name (the order is total, so the file is deterministic).
// Caller holds s.mu.
func (s *Server) enrolledAgentDocsLocked() []*stateEnrolledAgent {
	names := sortedKeys(s.enrolledAgents)
	out := make([]*stateEnrolledAgent, 0, len(names))
	for _, name := range names {
		ea := s.enrolledAgents[name]
		out = append(out, &stateEnrolledAgent{
			Name:         ea.Name,
			Description:  ea.Description,
			TokenSHA256:  ea.TokenSHA256,
			ApproverKey:  ea.ApproverKey,
			ApprovedBy:   ea.ApprovedBy,
			ApprovedAt:   ea.ApprovedAt,
			EnrollmentID: ea.EnrollmentID,
			Assertion:    ea.Assertion,
			Suspended:    ea.Suspended,
			DisplayName:  ea.DisplayName,
			Labels:       ea.Labels,
			LabelsRev:    ea.LabelsRev,
			LabelsSource: ea.LabelsSource,
			Pool:         ea.Pool,
			PoolID:       ea.PoolID,
			FleetKeyID:   ea.FleetKeyID,
			AgentKey:     ea.AgentKey,
			Inst:         ea.Inst,
			ExpiresAt:    ea.ExpiresAt,
		})
	}
	return out
}

// storedSuspensionMissingID reports whether the loaded state file holds a
// suspension without an id (written by an older version).
func storedSuspensionMissingID(doc *stateDoc) bool {
	for _, a := range doc.EnrolledAgents {
		if a != nil && a.Suspended != nil && a.Suspended.ID == "" {
			return true
		}
	}
	for _, c := range doc.SuspendedConfigAgents {
		if c != nil && c.ID == "" {
			return true
		}
	}
	return false
}

// ensureSuspensionID gives a suspension loaded from an older state file (no
// id) one; it is stored by the next state write. A nil suspension is left.
func ensureSuspensionID(susp *stateSuspension) {
	if susp != nil && susp.ID == "" {
		susp.ID = grant.NewID("sus_")
	}
}

// clientIP returns the IP of the client that made the request.
//
// The peer address (r.RemoteAddr) is the address of the machine that
// opened the connection: behind a proxy (Caddy, ingress-nginx) that is
// the proxy, not the person. When the peer is one of the configured
// trusted proxies, the server believes the X-Forwarded-For header, but
// only the part of it the proxy added: the header is walked from right to
// left (the proxies append to it, the client prepends to it) and the first
// address that is not a trusted proxy is the client's.
//
// A peer that is not a trusted proxy is the client, and its header is
// never believed: a client could write any address in it. The other
// headers (X-Real-IP, Forwarded) are never read.
func (s *Server) clientIP(r *http.Request) string {
	peer := peerIP(r.RemoteAddr)
	if s.cfg == nil || len(s.cfg.TrustedProxies) == 0 {
		// No proxy is trusted: the peer is the client (as before).
		return peer
	}
	trusted := s.cfg.TrustedProxyPrefixes()
	peerAddr, err := netip.ParseAddr(peer)
	if err != nil || !trustedContains(trusted, peerAddr) {
		// The peer is not a trusted proxy: it is the client.
		return peer
	}
	entries := forwardedFor(r.Header.Values("X-Forwarded-For"))
	if n := s.cfg.ProxyHops; n > 0 {
		// proxy_hops: the entry n places from the right is the client's, as
		// the proxies in front of the server appended it. The header is
		// never read further left, where a client could have written.
		if len(entries) < n {
			return peer
		}
		addr, err := netip.ParseAddr(entries[len(entries)-n])
		if err != nil {
			return peer
		}
		return addr.Unmap().String()
	}
	// The peer is a trusted proxy: the X-Forwarded-For header is walked
	// from right to left and the first address that is not a trusted
	// proxy is the client's.
	for i := len(entries) - 1; i >= 0; i-- {
		addr, err := netip.ParseAddr(entries[i])
		if err != nil {
			// A garbage entry is skipped.
			continue
		}
		if trustedContains(trusted, addr) {
			// The address of a trusted proxy is skipped.
			continue
		}
		return addr.Unmap().String()
	}
	// Nothing usable in the header (empty, garbage, or every address a
	// trusted proxy): the peer is the client.
	return peer
}

// peerIP returns the address of the peer that made the request: the host
// part of the remote address (the whole address when it carries no port).
func peerIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

// forwardedFor returns the entries of the X-Forwarded-For header: every
// line of the header, split on the commas, without the empty entries.
func forwardedFor(lines []string) []string {
	var out []string
	for _, line := range lines {
		for _, part := range strings.Split(line, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			out = append(out, part)
		}
	}
	return out
}

// trustedContains reports whether the address is one of the trusted
// proxies. The address is compared unmapped, so an IPv4-mapped IPv6 peer
// (::ffff:10.0.0.5) is the IPv4 address it names.
func trustedContains(trusted []netip.Prefix, addr netip.Addr) bool {
	addr = addr.Unmap()
	return slices.ContainsFunc(trusted, func(p netip.Prefix) bool { return p.Contains(addr) })
}

// tokenFingerprint returns the first 12 hex characters of a token's SHA-256:
// enough to recognise the token in a list, never the token itself.
func tokenFingerprint(tokenSHA256 string) string {
	return tokenSHA256[:min(len(tokenSHA256), enrollTokenFingerprintLen)]
}

// approverKeyFingerprint returns the fingerprint of an approver key
// (SHA-256 of the public key), or "" when there is no key.
func approverKeyFingerprint(key string) string {
	if key == "" {
		return ""
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(key))
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(pub)
}

// enrollRateEntry is one remembered client IP: its *rate.Limiter (one per
// client IP) and the time of its most recent request (the oldest
// entry is the one evicted when the cap is reached).
type enrollRateEntry struct {
	lim  *rate.Limiter
	last time.Time
}

// enrollRateStore holds the per-server rate limiter maps, one map per
// *Server. The store is package-level (one per process) because the Server
// struct cannot carry the field; keying by the server instance keeps the
// limiters separate per server (and per test, since each test builds its
// own server).
var enrollRateStore sync.Map // *Server -> *enrollRateMap

// enrollRateMap is one server's map of client IP to limiter, guarded by mu.
type enrollRateMap struct {
	mu   sync.Mutex
	byIP map[string]enrollRateEntry
}

// rateMapOf returns the server's limiter map of the store.
func rateMapOf(store *sync.Map, s *Server) *enrollRateMap {
	m, _ := store.LoadOrStore(s, &enrollRateMap{byIP: make(map[string]enrollRateEntry)})
	return m.(*enrollRateMap)
}

// inviteRateLimit is the number of invite page views and redeems one client
// IP may make in a minute: higher than enrollment's, since a person retries
// a failed registration, but it still stops token guessing.
const inviteRateLimit = 20

// invitePageRateLimit is the number of GET /invite page views one client IP
// may make in a minute. A view reveals only whether a link is valid (a
// 256-bit token cannot be guessed at this rate) and the invited person's name
// to the holder of that token, so it gets a looser budget of its own: a few
// retries of the redeem can then never lock someone out of seeing the page.
const invitePageRateLimit = 60

// allowInviteRequest applies the per-IP rate limit to POST
// /api/invites/redeem (apart from enrollment's and the page's budgets).
func (s *Server) allowInviteRequest(ip string) bool {
	return s.allowRate("invite:"+ip, inviteRateLimit)
}

// allowInvitePageView applies the looser per-IP limit to GET /invite.
func (s *Server) allowInvitePageView(ip string) bool {
	return s.allowRate("invitepage:"+ip, invitePageRateLimit)
}

// allowRate is the limiter behind both: key is the map key, limit the
// requests per enrollRateWindow.
func (s *Server) allowRate(ip string, limit int) bool {
	return s.allowRateIn(rateMapOf(&enrollRateStore, s), ip, limit)
}

// allowRateIn is allowRate on the limiter map sm (the sign-in starts have
// their own, allowOIDCStart).
func (s *Server) allowRateIn(sm *enrollRateMap, ip string, limit int) bool {
	now := s.Now()
	sm.mu.Lock()
	defer sm.mu.Unlock()
	lim, ok := sm.byIP[ip]
	if !ok {
		lim = enrollRateEntry{
			lim:  rate.NewLimiter(rate.Every(enrollRateWindow/time.Duration(limit)), limit),
			last: now,
		}
		sm.byIP[ip] = lim
		// The map holds one entry per client IP: the oldest entry is
		// evicted, so it cannot grow without bound.
		if len(sm.byIP) > enrollRateMaxIPs {
			evictEnrollRateLocked(sm)
		}
	}
	allow := lim.lim.AllowN(now, 1)
	if allow {
		// Record the request: it makes the entry the newest, and it is the
		// token spend the limit counts.
		lim.last = now
		sm.byIP[ip] = lim
	}
	return allow
}

// evictEnrollRateLocked evicts the oldest remembered client IPs (the one
// whose most recent request is the furthest back, so its window has the
// furthest passed) until at most enrollRateMaxIPs remain. Caller holds
// sm.mu.
func evictEnrollRateLocked(sm *enrollRateMap) {
	type entry struct {
		ip   string
		last time.Time
	}
	var entries []entry
	for ip, e := range sm.byIP {
		entries = append(entries, entry{ip: ip, last: e.last})
	}
	// The oldest entry first: the one with the most time of quietness.
	slices.SortFunc(entries, func(a, b entry) int { return a.last.Compare(b.last) })
	for _, e := range entries {
		if len(sm.byIP) <= enrollRateMaxIPs {
			break
		}
		delete(sm.byIP, e.ip)
	}
}

// enrollmentState returns the effective state of an enrollment: a pending
// enrollment past its expiry is expired.
func (s *Server) enrollmentState(enr *enrollment) string {
	if enr.State == enrollPending && s.Now().Unix() >= enr.ExpiresAt {
		return enrollExpired
	}
	return enr.State
}

// nameTaken reports whether the name is already used by a configured
// agent, an enrolled agent, a person or a pending enrollment. Names
// compare case-insensitively, like the passkey and person checks. Caller
// holds s.mu.
func (s *Server) nameTaken(name string) bool {
	return s.nameTakenExcept(name, "")
}

// nameTakenExcept is nameTaken ignoring the pending enrollment with the
// given ID (the one being approved). Caller holds s.mu.
func (s *Server) nameTakenExcept(name, exceptID string) bool {
	// "<pool>-..." belongs to the pool: a normal join cannot take it.
	if s.poolPrefixReservedLocked(name) {
		return true
	}
	return s.nameTakenRawLocked(name, exceptID)
}

// nameTakenRawLocked is nameTakenExcept without the pool prefix rule.
func (s *Server) nameTakenRawLocked(name, exceptID string) bool {
	if config.ReservedAgentNames[strings.ToLower(name)] {
		return true
	}
	if s.retiredNameLocked(name) {
		return true
	}
	for n := range s.cfg.Agents {
		if strings.EqualFold(n, name) {
			return true
		}
	}
	for n := range s.enrolledAgents {
		if strings.EqualFold(n, name) {
			return true
		}
	}
	if strings.EqualFold(name, s.cfg.BootstrapPerson) || strings.EqualFold(name, s.cfg.RecoveryOwner) {
		return true
	}
	for _, p := range s.people() {
		if strings.EqualFold(p.Person, name) {
			return true
		}
	}
	for _, enr := range s.enrollments {
		if enr.ID != exceptID && s.enrollmentState(enr) == enrollPending && strings.EqualFold(enr.Name, name) {
			return true
		}
	}
	return false
}

// tokenHashInUseLocked reports whether a configured agent or an enrolled
// agent already has the token hash: a token must name exactly one agent.
// Caller holds s.mu.
func (s *Server) tokenHashInUseLocked(hash string) bool {
	if len(s.agentTOK[hash]) > 0 {
		return true
	}
	for _, ea := range s.enrolledAgents {
		if ea.TokenSHA256 == hash {
			return true
		}
	}
	return false
}

// checkAgentIdentities refuses a startup where two agents are not told apart
// by name or token: a configured agent and an enrolled agent with the same
// name (case-insensitively), or a token hash shared between a configured and
// an enrolled agent or between two enrolled agents. Such a state makes
// agentForToken pick one of the agents arbitrarily.
func checkAgentIdentities(c *config.Config, enrolled map[string]*enrolledAgent) error {
	names := sortedKeys(enrolled)
	cfgByHash := map[string]string{}
	for n, a := range c.Agents {
		if prev, ok := cfgByHash[a.TokenSHA256]; !ok || n < prev {
			cfgByHash[a.TokenSHA256] = n
		}
	}
	enrolledByHash := map[string]string{}
	for _, n := range names {
		ea := enrolled[n]
		for cn := range c.Agents {
			if strings.EqualFold(cn, n) {
				return fmt.Errorf("state_file: enrolled agent %q has the same name as the configured agent %q", n, cn)
			}
		}
		if cn, ok := cfgByHash[ea.TokenSHA256]; ok {
			return fmt.Errorf("state_file: enrolled agent %q has the same token as the configured agent %q", n, cn)
		}
		if other, ok := enrolledByHash[ea.TokenSHA256]; ok {
			return fmt.Errorf("state_file: enrolled agents %q and %q have the same token", other, n)
		}
		enrolledByHash[ea.TokenSHA256] = n
	}
	return nil
}

// pendingTokenHashLocked reports whether a pending enrollment asks for the
// token hash. Caller holds s.mu.
func (s *Server) pendingTokenHashLocked(hash string) bool {
	for _, enr := range s.enrollments {
		if s.enrollmentState(enr) == enrollPending && enr.TokenSHA256 == hash {
			return true
		}
	}
	return false
}

// pendingEnrollmentsLocked counts the enrollments that are still pending
// (an expired one does not count). Caller holds s.mu.
func (s *Server) pendingEnrollmentsLocked() int {
	n := 0
	for _, enr := range s.enrollments {
		if s.enrollmentState(enr) == enrollPending {
			n++
		}
	}
	return n
}

// enrollNotAvailable is the one 409 code of the public enrolment when the name
// or the token is in use (a retired name too).
const (
	enrollNotAvailable    = "not_available"
	enrollNotAvailableMsg = "This name or this token cannot be used. Choose another name and a new token."
)

// handleEnroll: POST /api/agents/enroll (public: no session, no token).
// The agent sends its name, a description, its own random token with the
// SHA-256 of it (the token proves that the caller holds it; only the hash is
// stored or logged) and, optionally, its approver key.
func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	// The rate limit comes first: a flood of requests never reaches the
	// validation or the state.
	if !s.allowRate(ip, enrollRateLimit) {
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	var eb enrollBody
	if !readJSONBody(w, r, &eb) {
		return
	}

	// The name: the same grammar as a person or an agent name.
	if !agentNameRe.MatchString(eb.Name) || config.ReservedAgentNames[eb.Name] {
		writeError(w, http.StatusBadRequest, "bad_name")
		return
	}
	// The description: 1-200 bytes of printable ASCII (0x20-0x7E), so bidi,
	// zero-width and line-separator characters cannot reach ntfy or the
	// /agents page.
	if !grant.ValidPrintable(eb.Description, 200) {
		writeError(w, http.StatusBadRequest, "bad_description")
		return
	}
	// The token hash: exactly 64 lower-case hex characters.
	if !validTokenSHA256(eb.TokenSHA256) {
		writeError(w, http.StatusBadRequest, "bad_token_sha256")
		return
	}
	// Proof of the token: the caller sends the token itself, over TLS,
	// and it must hash to token_sha256. Someone who has only seen a hash
	// cannot enrol it under a name of their own. The token is not stored.
	if eb.Token == "" || len(eb.Token) > 1024 {
		writeError(w, http.StatusBadRequest, "token_required")
		return
	}
	if !constantTimeEqual(sha256Hex([]byte(eb.Token)), eb.TokenSHA256) {
		writeError(w, http.StatusBadRequest, "token_mismatch")
		return
	}
	// The approver key: validated exactly like the config's approver_key.
	if eb.ApproverKey != "" {
		if err := config.ValidateApproverKey(eb.ApproverKey); err != nil {
			writeError(w, http.StatusBadRequest, "bad_approver_key")
			return
		}
	}

	// The labels the agent asks for: well formed, at most 16, sorted. An
	// owner sees them in Waiting to join and signs exactly this set.
	labels, lerr := joinLabels(eb.Labels)
	if lerr != nil {
		writeError(w, http.StatusBadRequest, "bad_labels")
		return
	}

	now := s.Now()
	id := grant.NewID("enr_")
	requestedAt := now.Unix()
	expiresAt := requestedAt + int64(enrollTTL/time.Second)
	// The canonical document: marshalled once, never re-marshalled. Its
	// digest is the challenge the owner's passkey signs.
	doc, err := json.Marshal(enrollmentDoc{
		Version:     enrollmentDocVersion,
		ID:          id,
		Name:        eb.Name,
		Description: eb.Description,
		TokenSHA256: eb.TokenSHA256,
		ApproverKey: eb.ApproverKey,
		Labels:      labelsOrEmpty(labels),
		RequestedAt: requestedAt,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}

	s.mu.Lock()
	// At most maxPendingEnrollments enrollments wait for a decision.
	if s.pendingEnrollmentsLocked() >= maxPendingEnrollments {
		s.mu.Unlock()
		writeError(w, http.StatusTooManyRequests, "too_many_pending")
		return
	}
	// The name must be free: no agent, no person, no pending enrollment.
	// A retired name answers like a name in use: the caller is not signed
	// in, and the list is not theirs to read.
	// The token hash must be new too: a token names exactly one agent, so a
	// hash that a configured or enrolled agent has (or that another pending
	// enrollment asks for) is refused. The refusals have one code and one
	// body, so the answer does not say whether the name or the token was
	// the cause. Names are not secret; this does not hide that a name is taken.
	if s.nameTaken(eb.Name) || s.tokenHashInUseLocked(eb.TokenSHA256) || s.pendingTokenHashLocked(eb.TokenSHA256) {
		s.mu.Unlock()
		writeErrorMsg(w, http.StatusConflict, enrollNotAvailable, enrollNotAvailableMsg)
		return
	}
	// A pause stops new join requests too. The check comes last, so a junk
	// body still gets its 400 and an anonymous caller learns the state of aja
	// only from a well-formed request. These are not audited: the caller has
	// no identity yet, and the rate limit above bounds them.
	if s.refusePausedLocked(w) {
		s.mu.Unlock()
		return
	}
	enr := &enrollment{
		ID:          id,
		Name:        eb.Name,
		Description: eb.Description,
		TokenSHA256: eb.TokenSHA256,
		ApproverKey: eb.ApproverKey,
		Labels:      labels,
		IP:          ip,
		RequestedAt: requestedAt,
		ExpiresAt:   expiresAt,
		State:       enrollPending,
		Document:    doc,
	}
	s.enrollments[id] = enr
	if err := s.writeState(); err != nil {
		delete(s.enrollments, id)
		s.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	name, description := enr.Name, enr.Description
	// The audit line: the name, the IP and the token's fingerprint (never
	// the token). Written under the lock, in order with the decision.
	_ = s.audit.Append(AuditEvent{
		Event:            "agent_enroll_requested",
		ID:               id,
		Agent:            eb.Name,
		AgentInst:        enrolledInstOf(id),
		IP:               strPtr(ip),
		Peer:             strPtr(peerIP(r.RemoteAddr)),
		Client:           sanitizeClient(r.Header.Get(clientHeader)),
		TokenFingerprint: strPtr(tokenFingerprint(eb.TokenSHA256)),
		Labels:           labelsPtr(labels),
	})
	s.mu.Unlock()

	// The owners are notified, like a request that needs a decision.
	s.notifyEnrollmentRequested(name, description)

	writeJSON(w, http.StatusAccepted, map[string]string{"id": id, "status": enrollPending})
}

// validTokenSHA256 reports whether the token hash is exactly 64 lower-case
// hex characters.
func validTokenSHA256(hash string) bool {
	if len(hash) != 64 {
		return false
	}
	if _, err := hex.DecodeString(hash); err != nil {
		return false
	}
	return hash == strings.ToLower(hash)
}

// handleEnrollStatus: GET /api/agents/enroll/{id} (the agent's bearer
// token). The agent may only read its own enrollment: the SHA-256 of the
// presented token must equal the enrollment's token_sha256 (compared in
// constant time). Every other case is 404: the answer never reveals
// whether the id exists.
func (s *Server) handleEnrollStatus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	presented := sha256Hex([]byte(bearerToken(r)))

	s.mu.Lock()
	enr, ok := s.enrollments[id]
	if !ok {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if !constantTimeEqual(presented, enr.TokenSHA256) {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	status := s.enrollmentState(enr)
	if status == enrollApproved {
		// An approved enrollment reports the agent's current status, so a
		// polling agent learns that it was suspended or removed.
		ea, ok := s.enrolledAgents[enr.Name]
		switch {
		case !ok || ea.EnrollmentID != enr.ID:
			status = enrollRemoved
		case ea.Suspended != nil:
			status = enrollSuspended
		}
	}
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]string{"id": id, "status": status})
}

// bearerToken returns the bearer token of the request ("" when there is
// none).
func bearerToken(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if len(auth) < 8 || auth[:7] != "Bearer " {
		return ""
	}
	return auth[7:]
}

// handleListEnrollments: GET /api/agents/enrollments (session, admin and
// above). Lists the pending enrollments. Each entry carries can_approve:
// whether the viewer may approve it.
func (s *Server) handleListEnrollments(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	s.mu.Lock()
	if !s.canManageEnrollmentsLocked(person) {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "not_an_admin")
		return
	}
	// The list says who may approve the enrollments it carries:
	// an owner may, an admin may not (the Inbox shows the enrollment in
	// "Needs you" for the people who may approve it).
	canApprove := s.enrollmentOwnerLocked(person)
	out := make([]enrollmentSummary, 0, len(s.enrollments))
	for _, enr := range s.enrollments {
		if s.enrollmentState(enr) != enrollPending {
			continue
		}
		out = append(out, enrollmentSummary{
			ID:                     enr.ID,
			Name:                   enr.Name,
			Description:            enr.Description,
			TokenFingerprint:       tokenFingerprint(enr.TokenSHA256),
			ApproverKeyFingerprint: approverKeyFingerprint(enr.ApproverKey),
			Labels:                 labelsOrEmpty(enr.Labels),
			Rules:                  s.rulesCoveringLabelsLocked(enr.Labels),
			IP:                     enr.IP,
			RequestedAt:            enr.RequestedAt,
			ExpiresAt:              enr.ExpiresAt,
			CanApprove:             canApprove,
		})
	}
	s.mu.Unlock()
	slices.SortFunc(out, func(a, b enrollmentSummary) int {
		return cmp.Or(cmp.Compare(a.RequestedAt, b.RequestedAt), cmp.Compare(a.ID, b.ID))
	})
	writeJSON(w, http.StatusOK, out)
}

// handleEnrollmentDocument: GET /api/agents/enrollments/{id}/document
// (session, admin and above). Returns the exact bytes of the canonical
// enrollment document: the page hashes them and the owner's passkey signs
// that hash.
func (s *Server) handleEnrollmentDocument(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	s.mu.Lock()
	if !s.canManageEnrollmentsLocked(person) {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "not_an_admin")
		return
	}
	enr, exists := s.enrollments[id]
	if !exists {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	doc := enr.Document
	state := s.enrollmentState(enr)
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Aja-State", state)
	_, _ = w.Write(doc)
}

// handleApproveEnrollment: POST /api/agents/enrollments/{id}/approve
// (session, owner + passkey assertion). The assertion's challenge is the
// SHA-256 of the canonical enrollment document. The passkey must be the
// session person's own passkey: the decider is the passkey's person, and
// only an owner may approve.
func (s *Server) handleApproveEnrollment(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	var ab assertionBody
	if !readJSONBody(w, r, &ab) {
		return
	}
	a := &passkey.Assertion{
		CredentialID:      ab.CredentialID,
		ClientDataJSON:    ab.ClientDataJSON,
		AuthenticatorData: ab.AuthenticatorData,
		Signature:         ab.Signature,
	}

	id := r.PathValue("id")
	s.mu.Lock()
	enr, exists := s.enrollments[id]
	if !exists {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if s.enrollmentState(enr) != enrollPending {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "not_pending")
		return
	}
	// A paused aja admits no new agent: approving the join request waits for
	// the resume (denying it still works).
	if s.refusePausedLocked(w) {
		s.mu.Unlock()
		return
	}
	// Only an owner may approve an enrollment. While the policy in force
	// has no roles block there is no owner at all, so the bootstrap
	// person is the owner for this purpose.
	if !s.enrollmentOwnerLocked(person) {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "not_an_owner")
		return
	}
	doc := enr.Document
	pk := s.passkeys.CredentialID(ab.CredentialID)
	if pk != nil {
		c := *pk
		pk = &c
	}
	s.mu.Unlock()

	if pk == nil {
		writeError(w, http.StatusBadRequest, passkey.ErrUnknownCredential)
		return
	}
	// The challenge is the SHA-256 of the exact document bytes.
	digest := sha256.Sum256(doc)
	counter, err := passkey.VerifyCounter(pk, a, digest[:], s.origin, s.cfg.RPID)
	if err != nil {
		code := passkey.Code(err)
		if code == "" {
			code = "bad_request"
		}
		writeError(w, http.StatusBadRequest, code)
		return
	}
	// The passkey must be the session person's own passkey: the owner
	// decides with their own key and with nobody else's. The decider is
	// the owner of that passkey (pk.Person), exactly like the request
	// approval, where the decider is the passkey's person.
	if pk.Person != person {
		writeError(w, http.StatusForbidden, "not_your_passkey")
		return
	}

	if h := s.verifyTestHook; h != nil {
		h()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.sessionValidLocked(r, person) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	// The passkey that was verified must still exist, unchanged.
	if cur := s.passkeys.CredentialID(ab.CredentialID); cur == nil || cur.Person != pk.Person || cur.PublicKeySPKI != pk.PublicKeySPKI {
		writeError(w, http.StatusForbidden, passkey.ErrUnknownCredential)
		return
	}
	// Re-check under the lock: a concurrent decision may have won.
	enr, exists = s.enrollments[id]
	if !exists {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if s.enrollmentState(enr) != enrollPending {
		writeError(w, http.StatusConflict, "not_pending")
		return
	}
	if s.refusePausedLocked(w) {
		return
	}
	// The owner check runs on the passkey's person: only an owner may
	// approve an enrollment.
	if !s.enrollmentOwnerLocked(pk.Person) {
		writeError(w, http.StatusForbidden, "not_an_owner")
		return
	}
	// Checked before the passkey counter is spent, so a refusal here costs the
	// owner nothing. The labels come out of the bytes the passkey signed, never from a
	// second copy: a stored set that differs from the signed document is a
	// bug, so the join is refused rather than approved with other labels.
	signedLabels, lok := labelsOfEnrollmentDoc(enr.Document)
	if !lok || !sameLabels(signedLabels, enr.Labels) {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	if code := s.acceptCounterLocked(pk.CredentialID, counter); code != "" {
		writeError(w, http.StatusForbidden, code)
		return
	}
	// The name and the token hash were free when the enrollment was
	// requested: re-check both, a person, an agent or a config change may
	// have taken them since. An agent never replaces another one.
	if s.retiredNameLocked(enr.Name) {
		writeErrorMsg(w, http.StatusConflict, "name_retired", retiredNameMessage)
		return
	}
	if s.nameTakenExcept(enr.Name, enr.ID) {
		writeErrorMsg(w, http.StatusConflict, "name_taken", agentNameTaken)
		return
	}
	if s.tokenHashInUseLocked(enr.TokenSHA256) {
		writeError(w, http.StatusConflict, "token_taken")
		return
	}
	now := s.Now()
	prev := *enr
	enr.State = enrollApproved
	enr.DecidedBy = pk.Person
	enr.DecidedAt = now.Unix()
	enr.Assertion = &stateAssertion{
		CredentialID:      ab.CredentialID,
		ClientDataJSON:    ab.ClientDataJSON,
		AuthenticatorData: ab.AuthenticatorData,
		Signature:         ab.Signature,
	}
	// The enrollment becomes an agent: from now on it authenticates with
	// its token exactly like a configured agent.
	s.enrolledAgents[enr.Name] = &enrolledAgent{
		Name:         enr.Name,
		Description:  enr.Description,
		TokenSHA256:  enr.TokenSHA256,
		ApproverKey:  enr.ApproverKey,
		ApprovedBy:   pk.Person,
		ApprovedAt:   enr.DecidedAt,
		EnrollmentID: enr.ID,
		Assertion:    enr.Assertion,
		// The labels of the signed document: approving the join approves
		// exactly this set. The join request is the only source today;
		// 0.3.14 pools add theirs here, with their own source.
		Labels:       signedLabels,
		LabelsSource: labelSourceJoin,
	}
	if err := s.writeState(); err != nil {
		// Nothing changed: the enrollment is pending again, no agent exists.
		*enr = prev
		delete(s.enrolledAgents, enr.Name)
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	_ = s.audit.Append(AuditEvent{
		Event:          "agent_enrolled",
		ID:             enr.ID,
		Agent:          enr.Name,
		AgentInst:      enrolledInstOf(enr.ID),
		Person:         strPtr(pk.Person),
		CredentialName: strPtr(pk.Name),
		Labels:         labelsPtr(signedLabels),
	})
	writeJSON(w, http.StatusOK, map[string]string{"id": enr.ID, "status": enrollApproved})
}

// handleDenyEnrollment: POST /api/agents/enrollments/{id}/deny (session,
// admin and above, no passkey: a denial grants nothing).
func (s *Server) handleDenyEnrollment(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	s.mu.Lock()
	if !s.sessionValidLocked(r, person) {
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	enr, exists := s.enrollments[id]
	if !exists {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if !s.canManageEnrollmentsLocked(person) {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "not_an_admin")
		return
	}
	if s.enrollmentState(enr) != enrollPending {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "not_pending")
		return
	}
	now := s.Now()
	prev := *enr
	enr.State = enrollDenied
	enr.DecidedBy = person
	enr.DecidedAt = now.Unix()
	if err := s.writeState(); err != nil {
		*enr = prev
		s.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	_ = s.audit.Append(AuditEvent{
		Event:          "agent_enroll_denied",
		ID:             enr.ID,
		Agent:          enr.Name,
		AgentInst:      enrolledInstOf(enr.ID),
		Person:         strPtr(person),
		CredentialName: strPtr(person),
	})
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{"id": enr.ID, "status": enrollDenied})
}

// enrollmentOwnerLocked reports whether the person may approve an
// enrollment: an owner of the policy in force (or the recovery owner), or
// the bootstrap person while the policy has no roles block (there is no
// owner then). Caller holds s.mu.
func (s *Server) enrollmentOwnerLocked(person string) bool {
	if person == "" {
		return false
	}
	if s.isOwner(person) {
		return true
	}
	return !s.currentPolicy().HasRoles() && person == s.cfg.BootstrapPerson
}

// canManageEnrollmentsLocked reports whether the person may see and deny
// the enrollments: an admin (an owner is an admin too), or the bootstrap
// person while the policy has no roles block (there is no admin then).
// Caller holds s.mu.
func (s *Server) canManageEnrollmentsLocked(person string) bool {
	if person == "" {
		return false
	}
	if s.isAdmin(person) {
		return true
	}
	return !s.currentPolicy().HasRoles() && person == s.cfg.BootstrapPerson
}

// ownerPersonsLocked returns the people who may approve an enrollment: the
// owners of the policy in force, the recovery owner and, while the policy
// has no roles block, the bootstrap person. Caller holds s.mu.
func (s *Server) ownerPersonsLocked() []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	for _, o := range s.currentPolicy().Owners() {
		add(o)
	}
	add(s.cfg.RecoveryOwner)
	if !s.currentPolicy().HasRoles() {
		add(s.cfg.BootstrapPerson)
	}
	slices.Sort(out)
	return out
}

// notifyEnrollmentRequested sends the ntfy push for a new enrollment
// request: the personal channel of every owner.
func (s *Server) notifyEnrollmentRequested(name, description string) {
	s.mu.Lock()
	targets := s.ntfyRecipients("join_request", s.ownerPersonsLocked())
	s.mu.Unlock()
	if len(targets) == 0 {
		return
	}
	body := fmt.Sprintf("%s asked to join as an agent", name)
	if description != "" {
		body += ": " + description
	}
	go s.ntfyPost(targets, "aja: agent enrollment requested", s.cfg.PublicURL+"/agents#waiting", "high", body)
}
