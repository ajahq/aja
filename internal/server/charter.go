// Charters: bounded authority for a supervisor agent,
// approved by humans with a domain-separated passkey signature.

package server

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/passkey"
	"github.com/ajahq/aja/internal/policy"
)

// charterState is the state of one charter.
type charterState string

const (
	charterPending charterState = "pending"
	charterActive  charterState = "active"
	charterDenied  charterState = "denied"
	charterRevoked charterState = "revoked"
	charterExpired charterState = "expired"
	// charterLapsed is a charter that nobody decided within the approval
	// window.
	charterLapsed charterState = "lapsed"
)

// validCharterState reports whether st is a state a charter can be in.
func validCharterState(st charterState) bool {
	switch st {
	case charterPending, charterActive, charterDenied, charterRevoked, charterExpired, charterLapsed:
		return true
	}
	return false
}

// charterBy is who approved or revoked a charter.
type charterBy struct {
	Person  string `json:"person,omitempty"`
	Passkey string `json:"passkey,omitempty"`
}

// charter is one stored charter. Bytes is the exact JSON
// document that was signed by the approver; it is never re-marshalled.
type charter struct {
	ID         string
	Supervisor string
	// SupervisorInst is the incarnation of the supervisor when it asked for
	// the charter (persisted; a charter from before 0.3.12 gets the
	// supervisor's current incarnation when the state loads).
	SupervisorInst string
	Rules          []string
	MaxWorkers     int
	CreatedAt      int64
	ExpiresAt      int64
	PolicyVersion  int
	Reason         string
	State          charterState
	RevokedBy      *string
	// ApprovedBy is who approved the charter. Old state files also hold the
	// denier here on a denied charter; DeniedBy is the field for it now.
	ApprovedBy *charterBy
	DeniedBy   *charterBy
	Bytes      []byte
	// Workers is the charter's delegated workers; only the
	// SHA-256 of each worker's token is stored.
	Workers []workerEntry
}

// charterDoc is the exact JSON document marshalled for a charter: keys in
// exactly this order.
type charterDoc struct {
	Version       string   `json:"version"`
	ID            string   `json:"id"`
	Supervisor    string   `json:"supervisor"`
	Rules         []string `json:"rules"`
	MaxWorkers    int      `json:"max_workers"`
	CreatedAt     int64    `json:"created_at"`
	ExpiresAt     int64    `json:"expires_at"`
	PolicyVersion int      `json:"policy_version"`
	Reason        string   `json:"reason"`
}

// charterApprovalWindow is the 1-hour window for approving a pending charter.
const charterApprovalWindow = int64(3600)

// charterPendingExpired reports whether a pending charter is past its
// approval window.
func charterPendingExpired(ch *charter, now int64) bool {
	return now >= ch.CreatedAt+charterApprovalWindow
}

// charterLive reports whether the charter carries authority now: active, not
// past its expiry, and made under the policy in force. A new policy version
// revokes every charter, so a charter of another version is one whose
// revocation was lost (a failed state write before a restart). Every use of
// a charter's authority goes through here. Caller holds s.mu.
func (s *Server) charterLive(ch *charter, now int64) bool {
	return ch.State == charterActive && now < ch.ExpiresAt && ch.PolicyVersion == s.ps.version &&
		s.charterSupervisorCurrentLocked(ch)
}

// charterSupervisorCurrentLocked reports whether the supervisor that asked
// for the charter is still the same incarnation: a replaced token or a name
// enrolled again does not inherit the charter. A charter with no incarnation
// has none to match: at load, a live charter of a supervisor that exists gets
// the supervisor's current one and one whose supervisor is gone is revoked
// (migrateLegacyConfigInstLocked), so "" never carries authority. Caller holds
// s.mu.
func (s *Server) charterSupervisorCurrentLocked(ch *charter) bool {
	if ch.SupervisorInst == "" {
		return false
	}
	return s.agentIdentityLocked(ch.Supervisor) == ch.SupervisorInst
}

// charterStateNow is the state of the charter as of now, the one place that
// derives it: a stored state that has lapsed (an undecided charter past the
// approval window, an expired one) or lost its policy is reported as what
// the sweep will store. Caller holds s.mu.
func (s *Server) charterStateNow(ch *charter, now int64) charterState {
	switch ch.State {
	case charterPending:
		if ch.PolicyVersion != s.ps.version || !s.charterSupervisorCurrentLocked(ch) {
			return charterRevoked
		}
		if charterPendingExpired(ch, now) {
			return charterLapsed
		}
	case charterActive:
		if ch.PolicyVersion != s.ps.version || !s.charterSupervisorCurrentLocked(ch) {
			return charterRevoked
		}
		if now >= ch.ExpiresAt {
			return charterExpired
		}
	}
	return ch.State
}

// maxPendingChartersPerAgent is how many charters of one supervisor
// incarnation may wait for a decision at the same time.
const maxPendingChartersPerAgent = 5

// tooManyChartersCode is the 429 code of that limit.
const tooManyChartersCode = "too_many_open_charters"

// charterRetention is how long a lapsed charter (nobody decided it in its
// approval window) is kept after the window, for the person who wants to see
// it, before the sweep deletes it.
const charterRetention = time.Hour

// charterRequestBody is the body of POST /api/charters.
type charterRequestBody struct {
	Rules      []string `json:"rules"`
	MaxWorkers int      `json:"max_workers"`
	Hours      int      `json:"hours"`
	Reason     string   `json:"reason"`
}

// loadCharters parses the charters section of the state file and returns
// them keyed by ID.
func loadCharters(list []*stateCharter) map[string]*charter {
	out := map[string]*charter{}
	for _, sc := range list {
		if sc == nil || sc.ID == "" {
			continue
		}
		// A state this version does not know is not trusted as active: the
		// charter loads as revoked.
		state := charterState(sc.State)
		if !validCharterState(state) {
			state = charterRevoked
		}
		ch := &charter{
			ID:             sc.ID,
			Supervisor:     sc.Supervisor,
			SupervisorInst: sc.SupervisorInst,
			Rules:          sc.Rules,
			MaxWorkers:     sc.MaxWorkers,
			CreatedAt:      sc.CreatedAt,
			ExpiresAt:      sc.ExpiresAt,
			PolicyVersion:  sc.PolicyVersion,
			Reason:         sc.Reason,
			State:          state,
			RevokedBy:      sc.RevokedBy,
			ApprovedBy:     sc.ApprovedBy,
			DeniedBy:       sc.DeniedBy,
			Bytes:          sc.Bytes,
			Workers:        sc.Workers,
		}
		// Old files stored the denier in ApprovedBy.
		if ch.State == charterDenied && ch.DeniedBy == nil && ch.ApprovedBy != nil {
			ch.DeniedBy, ch.ApprovedBy = ch.ApprovedBy, nil
		}
		out[sc.ID] = ch
	}
	return out
}

// handleCreateCharter: POST /api/charters (agent token).
func (s *Server) handleCreateCharter(w http.ResponseWriter, r *http.Request) {
	caller := s.callerOf(r)
	agent, ok, suspended := s.authenticate(r)
	if !ok {
		if suspended {
			writeError(w, http.StatusUnauthorized, agentSuspended)
			return
		}
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if s.refuseIfPaused(w, agent, "", caller) {
		return
	}
	if s.refuseIfOverRate(w, agent, "charter", caller) {
		return
	}
	// refuse answers a refused charter and audits it (L2), coalesced like
	// every refusal. It is called with s.mu released.
	refuse := func(status int, code string) {
		s.auditRefusal(AuditEvent{
			Event:     AuditEventCharterRefused,
			Agent:     agent,
			AgentInst: s.agentIdentity(agent),
			IP:        caller.ipPtr(),
			Peer:      caller.peerPtr(),
			Client:    caller.Client,
			Error:     strPtr(code),
		}, code)
		writeError(w, status, code)
	}

	// The agent must have an approver_key and must not be a worker.
	if strings.Contains(agent, "/") {
		refuse(http.StatusForbidden, "not_a_supervisor")
		return
	}
	s.mu.Lock()
	// The agent must have an approver key (the configured one, or the one
	// of an enrolled agent) and must not be a worker.
	hasApproverKey := s.agentApproverKey(agent) != ""
	s.mu.Unlock()
	if !hasApproverKey {
		refuse(http.StatusForbidden, "not_a_supervisor")
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		refuse(http.StatusBadRequest, "bad_request")
		return
	}
	var cb charterRequestBody
	if err := json.Unmarshal(body, &cb); err != nil {
		refuse(http.StatusBadRequest, "bad_request")
		return
	}

	// Validate: max_workers 1–100, hours 1–24, rules non-empty and unique,
	// reason 1-500 printable ASCII characters, like a request reason.
	if cb.MaxWorkers < 1 || cb.MaxWorkers > 100 {
		refuse(http.StatusBadRequest, "bad_request")
		return
	}
	if cb.Hours < 1 || cb.Hours > 24 {
		refuse(http.StatusBadRequest, "bad_request")
		return
	}
	if len(cb.Rules) == 0 {
		refuse(http.StatusBadRequest, "bad_request")
		return
	}
	seen := make(map[string]bool, len(cb.Rules))
	for _, rule := range cb.Rules {
		if seen[rule] {
			refuse(http.StatusBadRequest, "bad_request")
			return
		}
		seen[rule] = true
	}
	if !grant.ValidPrintable(cb.Reason, 500) {
		refuse(http.StatusBadRequest, grant.ErrBadReason)
		return
	}

	if decisionGapHook != nil {
		decisionGapHook("charter_create")
	}
	s.mu.Lock()
	// The lock was released since the first check: the supervisor must still
	// exist, be active and hold an approver key, or a suspension that
	// revoked its charters would be followed by a fresh pending one.
	if !s.agentActiveLocked(agent) || s.agentApproverKey(agent) == "" {
		s.mu.Unlock()
		refuse(http.StatusForbidden, "not_a_supervisor")
		return
	}
	// Step 1: every rule must exist in the current policy as an approve rule.
	rules := make(map[string]*policy.Rule, len(cb.Rules))
	for _, ruleName := range cb.Rules {
		var found *policy.Rule
		for i := range s.ps.model.Rules {
			pr := &s.ps.model.Rules[i]
			if pr.Name != ruleName || pr.Decision == "deny" || pr.Decision == "allow" {
				continue
			}
			found = pr
			break
		}
		if found == nil {
			s.mu.Unlock()
			refuse(http.StatusBadRequest, "unknown_rule")
			return
		}
		rules[ruleName] = found
	}
	// Step 2: the supervisor must be in each rule's agents (exactly or "*").
	for _, ruleName := range cb.Rules {
		if !charterRuleCoversAgent(rules[ruleName].Agents, agent, s.agentLabelsLocked(agent)) {
			s.mu.Unlock()
			refuse(http.StatusForbidden, "not_in_rule")
			return
		}
	}

	now := s.Now()
	// At most maxPendingChartersPerAgent charters wait for a decision per
	// supervisor incarnation (M5): a loop cannot fill the state or the
	// approvers' phones.
	pendingNow := 0
	for _, ch := range s.charters {
		if ch.Supervisor == agent && ch.SupervisorInst == s.agentIdentityLocked(agent) && s.charterStateNow(ch, now.Unix()) == charterPending {
			pendingNow++
		}
	}
	if pendingNow >= maxPendingChartersPerAgent {
		s.mu.Unlock()
		s.auditRefusal(AuditEvent{
			Event: AuditEventCharterRefused, Agent: agent, AgentInst: s.agentIdentity(agent),
			IP: caller.ipPtr(), Peer: caller.peerPtr(), Client: caller.Client, Error: strPtr(tooManyChartersCode),
		}, tooManyChartersCode)
		writeTooMany(w, tooManyChartersCode, "You have "+strconv.Itoa(maxPendingChartersPerAgent)+" charters waiting for a decision. Wait for them to be decided or to lapse, then ask again.", 60)
		return
	}
	id := grant.NewID("chr_")
	created := now.Unix()
	expires := created + int64(cb.Hours)*3600
	supInst := s.agentIdentityLocked(agent)
	doc := charterDoc{
		Version:       "aja-poc/charter/1",
		ID:            id,
		Supervisor:    agent,
		Rules:         cb.Rules,
		MaxWorkers:    cb.MaxWorkers,
		CreatedAt:     created,
		ExpiresAt:     expires,
		PolicyVersion: s.ps.version,
		Reason:        cb.Reason,
	}
	bytes, err := json.Marshal(doc)
	if err != nil {
		s.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}

	if s.refusePausedLocked(w) {
		s.mu.Unlock()
		return
	}
	ch := &charter{
		ID:             id,
		Supervisor:     agent,
		SupervisorInst: supInst,
		Rules:          cb.Rules,
		MaxWorkers:     cb.MaxWorkers,
		CreatedAt:      created,
		ExpiresAt:      expires,
		PolicyVersion:  s.ps.version,
		Reason:         cb.Reason,
		State:          charterPending,
		Bytes:          bytes,
	}
	s.charters[id] = ch
	if err := s.writeState(); err != nil {
		s.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	s.mu.Unlock()

	_ = s.audit.Append(AuditEvent{
		Event:     "charter_requested",
		ID:        id,
		Agent:     agent,
		AgentInst: supInst,
		IP:        caller.ipPtr(),
		Peer:      caller.peerPtr(),
		Client:    caller.Client,
	})

	s.notifyCharterRequested(id, agent)

	writeJSON(w, http.StatusCreated, map[string]string{"id": id, "state": string(charterPending)})
}

// charterRuleCoversAgent reports whether the rule's agents list contains the
// agent exactly or "*".
func charterRuleCoversAgent(agents []string, agent string, labels []string) bool {
	for _, a := range agents {
		if a == agent || a == "*" {
			return true
		}
		if l, ok := policy.EntryLabel(a); ok {
			for _, x := range labels {
				if x == l {
					return true
				}
			}
		}
	}
	return false
}

// notifyCharterRequested sends the ntfy push for a new charter request:
// title "aja: charter requested", priority "high", click "/charters/<id>".
// Recipients: the global channel plus the personal channels of every person
// allowed to approve the charter — the same policyApprover check the charter
// approve handler uses.
func (s *Server) notifyCharterRequested(id, agent string) {
	s.mu.Lock()
	// One push per supervisor incarnation per minute (M5): the charters
	// are all audited and listed, the phones are not flooded.
	key := agent + "\x00" + s.agentIdentityLocked(agent)
	if last, ok := s.charterNotifiedAt[key]; ok && s.Now().Sub(last) < refusalWindowLen {
		s.mu.Unlock()
		return
	}
	if s.charterNotifiedAt == nil || len(s.charterNotifiedAt) > refusalKeyCap {
		s.charterNotifiedAt = make(map[string]time.Time)
	}
	s.charterNotifiedAt[key] = s.Now()
	s.charterPushes++
	var persons []string
	for _, p := range s.people() {
		if s.policyApprover(p.Person) {
			persons = append(persons, p.Person)
		}
	}
	targets := s.ntfyRecipients("charter_requested", persons)
	s.mu.Unlock()
	if len(targets) == 0 {
		return
	}
	go s.ntfyPost(targets, "aja: charter requested", s.cfg.PublicURL+"/charters/"+id, "high",
		fmt.Sprintf("%s requested a charter", agent))
}

// handleGetCharterDocument: GET /api/charters/{id}/document. Returns the
// exact bytes (application/json) for a session or the supervisor's agent
// token.
func (s *Server) handleGetCharterDocument(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.mu.Lock()
	ch, exists := s.charters[id]
	s.mu.Unlock()
	if !exists {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}

	// Authorize: session or the supervisor's agent token.
	if token := s.sessionToken(r); token != "" {
		// Session auth.
		s.mu.Lock()
		valid := false
		if se, ok := s.sessions[s.sessionKey(token)]; ok {
			valid = s.sessionLiveLocked(se)
		}
		s.mu.Unlock()
		if !valid {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
	} else {
		agent, ok, suspended := s.authenticate(r)
		if suspended {
			writeError(w, http.StatusUnauthorized, agentSuspended)
			return
		}
		if !ok || agent != ch.Supervisor {
			writeError(w, http.StatusNotFound, "not_found")
			return
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(ch.Bytes)
}

// charterSummary is one charter in the list response.
type charterSummary struct {
	ID            string     `json:"id"`
	Supervisor    string     `json:"supervisor"`
	Rules         []string   `json:"rules"`
	MaxWorkers    int        `json:"max_workers"`
	CreatedAt     int64      `json:"created_at"`
	ExpiresAt     int64      `json:"expires_at"`
	PolicyVersion int        `json:"policy_version"`
	Reason        string     `json:"reason"`
	State         string     `json:"state"`
	RevokedBy     *string    `json:"revoked_by,omitempty"`
	ApprovedBy    *charterBy `json:"approved_by,omitempty"`
	DeniedBy      *charterBy `json:"denied_by,omitempty"`
	// Workers is the live worker names
	// (without the supervisor prefix) and Hours is the charter length in
	// hours (expires_at - created_at).
	Workers []string `json:"workers"`
	Hours   int      `json:"hours"`
}

// charterSummaryOf builds the summary of one charter from its typed record
// (the caller holds s.mu).
func (s *Server) charterSummaryOf(ch *charter) charterSummary {
	workers := make([]string, 0, len(ch.Workers))
	for _, wkr := range ch.Workers {
		workers = append(workers, wkr.Name)
	}
	return charterSummary{
		ID:            ch.ID,
		Supervisor:    ch.Supervisor,
		Rules:         ch.Rules,
		MaxWorkers:    ch.MaxWorkers,
		CreatedAt:     ch.CreatedAt,
		ExpiresAt:     ch.ExpiresAt,
		PolicyVersion: ch.PolicyVersion,
		Reason:        ch.Reason,
		State:         string(s.charterStateNow(ch, s.Now().Unix())),
		RevokedBy:     ch.RevokedBy,
		ApprovedBy:    ch.ApprovedBy,
		DeniedBy:      ch.DeniedBy,
		Workers:       workers,
		Hours:         int((ch.ExpiresAt - ch.CreatedAt) / 3600),
	}
}

// handleListCharters: GET /api/charters (session). Lists all charters; agents
// get theirs only.
func (s *Server) handleListCharters(w http.ResponseWriter, r *http.Request) {
	// A session lists every charter, an agent token only that agent's own
	// charters. The session is checked without writing a response
	// (requireSession writes one), so the agent path can still answer:
	// every path writes exactly one response.
	if s.sessionValid(r) {
		s.mu.Lock()
		var out []charterSummary
		for _, ch := range s.charters {
			out = append(out, s.charterSummaryOf(ch))
		}
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, charterList(out))
		return
	}
	// Not a session: try the agent token (get theirs only).
	agent, ok, suspended := s.authenticate(r)
	if !ok {
		if suspended {
			writeError(w, http.StatusUnauthorized, agentSuspended)
			return
		}
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	s.mu.Lock()
	var out []charterSummary
	for _, ch := range s.charters {
		if ch.Supervisor != agent {
			continue
		}
		out = append(out, s.charterSummaryOf(ch))
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, charterList(out))
}

// charterList sorts the charters oldest first and returns the list (never
// nil, so the JSON is [] and not null). The order is total: the
// charters are collected from a map, so the charter ID breaks a tie of
// creation times and the map iteration never decides the order.
func charterList(out []charterSummary) []charterSummary {
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		return out[i].ID < out[j].ID
	})
	if out == nil {
		out = []charterSummary{}
	}
	return out
}

// handleCharterDecision: POST /api/charters/{id}/approve and /deny (session
// + X-Aja, passkey assertion body).
func (s *Server) handleCharterDecision(w http.ResponseWriter, r *http.Request, decision string) {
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

	s.mu.Lock()
	ch, exists := s.charters[r.PathValue("id")]
	if !exists {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	// The charter must be pending and not expired (1-hour approval window
	// from created_at).
	if s.charterStateNow(ch, s.Now().Unix()) != charterPending {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "not_pending")
		return
	}
	// A paused aja approves no charter (denying one still works).
	if decision == "approve" && s.refusePausedLocked(w) {
		s.mu.Unlock()
		return
	}
	pk := s.passkeys.CredentialID(ab.CredentialID)
	if pk != nil {
		c := *pk
		pk = &c
	}
	s.mu.Unlock()

	if pk == nil {
		writeError(w, http.StatusForbidden, "unknown_credential")
		return
	}

	// Verify the assertion over the charter challenge:
	// SHA-256("aja-poc charter v1" || 0x00 || sha256(exact bytes)).
	digest := sha256.Sum256(ch.Bytes)
	// Deny: verify against the deny challenge so a deny signature
	// can never count as an approval; approve keeps the charter challenge.
	challenge := grant.CharterChallenge(digest[:])
	if decision == "deny" {
		challenge = grant.DenyChallenge(digest[:])
	}
	counter, err := passkey.VerifyCounter(pk, a, challenge, s.origin, s.cfg.RPID)
	if err != nil {
		code := passkey.Code(err)
		if code == "" {
			code = "bad_request"
		}
		writeError(w, http.StatusForbidden, code)
		return
	}

	// The passkey must be the session person's own passkey: the approver
	// decides with their own key and with nobody else's. The decider is the
	// owner of that passkey (pk.Person), exactly like the request approval,
	// where the decider is the passkey's person.
	if pk.Person != person {
		writeError(w, http.StatusForbidden, "not_your_passkey")
		return
	}

	// The eligibility check runs on the passkey's person: only a policy
	// approver may approve or deny a charter.
	if decisionGapHook != nil {
		decisionGapHook("charter")
	}
	s.mu.Lock()
	if !s.sessionValidLocked(r, person) {
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if !s.policyApprover(pk.Person) {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "not_an_approver")
		return
	}
	// Re-check under the lock: still pending, inside the approval window,
	// and under the policy in force (a charter of an older policy version
	// is revoked, never approved).
	if s.charterStateNow(ch, s.Now().Unix()) != charterPending {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "not_pending")
		return
	}
	// The passkey must still be stored for the same person (it may have been
	// removed while the assertion was verified), and an approval needs a
	// supervisor that still exists and is not suspended.
	if cur := s.passkeys.CredentialID(ab.CredentialID); cur == nil || cur.Person != pk.Person || cur.PublicKeySPKI != pk.PublicKeySPKI {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "unknown_credential")
		return
	}
	if code := s.acceptCounterLocked(pk.CredentialID, counter); code != "" {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, code)
		return
	}
	if decision == "approve" && s.refusePausedLocked(w) {
		s.mu.Unlock()
		return
	}
	if decision == "approve" && !s.agentActiveLocked(ch.Supervisor) {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "supervisor_gone")
		return
	}
	defer s.mu.Unlock()

	by := &charterBy{Person: pk.Person, Passkey: pk.CredentialID}
	prevState, prevApproved, prevDenied := ch.State, ch.ApprovedBy, ch.DeniedBy
	if decision == "deny" {
		ch.State = charterDenied
		ch.DeniedBy = by
	} else {
		ch.State = charterActive
		ch.ApprovedBy = by
	}
	if err := s.writeState(); err != nil {
		// Not decided: the memory goes back to what the state file holds.
		ch.State, ch.ApprovedBy, ch.DeniedBy = prevState, prevApproved, prevDenied
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	event := "charter_denied"
	if decision == "approve" {
		event = "charter_approved"
	}
	_ = s.audit.Append(AuditEvent{
		Event:          event,
		ID:             ch.ID,
		Agent:          ch.Supervisor,
		AgentInst:      ch.SupervisorInst,
		CredentialName: strPtr(pk.Person),
	})
	writeJSON(w, http.StatusOK, map[string]string{"state": string(ch.State)})
}

// handleRevokeCharter: POST /api/charters/{id}/revoke. A session person in
// policy_approvers (plus X-Aja), or the supervisor's own agent token.
func (s *Server) handleRevokeCharter(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	// Try session first.
	var person string
	var agentName string
	hasSession := false
	if token := s.sessionToken(r); token != "" {
		s.mu.Lock()
		se, ok := s.sessions[s.sessionKey(token)]
		valid := ok && s.sessionLiveLocked(se)
		s.mu.Unlock()
		if valid {
			person = se.person
			hasSession = true
			// X-Aja is required for POST.
			if r.Header.Get("X-Aja") != "1" {
				writeError(w, http.StatusForbidden, "csrf")
				return
			}
		}
	}
	if !hasSession {
		// Try agent token (supervisor only).
		agent, ok, suspended := s.authenticate(r)
		if suspended {
			writeError(w, http.StatusUnauthorized, agentSuspended)
			return
		}
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		agentName = agent
	}

	s.mu.Lock()
	ch, exists := s.charters[id]
	if !exists {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if ch.State != charterPending && ch.State != charterActive {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "not_pending")
		return
	}
	prevState, prevRevokedBy := ch.State, ch.RevokedBy

	var who string
	if hasSession {
		// Session path: must be in policy_approvers.
		if !s.policyApprover(person) {
			s.mu.Unlock()
			writeError(w, http.StatusForbidden, "not_an_approver")
			return
		}
		who = person
	} else {
		// Agent path: must be the supervisor.
		if agentName != ch.Supervisor {
			s.mu.Unlock()
			writeError(w, http.StatusForbidden, "not_a_supervisor")
			return
		}
		who = agentName
	}

	ch.State = charterRevoked
	ch.RevokedBy = &who
	if err := s.writeState(); err != nil {
		// Not revoked: the memory goes back to what the state file holds.
		// The workers' requests are only ended once the revoke is stored.
		ch.State, ch.RevokedBy = prevState, prevRevokedBy
		s.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	s.endCharterLocked(ch, "charter_revoked")
	// The revoke is stored; the workers' cancelled requests follow, and a
	// failure there is retried by the sweep.
	s.writeStateRetryLocked("charter revoke: workers' requests")
	s.auditWorkersRevokedLocked(ch)
	s.mu.Unlock()
	s.flushRevokeCleanup()

	_ = s.audit.Append(AuditEvent{
		Event:          "charter_revoked",
		ID:             ch.ID,
		Agent:          ch.Supervisor,
		AgentInst:      ch.SupervisorInst,
		CredentialName: strPtr(who),
	})
	writeJSON(w, http.StatusOK, map[string]string{"state": "revoked"})
}

// charterRuleSentence is one rule of the charter in plain English
// (the charter page and the Inbox "Charters waiting" cards
// show each rule in plain English). Sentence is the rule's line from the
// current policy's summary (the same summary the /api/policy endpoint
// returns); it is "" when the rule is no longer in the current policy (a
// policy change revokes the charter, so this only matters for the brief
// window before the sweep runs).
type charterRuleSentence struct {
	Name     string `json:"name"`
	Sentence string `json:"sentence,omitempty"`
}

// handleCharterRules: GET /api/charters/{id}/rules (session). Returns each
// of the charter's rules with its plain-English summary line from the
// current policy, keyed by name so the page can show one sentence per
// rule. The sentences are the rule lines of the policy
// summary (policy.Summary, the same lines /api/policy returns): the summary
// is the team lines ("Team …"), the policy-change line ("Policy changes
// need …"), and then the rules in policy order, so the i-th rule's line is
// the i-th line after the team and policy-change lines. A sentence is "" when the rule is no longer in the
// current policy (a policy change revokes the charter, so this only matters
// for the brief window before the sweep runs).
func (s *Server) handleCharterRules(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	s.mu.Lock()
	ch, exists := s.charters[id]
	if !exists {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	summary := s.policySummaryLocked(s.ps.model, person)
	ruleLines := make([]string, 0, len(s.ps.model.Rules))
	for _, line := range summary {
		if !strings.HasPrefix(line, "Team ") && !strings.HasPrefix(line, "Policy changes need") {
			ruleLines = append(ruleLines, line)
		}
	}
	rules := make([]charterRuleSentence, 0, len(ch.Rules))
	for _, name := range ch.Rules {
		crs := charterRuleSentence{Name: name}
		for i := range s.ps.model.Rules {
			if s.ps.model.Rules[i].Name == name && i < len(ruleLines) {
				crs.Sentence = ruleLines[i]
				break
			}
		}
		rules = append(rules, crs)
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, rules)
}

// handleGetCharterInfo: GET /api/charters/{id} (session). Returns the
// charter's server-side summary: supervisor, rules, state, hours, reason,
// created_at, expires_at and the live worker names (the
// charter page shows the workers; they are stored server-side in the
// charter record and are not part of the signed document bytes).
func (s *Server) handleGetCharterInfo(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireSession(w, r); !ok {
		return
	}
	id := r.PathValue("id")
	s.mu.Lock()
	ch, exists := s.charters[id]
	if !exists {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	sum := s.charterSummaryOf(ch)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, sum)
}

// writeStateRetryLocked writes the state file for a change that has already
// taken effect and cannot be undone: on failure it logs and marks the state
// dirty, so the sweep writes it again. Caller holds s.mu.
func (s *Server) writeStateRetryLocked(what string) {
	if err := s.writeState(); err != nil {
		s.stateDirty = true
		s.logger().Error("state write failed after the change took effect; the sweep will retry", "what", what, "err", err)
	}
}

// sweepExpiredCharters moves charters to the state they have reached: an
// active charter past expires_at is expired, a pending one past the approval
// window is lapsed, and a pending or active one made under another policy
// version is revoked (its revocation was lost), and one whose supervisor is
// another incarnation now is revoked with "supervisor_changed". It also retries a state
// write that failed after a change took effect.
func (s *Server) sweepExpiredCharters() {
	s.mu.Lock()
	var events []AuditEvent
	changed := false
	now := s.Now().Unix()
	for _, ch := range s.charters {
		// A lapsed charter holds nothing (no worker, no standing): it is
		// deleted when its retention is over (M5), so the state cannot grow
		// without bound.
		if ch.State == charterLapsed && now >= ch.CreatedAt+charterApprovalWindow+int64(charterRetention/time.Second) {
			delete(s.charters, ch.ID)
			changed = true
			continue
		}
		switch s.charterStateNow(ch, now) {
		case charterExpired:
			ch.State = charterExpired
			s.endCharterLocked(ch, "charter_expired")
			s.auditWorkersRevokedLocked(ch)
			changed = true
			events = append(events, AuditEvent{Event: "charter_expired", ID: ch.ID, Agent: ch.Supervisor, AgentInst: ch.SupervisorInst})
		case charterLapsed:
			ch.State = charterLapsed
			changed = true
		case charterRevoked:
			if ch.State == charterRevoked {
				continue
			}
			ch.State = charterRevoked
			by := "policy_changed"
			if ch.PolicyVersion == s.ps.version {
				// Only the supervisor is different: its token was replaced
				// or the name was enrolled again.
				by = "supervisor_changed"
			}
			ch.RevokedBy = &by
			s.endCharterLocked(ch, "charter_revoked")
			s.auditWorkersRevokedLocked(ch)
			events = append(events, AuditEvent{Event: "charter_revoked", ID: ch.ID, Agent: ch.Supervisor, AgentInst: ch.SupervisorInst, CredentialName: strPtr(by)})
		}
	}
	if changed || len(events) > 0 || s.stateDirty {
		if err := s.writeState(); err != nil {
			if !s.stateDirty {
				s.logger().Error("charter sweep: state write failed; retrying on the next sweep", "err", err)
			}
			s.stateDirty = true
		} else {
			s.stateDirty = false
		}
	}
	s.mu.Unlock()
	s.flushRevokeCleanup()
	for _, ev := range events {
		_ = s.audit.Append(ev)
	}
}

// revokeChartersLocked revokes the charters of one supervisor ("" means
// every supervisor): a change of the rules that cover
// that one agent (its labels) revokes its charters the way a policy change
// revokes all of them. inst limits it to one incarnation of the supervisor
// ("" means any). Caller holds s.mu.
func (s *Server) revokeChartersLocked(supervisor, inst string) {
	for _, ch := range s.charters {
		if ch.State != charterPending && ch.State != charterActive {
			continue
		}
		if supervisor != "" && ch.Supervisor != supervisor {
			continue
		}
		if inst != "" && ch.SupervisorInst != "" && ch.SupervisorInst != inst {
			continue
		}
		s.revokeCharterLocked(ch, "")
	}
}

// revokeCharterLocked revokes one pending or active charter because of a
// policy change: revoked_by is policy_changed, and the audit event says what
// differed when why is not empty. Caller holds s.mu.
func (s *Server) revokeCharterLocked(ch *charter, why string) {
	ch.State = charterRevoked
	changed := "policy_changed"
	ch.RevokedBy = &changed
	s.endCharterLocked(ch, "charter_revoked")
	detail := "policy_changed"
	if why != "" {
		detail += ": " + why
	}
	_ = s.audit.Append(AuditEvent{
		Event:          "charter_revoked",
		ID:             ch.ID,
		Agent:          ch.Supervisor,
		AgentInst:      ch.SupervisorInst,
		CredentialName: strPtr(detail),
	})
	s.auditWorkersRevokedLocked(ch)
}
