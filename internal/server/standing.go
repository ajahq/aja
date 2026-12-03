// Standing approvals: a human approval that
// also pre-approves identical requests from the same agent for a window of
// 1, 4 or 8 hours. The passkey signs a domain-separated challenge
// (grant.StandingChallenge); matching new requests are issued immediately
// with decision "standing".

package server

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"time"

	"github.com/ajahq/aja/internal/grant"
)

// standingTTLs are the standing windows the page offers (besides Off): 1 h,
// 4 h and 8 h.
var standingTTLs = []int{3600, 14400, 28800}

// maxStandingPerAgent is the limit of active standing approvals per agent.
const maxStandingPerAgent = 10

// standingSweeperInterval is how often expired standing approvals are
// removed and audited.
const standingSweeperInterval = 30 * time.Second

// standingApproval is one stored standing approval. Scope is exactly: ssh {host, login, command}; k8s
// {cluster, namespace, rules} (normalised as validated).
type standingApproval struct {
	ID            string          `json:"id"`
	Agent         string          `json:"agent"`
	AgentInst     string          `json:"agent_inst,omitempty"` // the agent's incarnation when it was approved
	Kind          string          `json:"kind"`                 // "ssh" or "k8s"
	Scope         json.RawMessage `json:"scope"`
	MaxTTLSeconds int             `json:"max_ttl_seconds"` // this request's TTL
	Rules         []string        `json:"rules"`           // the requirement rule names, in file order
	PolicyVersion int             `json:"policy_version"`
	ApprovedBy    *standingBy     `json:"approved_by"`
	CreatedAt     int64           `json:"created_at"`
	ExpiresAt     int64           `json:"expires_at"`
	Uses          int             `json:"uses"`
	// revoked is set when the approval was revoked by a policy change (it is
	// audited then and deleted from the map; kept here for the audit event).
	revoked bool
}

type standingBy struct {
	Person  string `json:"person"`
	Passkey string `json:"passkey"`
}

// standingScopeJSON returns the stored scope of a request: ssh {host,
// login, command}, k8s {cluster, namespace, rules} (normalised as validated).
func standingScopeJSON(rec *request) json.RawMessage {
	if rec.k8sGrant != nil {
		scope := struct {
			Cluster   string          `json:"cluster"`
			Namespace string          `json:"namespace"`
			Rules     []grant.K8sRule `json:"rules"`
		}{
			Cluster:   rec.k8sGrant.Cluster,
			Namespace: rec.k8sGrant.Namespace,
			Rules:     rec.k8sGrant.Rules,
		}
		b, _ := json.Marshal(scope)
		return b
	}
	scope := struct {
		Host    string `json:"host"`
		Login   string `json:"login"`
		Command string `json:"command"`
	}{
		Host:    rec.grant.Host,
		Login:   rec.grant.Login,
		Command: rec.grant.Command,
	}
	b, _ := json.Marshal(scope)
	return b
}

// standingRulesEqual reports whether the two rule-name lists are identical
// (same names, same order).
func standingRulesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// standingRuleNames returns the requirement rule names of a request in
// submission order.
func standingRuleNames(rec *request) []string {
	out := make([]string, 0, len(rec.requirements))
	for _, req := range rec.requirements {
		out = append(out, req.Rule)
	}
	return out
}

// standingKindOf returns "k8s" for a K8s request, "ssh" otherwise.
func standingKindOf(rec *request) string {
	if rec.awsGrant != nil {
		return "aws"
	}
	if rec.k8sGrant != nil {
		return "k8s"
	}
	return "ssh"
}

// standingTTLOf returns the TTL of the request (the standing approval's
// max_ttl_seconds is this request's TTL).
func standingTTLOf(rec *request) int {
	if rec.awsGrant != nil {
		return rec.awsGrant.TTL
	}
	if rec.k8sGrant != nil {
		return rec.k8sGrant.TTL
	}
	if rec.legacy() {
		return 0
	}
	return rec.grant.TTL
}

// standingMatches reports whether the standing approval matches the new
// request: same agent, same kind, identical
// scope, TTL ≤ max_ttl_seconds, exactly the same requirement rule names
// under the same policy version. Deny rules still win (the evaluation
// rejects the request before this is reached).
func (s *Server) standingMatches(st *standingApproval, rec *request) bool {
	if st.revoked || s.Now().Unix() >= st.ExpiresAt {
		return false
	}
	if st.Agent != rec.agentName {
		return false
	}
	// A standing approval belongs to the incarnation that was approved: a
	// replaced token or a re-enrolled name does not inherit it. One from
	// before 0.3.12 has no incarnation and keeps matching by name.
	if st.AgentInst != "" && st.AgentInst != rec.agentInst {
		return false
	}
	if st.Kind != standingKindOf(rec) {
		return false
	}
	if rec.k8sGrant == nil && rec.legacy() {
		return false
	}
	ttl := standingTTLOf(rec)
	if ttl > st.MaxTTLSeconds {
		return false
	}
	if string(st.Scope) != string(standingScopeJSON(rec)) {
		return false
	}
	if st.PolicyVersion != s.ps.version || st.PolicyVersion != rec.policyVersion {
		return false
	}
	return standingRulesEqual(st.Rules, standingRuleNames(rec))
}

// standingActiveCountLocked counts the active standing approvals of an agent
// (not revoked, not expired) of one incarnation: the ones of an earlier
// incarnation of the name do not count against the new one. Caller holds s.mu.
func (s *Server) standingActiveCountLocked(agent, inst string) int {
	n := 0
	for _, st := range s.standings {
		if st.Agent == agent && (st.AgentInst == "" || st.AgentInst == inst) && !st.revoked && s.Now().Unix() < st.ExpiresAt {
			n++
		}
	}
	return n
}

// revokeStandingsLocked removes the standing approvals of one agent (agent
// "" means every agent) and audits each of them with standing_revoked and
// the given error code. Caller holds s.mu.
func (s *Server) revokeStandingsLocked(agent, code string) {
	for id, st := range s.standings {
		if st.revoked {
			continue
		}
		if agent != "" && st.Agent != agent {
			continue
		}
		st.revoked = true
		delete(s.standings, id)
		ev := s.standingAuditEvent("standing_revoked", st)
		ev.Error = strPtr(code)
		_ = s.audit.Append(ev)
	}
}

// sweepExpiredStandings removes expired standing approvals and audits each
// with standing_expired.
func (s *Server) sweepExpiredStandings() {
	s.mu.Lock()
	var due []*standingApproval
	for id, st := range s.standings {
		if st.revoked {
			continue
		}
		if s.Now().Unix() >= st.ExpiresAt {
			due = append(due, st)
			delete(s.standings, id)
		}
	}
	s.mu.Unlock()
	for _, st := range due {
		_ = s.audit.Append(s.standingAuditEvent("standing_expired", st))
	}
}

// standingScope decodes the standing approval's scope (kind "k8s" or "ssh").
func standingScope(st *standingApproval) (cluster, namespace string, rules []grant.K8sRule, host, login, command string, ok bool) {
	if st.Kind == "k8s" {
		var scope struct {
			Cluster   string          `json:"cluster"`
			Namespace string          `json:"namespace"`
			Rules     []grant.K8sRule `json:"rules"`
		}
		if err := json.Unmarshal(st.Scope, &scope); err != nil {
			return "", "", nil, "", "", "", false
		}
		return scope.Cluster, scope.Namespace, scope.Rules, "", "", "", true
	}
	var scope struct {
		Host    string `json:"host"`
		Login   string `json:"login"`
		Command string `json:"command"`
	}
	if err := json.Unmarshal(st.Scope, &scope); err != nil {
		return "", "", nil, "", "", "", false
	}
	return "", "", nil, scope.Host, scope.Login, scope.Command, true
}

// standingAuditEvent builds the audit event for a standing approval
// lifecycle event (standing_revoked / standing_expired).
func (s *Server) standingAuditEvent(event string, st *standingApproval) AuditEvent {
	ev := AuditEvent{
		Event:      event,
		ID:         st.ID,
		Agent:      st.Agent,
		AgentInst:  st.AgentInst,
		Kind:       st.Kind,
		Person:     strPtr(st.ApprovedBy.Person),
		TTLSeconds: st.MaxTTLSeconds,
	}
	if cluster, namespace, rules, _, _, _, _ := standingScope(st); st.Kind == "k8s" {
		ev.Cluster = cluster
		ev.Namespace = namespace
		ev.Rules = rules
	} else {
		_, _, _, host, login, command, _ := standingScope(st)
		ev.Host = host
		ev.Login = login
		ev.Principal = login + "@" + host
		ev.Command = command
	}
	return ev
}

// StartStandingSweeper starts the periodic sweeper for expired standing
// approvals.
func (s *Server) StartStandingSweeper() {
	if !s.startLoop() {
		return
	}
	go func() {
		defer s.loops.Done()
		ticker := time.NewTicker(s.standingSweeper)
		defer ticker.Stop()
		for {
			select {
			case <-s.done:
				return
			case <-ticker.C:
				s.sweepExpiredStandings()
				s.sweepExpiredCharters()
				s.flushRefusalWindows()
				// The agents that have not been used for too long are
				// suspended.
				s.sweepInactiveAgents()
				// The pool agents whose lifetime is over are removed (0.3.14).
				s.sweepPoolAgents()
				s.sweepExpiredSessions()
				s.sweepPasskeyAdditions()
				s.sweepWeeklyReport()
				s.sweepCARotation()
			}
		}
	}()
}

// SetStandingSweeperInterval overrides the sweeper interval (test hook).
func (s *Server) SetStandingSweeperInterval(d time.Duration) { s.standingSweeper = d }

// completingWithOneApproval reports whether the approval just recorded on
// rec completes the request and every requirement needs exactly 1 approval
// (the standing choice is offered only then). Caller
// holds s.mu.
func (s *Server) completingWithOneApproval(rec *request) bool {
	if rec.policyVersion != s.ps.version || len(rec.requirements) == 0 {
		return false
	}
	for _, req := range rec.requirements {
		if req.Approvals != 1 {
			return false
		}
	}
	return s.allRequirementsSatisfied(rec)
}

// maybeCreateStanding stores a new standing approval for the approved
// request, returning it. It returns nil when the per-agent limit is reached
// (the human approval itself still succeeds).
// Caller holds s.mu.
func (s *Server) maybeCreateStanding(rec *request, person, passkeyID string, standingSeconds int) *standingApproval {
	if s.standingActiveCountLocked(rec.agentName, rec.agentInst) >= maxStandingPerAgent {
		return nil
	}
	id := grant.NewID("std_")
	now := s.Now()
	st := &standingApproval{
		ID:            id,
		Agent:         rec.agentName,
		AgentInst:     rec.agentInst,
		Kind:          standingKindOf(rec),
		Scope:         standingScopeJSON(rec),
		MaxTTLSeconds: standingTTLOf(rec),
		Rules:         standingRuleNames(rec),
		PolicyVersion: s.ps.version,
		ApprovedBy:    &standingBy{Person: person, Passkey: passkeyID},
		CreatedAt:     now.Unix(),
		ExpiresAt:     now.Unix() + int64(standingSeconds),
		Uses:          0,
	}
	s.standings[id] = st
	return st
}

// applyStandingAutoApproval marks the request approved by the matching
// standing approval, rewrites the grant bytes (decision "standing",
// standing_id), issues it and audits standing_used. Returns the standing
// approval used (nil when none matches). Caller holds s.mu.
func (s *Server) applyStandingAutoApproval(rec *request) *standingApproval {
	for _, st := range s.standings {
		if !s.standingMatches(st, rec) {
			continue
		}
		st.Uses++
		oldJSON, oldDigest, oldState := rec.grantJSON, rec.digest, rec.state
		if rec.k8sGrant != nil {
			gj := rec.k8sGrant.SetStanding(st.ID)
			d := sha256.Sum256(gj)
			rec.grantJSON = gj
			rec.digest = d[:]
		} else if !rec.legacy() {
			gj := rec.grant.SetStanding(st.ID)
			d := sha256.Sum256(gj)
			rec.grantJSON = gj
			rec.digest = d[:]
		}
		rec.state = stateApproved
		if rec.k8sGrant != nil && !rec.operatorMode {
			// Direct mode: "issuing" is the first stored decided state.
			rec.state = stateIssuing
		}
		decidedAt := s.Now().Unix()
		rec.decidedAt = &decidedAt
		if rec.k8sGrant != nil {
			s.requests[rec.k8sGrant.ID] = rec
		} else {
			s.requests[rec.grant.ID] = rec
		}
		if err := s.writeState(); err != nil {
			// Not stored: the use and the approval are undone and the request
			// goes on as if no standing approval matched.
			st.Uses--
			rec.grantJSON, rec.digest, rec.state, rec.decidedAt = oldJSON, oldDigest, oldState, nil
			if rec.k8sGrant != nil {
				delete(s.requests, rec.k8sGrant.ID)
			} else {
				delete(s.requests, rec.grant.ID)
			}
			return nil
		}
		_ = s.audit.Append(s.standingUsedAudit(st))
		return st
	}
	return nil
}

// standingUsedAudit builds the standing_used audit event (one per use).
func (s *Server) standingUsedAudit(st *standingApproval) AuditEvent {
	ev := AuditEvent{
		Event:      "standing_used",
		ID:         st.ID,
		Agent:      st.Agent,
		AgentInst:  st.AgentInst,
		Kind:       st.Kind,
		TTLSeconds: st.MaxTTLSeconds,
	}
	if st.ApprovedBy != nil {
		ev.Person = strPtr(st.ApprovedBy.Person)
	}
	if st.Kind == "k8s" {
		var scope struct {
			Cluster   string          `json:"cluster"`
			Namespace string          `json:"namespace"`
			Rules     []grant.K8sRule `json:"rules"`
		}
		if err := json.Unmarshal(st.Scope, &scope); err == nil {
			ev.Cluster = scope.Cluster
			ev.Namespace = scope.Namespace
			ev.Rules = scope.Rules
		}
	} else {
		var scope struct {
			Host    string `json:"host"`
			Login   string `json:"login"`
			Command string `json:"command"`
		}
		if err := json.Unmarshal(st.Scope, &scope); err == nil {
			ev.Host = scope.Host
			ev.Login = scope.Login
			ev.Principal = scope.Login + "@" + scope.Host
			ev.Command = scope.Command
		}
	}
	return ev
}

// notifyStandingUsed sends the FYI push notification for a request auto-
// approved by a standing approval: title
// "aja: standing", body "<agent> reused standing approval <id> (<person>,
// until HH:MM)". Recipients: the personal channels of
// the persons eligible for the request. The targets are computed
// synchronously; only the POSTs run in the goroutine: failures are logged and
// ignored and never affect the response.
func (s *Server) notifyStandingUsed(rec *request, agent string, st *standingApproval) {
	s.mu.Lock()
	var persons []string
	if rec != nil {
		persons = s.eligibleApproverPersonsLocked(rec)
	}
	targets := s.ntfyRecipients("standing_used", persons)
	s.mu.Unlock()
	if len(targets) == 0 {
		return
	}
	person := ""
	if st.ApprovedBy != nil {
		person = st.ApprovedBy.Person
	}
	body := fmt.Sprintf("%s reused standing approval %s (%s, until %s)",
		agent, st.ID, person, standingUntilString(st.ExpiresAt))
	go s.sendNTFYStanding(targets, body)
}

// standingUntilString renders a unix-seconds timestamp as a local HH:MM
// clock ("until 18:30").
func standingUntilString(unixSeconds int64) string {
	t := time.Unix(unixSeconds, 0)
	h := t.Hour()
	m := t.Minute()
	hs := fmt.Sprintf("%02d", h)
	ms := fmt.Sprintf("%02d", m)
	return hs + ":" + ms
}

// sendNTFYStanding performs the header-less ntfy POSTs for a standing
// notification.
func (s *Server) sendNTFYStanding(targets []ntfyTarget, body string) {
	s.ntfyPost(targets, "", "", "", body)
}

// handleRevokeStanding: POST /api/standing/{id}/revoke (session + X-Aja;
// any person eligible for one of its rules).
func (s *Server) handleRevokeStanding(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")

	s.mu.Lock()
	st, exists := s.standings[id]
	if !exists || st.revoked || s.Now().Unix() >= st.ExpiresAt {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if !s.standingCanRevokeLocked(st, person) {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "not_an_approver")
		return
	}
	st.revoked = true
	delete(s.standings, id)
	s.mustWriteState("standing approval revocation not stored")
	s.mu.Unlock()

	_ = s.audit.Append(s.standingAuditEvent("standing_revoked", st))
	writeJSON(w, http.StatusOK, map[string]string{"state": "revoked"})
}

// handleGetStandings: GET /api/standing (session auth). Lists the active
// standing approvals (agent, scope, approver, expires, uses) with can_revoke
// for the caller.
func (s *Server) handleGetStandings(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	s.mu.Lock()
	var out []map[string]any
	seeAll := s.canManageEnrollmentsLocked(person)
	for _, st := range s.standings {
		if st.revoked || s.Now().Unix() >= st.ExpiresAt {
			continue
		}
		// A member sees the standing approvals of the rules they approve and
		// the ones they gave.
		if !seeAll && !s.standingCanRevokeLocked(st, person) && (st.ApprovedBy == nil || st.ApprovedBy.Person != person) {
			continue
		}
		entry := map[string]any{
			"id":              st.ID,
			"agent":           st.Agent,
			"agent_inst":      st.AgentInst,
			"current":         st.AgentInst == "" || st.AgentInst == s.agentIdentityLocked(st.Agent),
			"kind":            st.Kind,
			"max_ttl_seconds": st.MaxTTLSeconds,
			"rules":           st.Rules,
			"approved_by":     st.ApprovedBy,
			"created_at":      st.CreatedAt,
			"expires_at":      st.ExpiresAt,
			"uses":            st.Uses,
		}
		if st.Kind == "k8s" {
			if cluster, namespace, rules, _, _, _, ok := standingScope(st); ok {
				entry["cluster"] = cluster
				entry["namespace"] = namespace
				entry["rules_scope"] = rules
			}
		} else {
			_, _, _, host, login, command, ok := standingScope(st)
			if ok {
				entry["host"] = host
				entry["login"] = login
				entry["command"] = command
			}
		}
		entry["can_revoke"] = s.standingCanRevokeLocked(st, person)
		out = append(out, entry)
	}
	s.mu.Unlock()
	if out == nil {
		out = []map[string]any{}
	}
	// The order is total: the standings are collected from a map,
	// so the standing ID breaks a tie of expiry times and the map
	// iteration never decides the order.
	sort.Slice(out, func(i, j int) bool {
		ei, ej := out[i]["expires_at"].(int64), out[j]["expires_at"].(int64)
		if ei != ej {
			return ei < ej
		}
		return out[i]["id"].(string) < out[j]["id"].(string)
	})
	writeJSON(w, http.StatusOK, out)
}

// standingCanRevokeLocked reports whether person may revoke the standing
// approval: member of an approver team of one of its rules, under the
// current policy. Caller holds s.mu.
func (s *Server) standingCanRevokeLocked(st *standingApproval, person string) bool {
	for _, ruleName := range st.Rules {
		for _, pr := range s.ps.model.Rules {
			if pr.Name == ruleName {
				if s.personInGroups(person, pr.Approvers) {
					return true
				}
				break
			}
		}
	}
	return false
}
