// Agent lifecycle: suspend, resume, remove and rename agents.
//
// Taking access away can be immediate (suspend removes the
// token, cancels the pending requests, cleans up the approved Kubernetes
// access and revokes the charters — no passkey needed); giving it back needs
// an owner's passkey (resume).
//
// Removing an enrolled agent only takes the access away (it suspends the
// agent first), so an admin may do it as well: the admin removes it with their own passkey. Resuming gives
// the access back, so it stays an owner's action.

package server

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/passkey"
	"github.com/ajahq/aja/internal/policy"
)

// ---------------------------------------------------------------------------
// Shared helpers

// agentSourceLocked returns the source of an agent: "config" for the agents
// of the server config, "enrolled" for the agents the owners enrolled.
// Caller holds s.mu.
func (s *Server) agentSourceLocked(name string) (string, bool) {
	if _, ok := s.cfg.Agents[name]; ok {
		return "config", true
	}
	if _, ok := s.enrolledAgents[name]; ok {
		return "enrolled", true
	}
	return "", false
}

// agentActiveLocked reports whether the named agent exists and is not
// suspended: an approval recorded by an agent that is now
// suspended or no longer exists does not count. Caller holds s.mu.
func (s *Server) agentActiveLocked(name string) bool {
	if _, ok := s.enrolledAgents[name]; !ok {
		if _, ok := s.cfg.Agents[name]; !ok {
			return false
		}
	}
	return !s.agentSuspendedLocked(name)
}

// agentInstanceLocked identifies the current instance of the named agent and
// reports whether it may act: false when the agent is gone or suspended. A
// config agent is "config:" and a fingerprint of its token hash, so a new
// token is another instance; an enrolled agent is its enrollment ID, so a
// removed agent re-enrolled under the same name is another instance (see
// incarnation.go). Worker
// names ("sup/worker") are checked by the charter code: they pass here.
// Caller holds s.mu.
func (s *Server) agentInstanceLocked(name string) (string, bool) {
	if isWorkerName(name) {
		// A worker is its live charter: one that ended refuses the worker.
		ch, ok := s.workerCharterLocked(name)
		return "charter:" + ch, ok
	}
	if !s.agentActiveLocked(name) {
		return "", false
	}
	return s.agentIdentityLocked(name), true
}

// agentApprovalInstLocked identifies the current instance of the named agent
// for the approvals it records: an enrolled agent is its enrollment ID, a
// config agent the fingerprint of its approver key (a changed key is another
// signer). "" when the agent is unknown. Caller holds s.mu.
func (s *Server) agentApprovalInstLocked(name string) string {
	if ea, ok := s.enrolledAgents[name]; ok {
		// An agent that moved from the 0.3 config keeps the incarnation it had
		// ("config:..."), and so keeps the approver identity its recorded
		// approvals carry: the fingerprint of its approver key.
		if strings.HasPrefix(ea.Inst, "config:") && ea.ApproverKey != "" {
			return "config:" + approverKeyFingerprint(ea.ApproverKey)
		}
		return enrolledInst(ea)
	}
	if a, ok := s.cfg.Agents[name]; ok {
		return "config:" + approverKeyFingerprint(a.ApproverKey)
	}
	return ""
}

// approvalInstForPersonLocked is agentApprovalInstLocked for the person
// string an approval records: "" for a person and for a worker (a worker's
// approval is decided by its charter). Caller holds s.mu.
func (s *Server) approvalInstForPersonLocked(person string) string {
	name, ok := strings.CutPrefix(person, "agent:")
	if !ok || isWorkerName(name) {
		return ""
	}
	return s.agentApprovalInstLocked(name)
}

// workerCharterLocked returns the ID of the active, unexpired charter that
// the worker ("<supervisor>/<name>") belongs to (the lowest ID if legacy data
// has several of the supervisor's live charters with a worker of that name;
// creating such a worker is refused). Caller holds s.mu.
func (s *Server) workerCharterLocked(name string) (string, bool) {
	sup, wn, ok := workerOf(name)
	if !ok {
		return "", false
	}
	now := s.Now().Unix()
	best := ""
	for id, ch := range s.charters {
		if ch.Supervisor != sup || !s.charterLive(ch, now) {
			continue
		}
		for i := range ch.Workers {
			if ch.Workers[i].Name == wn && (best == "" || id < best) {
				best = id
			}
		}
	}
	return best, best != ""
}

// charterOfInst returns the charter ID of a worker instance ("" for any
// other instance).
func charterOfInst(inst string) string {
	id, ok := strings.CutPrefix(inst, "charter:")
	if !ok {
		return ""
	}
	return id
}

// agentCurrentLocked reports whether the agent that submitted rec is still
// the same active agent: it was not suspended or removed (or replaced by a
// re-enrolment under the same name) since authenticate. Caller holds s.mu.
func (s *Server) agentCurrentLocked(rec *request) bool {
	inst, ok := s.agentInstanceLocked(rec.agentName)
	return ok && inst == rec.agentInst
}

// displayNameOf returns the display name of an enrolled agent: the stored
// one, or its name.
func (s *Server) displayNameOf(ea *enrolledAgent) string {
	if ea.DisplayName != "" {
		return ea.DisplayName
	}
	return ea.Name
}

// displayNameLocked returns the display name of an agent: the stored
// display name, or the agent's name when none is stored. Caller holds s.mu.
func (s *Server) displayNameLocked(name string) string {
	if ea, ok := s.enrolledAgents[name]; ok && ea.DisplayName != "" {
		return ea.DisplayName
	}
	return name
}

// agentDecision is the set of extra, optional elements of the canonical
// document for the resume and remove actions. Every field
// is omitted from the document when it is nil. For resume, SuspendedAt is
// set; for remove, EnrollmentID and ApprovedAt are set (the identifier
// unique to this agent instance: it binds the remove signature to the exact
// enrollment, so a captured signature cannot be replayed against a later
// re-enrolled agent with the same name).
type agentDecision struct {
	SuspendedAt  *int64
	SuspensionID *string
	EnrollmentID *string
	ApprovedAt   *int64
}

// canonicalAgentDoc returns the canonical document the owner's passkey signs
// for the resume and remove actions (the same pattern as the enrollment
// document): compact JSON, keys in exactly this order, no trailing
// newline. The optional elements in info are appended after action and name,
// each only when present, in the order suspended_at, suspension_id,
// enrollment_id, approved_at.
func canonicalAgentDoc(action, name string, info agentDecision) []byte {
	keys := []string{"action", "name"}
	vals := map[string]any{"action": action, "name": name}
	if info.SuspendedAt != nil {
		keys = append(keys, "suspended_at")
		vals["suspended_at"] = *info.SuspendedAt
	}
	if info.SuspensionID != nil {
		keys = append(keys, "suspension_id")
		vals["suspension_id"] = *info.SuspensionID
	}
	if info.EnrollmentID != nil {
		keys = append(keys, "enrollment_id")
		vals["enrollment_id"] = *info.EnrollmentID
	}
	if info.ApprovedAt != nil {
		keys = append(keys, "approved_at")
		vals["approved_at"] = *info.ApprovedAt
	}
	var b strings.Builder
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		kb, _ := json.Marshal(k)
		vb, _ := json.Marshal(vals[k])
		b.Write(kb)
		b.WriteByte(':')
		b.Write(vb)
	}
	b.WriteByte('}')
	return []byte(b.String())
}

// removeAgentDecision returns the extra elements of the remove document for
// an enrolled agent: its enrollment id and approval time, the
// identifier unique to this agent instance. The remove endpoint and the
// decision-document endpoint both use this, so they sign the same bytes.
// Caller holds s.mu; ea must be a non-nil enrolled agent.
func removeAgentDecision(ea *enrolledAgent) agentDecision {
	if ea == nil {
		return agentDecision{}
	}
	id := ea.EnrollmentID
	approvedAt := ea.ApprovedAt
	return agentDecision{EnrollmentID: &id, ApprovedAt: &approvedAt}
}

// resumeAgentDecisionLocked returns the extra elements of the resume document
// built from the agent's current suspension record: suspended_at (display),
// the suspension id and, for an enrolled agent, its enrollment id. The resume
// endpoint and the decision-document endpoint both use this, so they sign the
// same bytes, and a signature made for one suspension never fits a later one
// (the id is random per suspension). Reports false when the agent is not
// suspended. Caller holds s.mu.
func (s *Server) resumeAgentDecisionLocked(name string) (agentDecision, bool) {
	var susp *stateSuspension
	var enrollmentID *string
	if ea, isEnrolled := s.enrolledAgents[name]; isEnrolled && ea.Suspended != nil {
		susp = ea.Suspended
		id := ea.EnrollmentID
		enrollmentID = &id
	} else if cs, isConfig := s.suspendedConfigAgents[name]; isConfig {
		susp = cs
	} else {
		return agentDecision{}, false
	}
	ensureSuspensionID(susp)
	at, id := susp.At, susp.ID
	return agentDecision{SuspendedAt: &at, SuspensionID: &id, EnrollmentID: enrollmentID}, true
}

// verifyAgentPasskeyLocked verifies the deciding person's passkey assertion
// over the SHA-256 of the canonical document (the same pattern as the enrollment approval):
// the assertion must be a real passkey assertion of the session person's own
// passkey — decider = pk.Person. Who may decide the action: removing
// an agent only takes the access away, so an admin may do it
// (canManageEnrollmentsLocked: an admin, an owner is an admin too, or the
// bootstrap person while the policy has no roles block); resuming gives the
// access back, so it stays an owner's action (enrollmentOwnerLocked: while
// the policy has no roles block, the bootstrap person is the owner, like
// enrollment approval). Returns the decider and the failure code (see
// verifyPasskeyDocLocked).
// Caller holds s.mu.
func (s *Server) verifyAgentPasskeyLocked(person string, action, name string, info agentDecision, assertion *stateAssertion) (string, string) {
	if person == "" {
		return "", "passkey"
	}
	allowed := s.enrollmentOwnerLocked(person)
	if action == "remove_agent" {
		allowed = s.canManageEnrollmentsLocked(person)
	}
	if !allowed {
		return "", "passkey"
	}
	return s.verifyPasskeyDocLocked(person, canonicalAgentDoc(action, name, info), assertion)
}

// verifyPasskeyDocLocked verifies a passkey assertion over the SHA-256 of
// the canonical document doc: the assertion must be a real assertion of the
// session person's own passkey (decider = pk.Person). It does not decide who
// may do the action: the caller checks that first. It records the passkey's
// use. Returns the decider and the failure code: "" when verified, else
// "passkey", "passkey_counter" or "passkey_counter_suspect" (the counter was
// the reason). The code comes from this call only. Caller holds s.mu.
func (s *Server) verifyPasskeyDocLocked(person string, doc []byte, assertion *stateAssertion) (string, string) {
	if person == "" || assertion == nil || assertion.CredentialID == "" {
		return "", "passkey"
	}
	a := &passkey.Assertion{
		CredentialID:      assertion.CredentialID,
		ClientDataJSON:    assertion.ClientDataJSON,
		AuthenticatorData: assertion.AuthenticatorData,
		Signature:         assertion.Signature,
	}
	pk := s.passkeys.CredentialID(assertion.CredentialID)
	if pk == nil {
		return "", "passkey"
	}
	digest := sha256.Sum256(doc)
	counter, err := passkey.VerifyCounter(pk, a, digest[:], s.origin, s.cfg.RPID)
	if err != nil {
		return "", "passkey"
	}
	// The passkey must be the session person's own passkey: decider =
	// pk.Person.
	if pk.Person != person {
		return "", "passkey"
	}
	// Clone detection: a counter that did not go up refuses the decision.
	if code := s.acceptCounterLocked(pk.CredentialID, counter); code != "" {
		return "", code
	}
	now := s.Now().Unix()
	for i := range s.passkeys {
		if s.passkeys[i].CredentialID == assertion.CredentialID {
			s.passkeys[i].LastUsedAt = now
			break
		}
	}
	s.mustWritePasskeysLocked("passkey last-used time not stored")
	return pk.Person, ""
}

// suspendAgentLocked applies everything Suspend does, all at once, to one
// agent:
//
//   - the agent's token is refused everywhere agent tokens are accepted
//     (enrolled agents: the suspension is stored in the state file; config
//     agents: the token map is emptied for this run — suspend does not edit
//     the config);
//   - its pending requests are cancelled with cancel reason
//     "agent_suspended";
//   - its approved Kubernetes access is cleaned up now (the charter
//     kill-switch cleanup path);
//   - its standing approvals are revoked: a suspended agent keeps
//     no standing authority;
//   - if it is a supervisor, its live charters are revoked and their workers'
//     tokens killed (aja_revoke_charter's code path).
//
// SSH certificates already issued cannot be revoked; the latest valid_before
// of the issued certificates is returned for the response.
//
// The suspension record is persisted first: if that write fails the record
// is taken back out and nothing else has been touched, so the error leaves no
// half-applied state (the many side effects below cannot be undone). Once
// the record is stored the suspension is in force; a failure of the second
// write, which stores the side effects, is logged only (the next write
// stores them). Caller holds s.mu, and calls flushRevokeCleanup after it
// releases s.mu: the cluster objects are deleted there, not under the lock.
func (s *Server) suspendAgentLocked(name, reason, person string) (*time.Time, error) {
	at := s.Now().Unix()
	susp := &stateSuspension{By: person, At: at, Reason: reason, ID: grant.NewID("sus_")}
	if ea, ok := s.enrolledAgents[name]; ok {
		ea.Suspended = susp
		if err := s.writeState(); err != nil {
			ea.Suspended = nil
			return nil, err
		}
	} else if _, ok := s.cfg.Agents[name]; ok {
		// Config agents: the config is not edited, so the suspension record
		// is kept in the state file (restored at startup).
		s.suspendedConfigAgents[name] = susp
		if err := s.writeState(); err != nil {
			delete(s.suspendedConfigAgents, name)
			return nil, err
		}
	}
	latestCert := s.applySuspendEffectsLocked(name, person, "agent_suspended")
	if err := s.writeState(); err != nil {
		s.fatalState("agent suspension: side effects not stored", "agent", name, "err", err)
	}
	return latestCert, nil
}

// applySuspendEffectsLocked applies the side effects of a suspension in
// memory (no state write): see suspendAgentLocked. Caller holds s.mu.
func (s *Server) applySuspendEffectsLocked(name, person, cancelReason string) (latestCert *time.Time) {
	// Cancel the agent's pending requests.
	for _, rec := range s.requests {
		if rec.agentName != name {
			continue
		}
		s.cancelRequestLocked(rec, cancelReason)
	}

	// Clean up the approved Kubernetes access now (the kill-switch path).
	// Operator-mode requests (issuing or issued) are failed under the lock
	// first: the operator must not issue after the suspension, and
	// a failed AccessGrant delete is retried by the periodic cleanup.
	for _, rec := range s.requests {
		if rec.agentName != name {
			continue
		}
		if rec.awsGrant != nil && ((rec.state == stateApproved && !rec.k8sCleaned) || rec.state == stateIssuing) {
			s.revokeAWSLocked(rec, cancelReason)
			continue
		}
		if rec.k8sGrant != nil && !rec.operatorMode && rec.state == stateIssuing {
			s.discardIssuingK8sLocked(rec, cancelReason)
			continue
		}
		if rec.k8sGrant == nil || rec.state != stateApproved || rec.k8sCleaned {
			continue
		}
		if rec.operatorMode {
			s.revokeOperatorGrantLocked(rec, cancelReason)
			continue
		}
		s.cleanupK8sRequestLocked(rec, cancelReason)
	}

	// The agent's standing approvals are revoked: a suspended agent
	// must not be able to use them, and a resumed agent gets none back.
	s.revokeStandingsLocked(name, cancelReason)

	// If the agent is a supervisor: revoke its live charters and kill their
	// workers' tokens (the aja_revoke_charter code path).
	for _, ch := range s.charters {
		if ch.Supervisor != name || (ch.State != charterPending && ch.State != charterActive) {
			continue
		}
		ch.State = charterRevoked
		ch.RevokedBy = strPtr(person)
		s.endCharterLocked(ch, cancelReason)
		s.auditWorkersRevokedLocked(ch)
		_ = s.audit.Append(AuditEvent{
			Event:          "charter_revoked",
			ID:             ch.ID,
			Agent:          ch.Supervisor,
			AgentInst:      ch.SupervisorInst,
			CredentialName: strPtr(person),
		})
	}

	// SSH certificates already issued cannot be revoked: report the latest
	// valid_before of the agent's issued certificates.
	for _, rec := range s.requests {
		if rec.agentName != name {
			continue
		}
		if rec.state == stateApproved && rec.certificate != "" && !rec.validBefore.IsZero() {
			if latestCert == nil || rec.validBefore.After(*latestCert) {
				t := rec.validBefore
				latestCert = &t
			}
		}
	}

	return latestCert
}

// notifyAgentSuspended sends the ntfy push for a suspended agent: the
// personal channel of every owner (like the enrollment notification).
func (s *Server) notifyAgentSuspended(name, reason, person string) {
	s.mu.Lock()
	targets := s.ntfyRecipients("agent_suspended", s.ownerPersonsLocked())
	s.mu.Unlock()
	if len(targets) == 0 {
		return
	}
	body := fmt.Sprintf("%s suspended agent %s (%s)", person, name, reason)
	go s.ntfyPost(targets, "aja: agent suspended", s.cfg.PublicURL+"/agents", "high", body)
}

// removeEnrolledAgentLocked deletes an enrolled agent: the record is
// gone from the state file, so after a restart the agent no longer exists,
// and the suspend side effects are applied. A tombstone (name, instance,
// joined, removed at and by, reason) stays, so the Agents page still shows the
// agent under Inactive.
//
// Order: the record is deleted in memory, the policy in force is recompiled
// against the agents that are left (the policy text is unchanged, so the
// version stays: a new version would cancel every other pending request and
// revoke the standing approvals), and only then is the state written.
// A failure of either step puts the record back and leaves nothing changed;
// once the deletion is stored it cannot fail any more. The side effects run
// after the deletion is stored (token already refused, nothing interleaves
// under s.mu); their own write is best effort. Caller holds s.mu.
func (s *Server) removeEnrolledAgentLocked(name, person, reason string) error {
	ea, ok := s.enrolledAgents[name]
	if !ok {
		return nil
	}
	delete(s.enrolledAgents, name)
	if err := s.recompilePolicyTextLocked(s.ps.text); err != nil {
		s.enrolledAgents[name] = ea
		return err
	}
	// The tombstone keeps the agent visible under Inactive on the Agents
	// page. It is stored by the same write as the deletion, so the two
	// cannot disagree after a restart.
	prevTombstones := s.removedAgents
	prevRetired := s.retiredNames
	// The name is retired for ever, in the same write as the removal.
	// A pool agent's name is not retired: see retirednames.go.
	if ea.Pool == "" {
		s.retireNameLocked(name, retiredKindAgent, person)
	}
	s.removedAgents = capRemovedAgents(append(append([]*stateRemovedAgent(nil), s.removedAgents...), &stateRemovedAgent{
		Name:        name,
		DisplayName: s.displayNameOf(ea),
		Description: ea.Description,
		AgentInst:   enrolledInst(ea),
		Pool:        ea.Pool,
		JoinedAt:    ea.ApprovedAt,
		RemovedAt:   s.Now().Unix(),
		RemovedBy:   person,
		Reason:      reason,
	}))
	if err := s.writeState(); err != nil {
		s.removedAgents = prevTombstones
		s.retiredNames = prevRetired
		s.enrolledAgents[name] = ea
		// The previous compile succeeded against these agents: back to it.
		if rerr := s.recompilePolicyTextLocked(s.ps.text); rerr != nil {
			s.logger().Error("agent removal: policy recompile after rollback failed", "agent", name, "err", rerr)
		}
		return err
	}
	// The name may be enrolled again later: the new agent must not inherit
	// the last-seen time of the removed one. Memory is cleared now; the
	// write below stores it (a failed write only leaves the old value in
	// the file until the next write).
	delete(s.lastSeen, name)
	if ea.Pool != "" {
		// The tombstones are capped: the incarnation to pool map follows them.
		s.seedPoolInst()
	}
	s.applySuspendEffectsLocked(name, person, "agent_removed")
	if err := s.writeState(); err != nil {
		s.fatalState("agent removal: side effects not stored", "agent", name, "err", err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// POST /api/agents/{name}/suspend

// defaultSuspendReason is the reason stored when a suspension has none.
const defaultSuspendReason = "suspended from the agent page"

type suspendBody struct {
	Reason string `json:"reason"`
}

// handleSuspendAgent: POST /api/agents/{name}/suspend (session, admin and
// above, body {"reason": "..."} optional, up to 200 bytes, no control
// characters; empty gets defaultSuspendReason). Immediate, no passkey: it only
// removes access. Works for config and enrolled agents; the suspension is
// stored in the state file.
func (s *Server) handleSuspendAgent(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !agentNameRe.MatchString(name) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	var sb suspendBody
	if !readJSONBody(w, r, &sb) {
		return
	}
	// The reason is optional: an empty one gets the default. It is not part
	// of a signed document (a suspension needs no passkey).
	sb.Reason = strings.TrimSpace(sb.Reason)
	if !validAgentReason(sb.Reason, true) {
		writeError(w, http.StatusBadRequest, "reason")
		return
	}
	if sb.Reason == "" {
		sb.Reason = defaultSuspendReason
	}

	s.mu.Lock()
	if !s.sessionValidLocked(r, person) {
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	source, exists := s.agentSourceLocked(name)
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
	if ea, ok := s.enrolledAgents[name]; ok && ea.Suspended != nil {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "already_suspended")
		return
	}
	if s.suspendedConfigAgents[name] != nil {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "already_suspended")
		return
	}
	latestCert, serr := s.suspendAgentLocked(name, sb.Reason, person)
	if serr != nil {
		s.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	// The audit line is written under the lock, so it is ordered with a
	// resume that follows.
	_ = s.audit.Append(AuditEvent{
		Event:          "agent_suspended",
		Agent:          name,
		AgentInst:      s.agentIdentityLocked(name),
		Kind:           source,
		Person:         strPtr(person),
		CredentialName: strPtr(sb.Reason),
	})
	s.mu.Unlock()
	// The cluster objects are deleted outside s.mu: the API server may be
	// slow, and the suspension is already in force.
	s.flushRevokeCleanup()

	s.notifyAgentSuspended(name, sb.Reason, person)

	resp := map[string]any{
		"name":   name,
		"status": "suspended",
	}
	if latestCert != nil {
		resp["ssh_certificates_valid_until"] = latestCert.Format(time.RFC3339)
	} else {
		resp["ssh_certificates_valid_until"] = nil
	}
	writeJSON(w, http.StatusOK, resp)
}

// ---------------------------------------------------------------------------
// POST /api/agents/{name}/resume

// decisionBody is the passkey assertion of the resume and remove actions,
// with the same fields as the enrollment approval.
type decisionBody struct {
	CredentialID      string `json:"credential_id"`
	ClientDataJSON    string `json:"client_data_json"`
	AuthenticatorData string `json:"authenticator_data"`
	Signature         string `json:"signature"`
	// Reason is the optional reason of a removal (up to 200 characters, no
	// control characters). It is not part of the signed document.
	Reason string `json:"reason,omitempty"`
}

// validAgentReason reports whether a reason is 1 to 200 characters without
// control characters (empty is fine when optional).
func validAgentReason(reason string, optional bool) bool {
	if reason == "" {
		return optional
	}
	if len(reason) > 200 {
		return false
	}
	for _, r := range reason {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// handleResumeAgent: POST /api/agents/{name}/resume (owner only, with a
// passkey assertion over the SHA-256 of the canonical document
// {"action":"resume_agent","name":...,"suspended_at":...,"suspension_id":...[,"enrollment_id":...]} — the same pattern
// as the enrollment approval, including the pk.Person == session person check and decider =
// pk.Person). The canonical bytes are served by
// GET /api/agents/decision-document?name=...&action=resume.
func (s *Server) handleResumeAgent(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !agentNameRe.MatchString(name) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	var rb decisionBody
	if !readJSONBody(w, r, &rb) {
		return
	}
	a := &stateAssertion{
		CredentialID:      rb.CredentialID,
		ClientDataJSON:    rb.ClientDataJSON,
		AuthenticatorData: rb.AuthenticatorData,
		Signature:         rb.Signature,
	}

	s.mu.Lock()
	if !s.sessionValidLocked(r, person) {
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	info, suspended := s.resumeAgentDecisionLocked(name)
	if !suspended {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "not_suspended")
		return
	}
	decider, code := s.verifyAgentPasskeyLocked(person, "resume_agent", name, info, a)
	if code != "" {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, code)
		return
	}
	var prevSusp *stateSuspension
	if ea, isEnrolled := s.enrolledAgents[name]; isEnrolled {
		prevSusp = ea.Suspended
		ea.Suspended = nil
	} else {
		prevSusp = s.suspendedConfigAgents[name]
		delete(s.suspendedConfigAgents, name)
	}
	// The resume is activity: the agent gets a fresh inactivity
	// window, so the next sweep does not suspend it again straight away.
	// The last-seen time is kept in the state file (writeState below).
	prevSeen, hadSeen := s.lastSeen[name]
	s.recordAgentSeenLocked(name)
	if err := s.writeState(); err != nil {
		// Nothing changed: the agent stays suspended.
		if ea, isEnrolled := s.enrolledAgents[name]; isEnrolled {
			ea.Suspended = prevSusp
		} else {
			s.suspendedConfigAgents[name] = prevSusp
		}
		if hadSeen {
			s.lastSeen[name] = prevSeen
		} else {
			delete(s.lastSeen, name)
		}
		s.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	// The audit line is written under the lock, so it is ordered with the
	// suspension it undoes.
	_ = s.audit.Append(AuditEvent{
		Event:     "agent_resumed",
		Agent:     name,
		AgentInst: s.agentIdentityLocked(name),
		Person:    strPtr(decider),
	})
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{"name": name, "status": "active"})
}

// handleDecisionDocument: GET /api/agents/decision-document?name=...&
// action=resume|remove (session). The remove document is an admin's (an
// owner is an admin too): removing only takes the access away; the
// resume document stays an owner's (it gives the access back). Serves the
// exact bytes of the canonical resume
// ({"action":"resume_agent","name":...,"suspended_at":...,"suspension_id":...}) or remove
// ({"action":"remove_agent","name":...}) document: the person hashes them
// and signs that hash with a passkey (the same document-then-approve
// pattern as the enrollment). It is served from a path with no {name} path segment, because
// /api/agents/{name}/... would conflict with the static
// /api/agents/enrollments/{id} and /api/agents/enroll/{id} patterns (the
// mux rejects them as ambiguous).
func (s *Server) handleDecisionDocument(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	name := q.Get("name")
	if !agentNameRe.MatchString(name) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	action := q.Get("action")
	if action != "resume" && action != "remove" {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}

	s.mu.Lock()
	// The remove decision document is an admin's (removing only
	// takes the access away); the resume one stays an owner's (it gives
	// the access back).
	if action == "remove" {
		if !s.canManageEnrollmentsLocked(person) {
			s.mu.Unlock()
			writeError(w, http.StatusForbidden, "not_an_admin")
			return
		}
	} else if !s.enrollmentOwnerLocked(person) {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "not_an_owner")
		return
	}
	var doc []byte
	switch action {
	case "resume":
		info, suspended := s.resumeAgentDecisionLocked(name)
		if !suspended {
			s.mu.Unlock()
			writeError(w, http.StatusConflict, "not_suspended")
			return
		}
		doc = canonicalAgentDoc("resume_agent", name, info)
	case "remove":
		source, exists := s.agentSourceLocked(name)
		if !exists {
			s.mu.Unlock()
			writeError(w, http.StatusNotFound, "not_found")
			return
		}
		if source == "config" {
			s.mu.Unlock()
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":   "config_agent",
				"message": "This agent is defined in the server config. Suspend it here, then delete it from the config.",
			})
			return
		}
		rules, groups := s.policyNamesAgentLocked(name)
		if len(rules) > 0 || len(groups) > 0 {
			s.mu.Unlock()
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":  "named_in_policy",
				"rules":  orEmpty(rules),
				"groups": orEmpty(groups),
			})
			return
		}
		ea := s.enrolledAgents[name]
		doc = canonicalAgentDoc("remove_agent", name, removeAgentDecision(ea))
	}
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(doc)
}

// policyNamesAgentLocked reports whether the current policy names the agent
// explicitly: the rules whose agents list contains the name, and the groups
// whose agents list contains the name (a "*" list is marked, it does not
// count as explicit). Caller holds s.mu.
func (s *Server) policyNamesAgentLocked(name string) (rules []string, groups []string) {
	m := s.currentPolicy()
	for _, r := range m.Rules {
		for _, a := range r.Agents {
			if a == name {
				rules = append(rules, r.Name)
				break
			}
		}
	}
	for _, g := range m.Groups {
		for _, a := range g.Agents {
			if a == name {
				groups = append(groups, g.Name)
				break
			}
		}
	}
	return rules, groups
}

// handleRemoveAgent: POST /api/agents/{name}/remove. Enrolled agents only
// (admin and above + passkey over {"action":"remove_agent","name":...}, the
// deciding person's own passkey): it first applies everything Suspend does,
// then deletes the enrolled record. Config agents: 409 config_agent. An
// agent the current policy names explicitly: 409 named_in_policy (listing
// the rules and groups) — those must be removed by a policy change first.
func (s *Server) handleRemoveAgent(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !agentNameRe.MatchString(name) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	var mb decisionBody
	if !readJSONBody(w, r, &mb) {
		return
	}
	// The optional reason is kept in the tombstone; the passkey does not sign
	// it. It has the limits of a suspension reason.
	if !validAgentReason(mb.Reason, true) {
		writeError(w, http.StatusBadRequest, "reason")
		return
	}
	a := &stateAssertion{
		CredentialID:      mb.CredentialID,
		ClientDataJSON:    mb.ClientDataJSON,
		AuthenticatorData: mb.AuthenticatorData,
		Signature:         mb.Signature,
	}

	s.mu.Lock()
	if !s.sessionValidLocked(r, person) {
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	source, exists := s.agentSourceLocked(name)
	if !exists {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if source == "config" {
		s.mu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":   "config_agent",
			"message": "This agent is defined in the server config. Suspend it here, then delete it from the config.",
		})
		return
	}
	rules, groups := s.policyNamesAgentLocked(name)
	if len(rules) > 0 || len(groups) > 0 {
		s.mu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":  "named_in_policy",
			"rules":  orEmpty(rules),
			"groups": orEmpty(groups),
		})
		return
	}
	decider, code := s.verifyAgentPasskeyLocked(person, "remove_agent", name, removeAgentDecision(s.enrolledAgents[name]), a)
	if code != "" {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, code)
		return
	}
	// Delete the enrolled record and apply what Suspend does (token refused,
	// pending cancelled, K8s cleaned up, charters revoked). The policy still
	// names the agent in a "*" list, which is not explicit: deleting the
	// agent is safe, and the policy in force is recompiled against the
	// remaining agents (the "*" list keeps matching everything). A failure
	// leaves the agent as it was.
	removedInst := s.agentIdentityLocked(name)
	if err := s.removeEnrolledAgentLocked(name, person, mb.Reason); err != nil {
		s.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	_ = s.audit.Append(AuditEvent{
		Event:     "agent_removed",
		Agent:     name,
		AgentInst: removedInst,
		Person:    strPtr(decider),
	})
	s.mu.Unlock()
	s.flushRevokeCleanup()
	writeJSON(w, http.StatusOK, map[string]string{"name": name, "status": "removed"})
}

// orEmpty returns a non-nil empty slice when in is empty (stable JSON []).
func orEmpty(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

// ---------------------------------------------------------------------------
// PUT /api/agents/{name}/display-name

type displayNameBody struct {
	DisplayName string `json:"display_name"`
}

// handleSetDisplayName: PUT /api/agents/{name}/display-name (session, admin
// and above, {"display_name": "..."} 1–64 printable chars, no control
// chars). Stored in the state file; the agent's ID never changes.
func (s *Server) handleSetDisplayName(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !agentNameRe.MatchString(name) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	var db displayNameBody
	if !readJSONBody(w, r, &db) {
		return
	}
	if len(db.DisplayName) < 1 || len(db.DisplayName) > 64 {
		writeError(w, http.StatusBadRequest, "display_name")
		return
	}
	for _, r := range db.DisplayName {
		if r < 0x20 || r > 0x7e {
			writeError(w, http.StatusBadRequest, "display_name")
			return
		}
	}

	s.mu.Lock()
	if !s.sessionValidLocked(r, person) {
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	source, exists := s.agentSourceLocked(name)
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
	// The display name is stored in the state file; only enrolled
	// agents have a state record, so a config agent cannot be renamed.
	ea, isEnrolled := s.enrolledAgents[name]
	if !isEnrolled {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "config_agent")
		return
	}
	prevName := ea.DisplayName
	ea.DisplayName = db.DisplayName
	if err := s.writeState(); err != nil {
		ea.DisplayName = prevName
		s.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	_ = s.audit.Append(AuditEvent{
		Event:          "agent_renamed",
		Agent:          name,
		AgentInst:      s.agentIdentityLocked(name),
		Person:         strPtr(person),
		CredentialName: strPtr(db.DisplayName),
	})
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{
		"name":         name,
		"display_name": db.DisplayName,
		"source":       source,
	})
}

// requestScopeSummary is the scope summary of one request for the agent
// detail: "host:login [command]" for SSH, "cluster/namespace
// verbs/names" for K8s, "legacy" for legacy records.
func (s *Server) requestScopeSummary(rec *request) string {
	if rec.awsGrant != nil {
		return fmt.Sprintf("aws %s/%s %s %s", rec.awsGrant.Account, rec.awsGrant.Role,
			strings.Join(rec.awsGrant.Actions, " "), strings.Join(rec.awsGrant.Resources, " "))
	}
	if rec.k8sGrant != nil {
		verbs := make([]string, 0)
		names := make([]string, 0)
		for _, r := range rec.k8sGrant.Rules {
			verbs = append(verbs, r.Verbs...)
			names = append(names, r.Names...)
		}
		return fmt.Sprintf("%s/%s %s %s", rec.k8sGrant.Cluster, rec.k8sGrant.Namespace, strings.Join(verbs, " "), strings.Join(names, " "))
	}
	if rec.legacy() {
		return "legacy"
	}
	scope := rec.grant.Host + ":" + rec.grant.Login
	if rec.grant.Command != "" {
		scope += " " + rec.grant.Command
	}
	return scope
}

// ---------------------------------------------------------------------------
// GET /api/agents/{name}

// agentTeamRef is one team or rule that names the agent.
type agentTeamRef struct {
	Name string `json:"name"`
	Wild bool   `json:"wild"`
	// Label is the label of the agent that the rule covers it by.
	Label string `json:"label,omitempty"`
}

// handleGetAgent: GET /api/agents/{name} (session). Details of one agent:
// source (config|enrolled), display name, description, approved_by/at
// (enrolled), status (active|suspended + reason, by, at), token fingerprint,
// approver key fingerprint, last seen, teams and rules naming it (explicitly
// or via "*", marked), its last 20 requests and its charters and workers.
// Members see only name, display name, source and status.
func (s *Server) handleGetAgent(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !agentNameRe.MatchString(name) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}

	s.mu.Lock()
	source, exists := s.agentSourceLocked(name)
	// ?inst=<agent_inst> asks for one removed instance of the name (the
	// Agents page links a removed agent that way, so a re-enrolled agent of
	// the same name and the removed one stay apart). Without it, a name that
	// is not an agent any more shows its newest tombstone.
	inst := r.URL.Query().Get("inst")
	if exists && inst == s.agentIdentityLocked(name) {
		inst = ""
	}
	if inst != "" || !exists {
		tomb := s.tombstoneForLocked(name, inst)
		if tomb == nil {
			s.mu.Unlock()
			writeError(w, http.StatusNotFound, "not_found")
			return
		}
		s.writeRemovedAgentLocked(w, tomb, s.isAdmin(person))
		return
	}

	admin := s.isAdmin(person)

	type status struct {
		State  string `json:"state"`
		Reason string `json:"reason,omitempty"`
		By     string `json:"by,omitempty"`
		At     int64  `json:"at,omitempty"`
	}
	st := status{State: "active"}
	if ea, isEnrolled := s.enrolledAgents[name]; isEnrolled && ea.Suspended != nil {
		st = status{
			State:  "suspended",
			Reason: ea.Suspended.Reason,
			By:     ea.Suspended.By,
			At:     ea.Suspended.At,
		}
	} else if susp, isConfig := s.suspendedConfigAgents[name]; isConfig {
		st = status{
			State:  "suspended",
			Reason: susp.Reason,
			By:     susp.By,
			At:     susp.At,
		}
	}

	out := map[string]any{
		"name":         name,
		"display_name": s.displayNameLocked(name),
		"source":       source,
		"status":       st,
		// The number of days an agent may stay unused before the server
		// suspends it: the page says so when the agent was
		// suspended for being inactive.
		"inactive_days": s.cfg.Policy.AgentInactiveDays,
		"inactive":      st.State != "active",
	}
	if ea, ok := s.enrolledAgents[name]; ok && ea.Pool != "" {
		out["pool"] = ea.Pool
		out["joined_via"] = "pool"
	}
	if st.State == "suspended" {
		out["cause"] = agentCause(&stateSuspension{By: st.By, At: st.At, Reason: st.Reason})
	}
	if !admin {
		// Members see only name, display name, source and status, plus the inactivity window (the number of days),
		// which explains a suspension for being unused.
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, out)
		return
	}

	out["description"] = ""
	out["approved_by"] = ""
	out["approved_at"] = int64(0)
	out["token_fingerprint"] = ""
	out["approver_key_fingerprint"] = ""
	out["last_seen"] = ""
	out["teams"] = []string{}
	out["rules"] = []string{}
	out["requests"] = []any{}
	out["charters"] = []any{}
	out["workers"] = []string{}
	labels := s.agentLabelsLocked(name)
	out["labels"] = labelsOrEmpty(labels)
	out["labels_source"], out["labels_rev"], out["can_edit_labels"] = s.agentLabelFactsLocked(name, person)

	if ea, isEnrolled := s.enrolledAgents[name]; isEnrolled {
		out["description"] = ea.Description
		out["approved_by"] = ea.ApprovedBy
		out["approved_at"] = ea.ApprovedAt
		out["token_fingerprint"] = tokenFingerprint(ea.TokenSHA256)
		out["approver_key_fingerprint"] = approverKeyFingerprint(ea.ApproverKey)
	} else if a, isConfig := s.cfg.Agents[name]; isConfig {
		out["token_fingerprint"] = tokenFingerprint(a.TokenSHA256)
		out["approver_key_fingerprint"] = approverKeyFingerprint(a.ApproverKey)
	}

	if t := s.agentLastSeen(name); t != nil {
		out["last_seen"] = t.Format(time.RFC3339)
	}

	// Teams and rules naming the agent (explicitly or via "*"), marked.
	teams := make([]agentTeamRef, 0)
	rules := make([]agentTeamRef, 0)
	m := s.currentPolicy()
	for _, g := range m.Groups {
		for _, a := range g.Agents {
			if a == name {
				teams = append(teams, agentTeamRef{Name: g.Name, Wild: false})
				break
			}
			if a == "*" {
				teams = append(teams, agentTeamRef{Name: g.Name, Wild: true})
				break
			}
		}
	}
	for _, r := range m.Rules {
		for _, a := range r.Agents {
			if a == name {
				rules = append(rules, agentTeamRef{Name: r.Name, Wild: false})
				break
			}
			if a == "*" {
				rules = append(rules, agentTeamRef{Name: r.Name, Wild: true})
				break
			}
			if l, ok := policy.EntryLabel(a); ok && slices.Contains(labels, l) {
				rules = append(rules, agentTeamRef{Name: r.Name, Label: l})
				break
			}
		}
	}
	sort.Slice(teams, func(i, j int) bool { return teams[i].Name < teams[j].Name })
	sort.Slice(rules, func(i, j int) bool { return rules[i].Name < rules[j].Name })
	out["teams"] = teams
	out["rules"] = rules

	// The last 20 requests of the agent (id, state, created, scope summary).
	// An enrolled agent that was removed and enrolled again under the same
	// name is another instance: the requests of the old one are its own.
	curInst := s.agentIdentityLocked(name)
	out["agent_inst"] = curInst
	out["requests"] = s.agentRequestsLocked(func(rec *request) bool {
		if rec.agentName != name {
			return false
		}
		// "" is a state file from before instances. Records of the legacy
		// "config" were stamped with the current incarnation at load. Never
		// an enrolled instance (or an older token) that held the name
		// before.
		return rec.agentInst == "" || rec.agentInst == curInst
	})

	// Charters and workers of the agent (as supervisor).
	type agentCharter struct {
		ID        string   `json:"id"`
		State     string   `json:"state"`
		Workers   []string `json:"workers"`
		ExpiresAt int64    `json:"expires_at"`
	}
	var chs []*charter
	for _, ch := range s.charters {
		if ch.Supervisor == name {
			chs = append(chs, ch)
		}
	}
	sort.Slice(chs, func(i, j int) bool {
		if chs[i].CreatedAt != chs[j].CreatedAt {
			return chs[i].CreatedAt < chs[j].CreatedAt
		}
		return chs[i].ID < chs[j].ID
	})
	outChs := make([]agentCharter, 0, len(chs))
	for _, ch := range chs {
		names := make([]string, 0, len(ch.Workers))
		for i := range ch.Workers {
			names = append(names, ch.Workers[i].Name)
		}
		sort.Strings(names)
		outChs = append(outChs, agentCharter{
			ID:        ch.ID,
			State:     string(s.charterStateNow(ch, s.Now().Unix())),
			Workers:   names,
			ExpiresAt: ch.ExpiresAt,
		})
	}
	out["charters"] = outChs

	s.mu.Unlock()
	writeJSON(w, http.StatusOK, out)
}

// writeRemovedAgentLocked answers GET /api/agents/{name} for a removed agent:
// the status "removed" (when, who, why), the facts the tombstone keeps and the
// last 20 requests of that instance. There are no teams, rules, keys or
// charters: the agent is gone. It releases s.mu. Members see only name,
// display name, source and status, like for an active agent.
func (s *Server) writeRemovedAgentLocked(w http.ResponseWriter, t *stateRemovedAgent, admin bool) {
	display := t.DisplayName
	if display == "" {
		display = t.Name
	}
	out := map[string]any{
		"name":         t.Name,
		"display_name": display,
		"source":       "enrolled",
		"status": agentStatusDoc{
			State:  "removed",
			Reason: t.Reason,
			By:     t.RemovedBy,
			At:     t.RemovedAt,
		},
		"agent_inst":    t.AgentInst,
		"pool":          t.Pool,
		"inactive":      true,
		"cause":         "removed",
		"inactive_days": s.cfg.Policy.AgentInactiveDays,
	}
	if !admin {
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, out)
		return
	}
	out["description"] = t.Description
	out["approved_at"] = t.JoinedAt
	out["requests"] = s.agentRequestsLocked(func(rec *request) bool {
		return rec.agentName == t.Name && rec.agentInst == t.AgentInst
	})
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, out)
}

// agentLastRequest is one request in the agent detail (GET /api/agents/{name}).
type agentLastRequest struct {
	ID      string `json:"id"`
	State   string `json:"state"`
	Created int64  `json:"created"`
	Scope   string `json:"scope"`
	// ValidBefore is when the access of an approved or expired request
	// ends (RFC 3339).
	ValidBefore string `json:"valid_before,omitempty"`
	// FailError is the stored failure code of a failed request, so the
	// page can tell a revoked request from a failed one.
	FailError string `json:"fail_error,omitempty"`
}

// agentRequestsLocked returns the last 20 requests that match, oldest of those
// first (id, state, created, scope summary). Caller holds s.mu.
func (s *Server) agentRequestsLocked(match func(*request) bool) []agentLastRequest {
	var reqs []*request
	for _, rec := range s.requests {
		if match(rec) {
			reqs = append(reqs, rec)
		}
	}
	sort.Slice(reqs, func(i, j int) bool {
		ci, cj := createdAtOf(reqs[i]), createdAtOf(reqs[j])
		if ci != cj {
			return ci < cj
		}
		return requestIDOf(reqs[i]) < requestIDOf(reqs[j])
	})
	start := len(reqs) - 20
	if start < 0 {
		start = 0
	}
	outReqs := make([]agentLastRequest, 0, len(reqs)-start)
	for _, rec := range reqs[start:] {
		lr := agentLastRequest{
			ID:      requestIDOf(rec),
			State:   string(s.wireState(rec)),
			Created: createdAtOf(rec),
			Scope:   s.requestScopeSummary(rec),
		}
		if (lr.State == string(stateApproved) || lr.State == string(stateExpired)) && !rec.validBefore.IsZero() {
			lr.ValidBefore = rec.validBefore.Format(time.RFC3339)
		}
		if rec.state == stateFailed && rec.failError != nil {
			lr.FailError = *rec.failError
		}
		outReqs = append(outReqs, lr)
	}
	return outReqs
}
