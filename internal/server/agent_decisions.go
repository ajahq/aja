package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"

	"github.com/ajahq/aja/internal/policy"

	"golang.org/x/crypto/ssh"
)

// ---------------------------------------------------------------------------
// Agent decisions

// agentDecisionMessage is the byte-for-byte message an agent's approver key
// signs: "aja-poc agent-decision v1" || 0x00 || decision || 0x00 || digest,
// where decision is the ASCII word "approve" or "deny" and digest is the
// 32-byte SHA-256 of the stored grant bytes.
func agentDecisionMessage(decision requestState, digest []byte) []byte {
	// The signed decision word is "approve" or "deny" (the request state is
	// "approved"/"denied").
	word := "approve"
	if decision == stateDenied {
		word = "deny"
	}
	d := []byte(word)
	return append(append(append([]byte("aja-poc agent-decision v1"), 0x00),
		append(d, 0x00)...), digest...)
}

// charterApprovalOK runs the charter path for a supervisor
// deciding a request of one of its own workers (after the existing checks
// 1-4, before the signature check): an active, not-expired charter of the
// supervisor that the worker belongs to, every stored requirement rule in
// the charter's rules, the narrowing check (the same request evaluated for
// the supervisor must not fail and must include every covered rule; an
// allow result passes), and the request's TTL ending before the charter
// expiry. The caller holds s.mu. It returns ("", "") when the checks pass,
// otherwise the error code (no_charter, outside_charter,
// exceeds_supervisor) and "".
func (s *Server) charterApprovalOK(rec *request, supervisor string) (string, string) {
	// AWS credentials are issued only on a human passkey approval: a charter
	// never approves an AWS request (handleAgentDecision refuses an agent
	// approval first, with aws_needs_passkey).
	if rec.legacy() {
		return "no_charter", ""
	}
	// 1. An active, not-expired charter of this supervisor that the worker
	// belongs to.
	var ch *charter
	now := s.Now().Unix()
	for _, c := range s.charters {
		if c.Supervisor != supervisor || !s.charterLive(c, now) {
			continue
		}
		if rec.charterID != "" && c.ID != rec.charterID {
			continue
		}
		for _, wkr := range c.Workers {
			if supervisor+"/"+wkr.Name == rec.agentName {
				ch = c
				break
			}
		}
		if ch != nil {
			break
		}
	}
	if ch == nil {
		return "no_charter", ""
	}
	// 2. Every stored requirement rule of the request is in the charter's
	// rules.
	inCharter := map[string]bool{}
	for _, r := range ch.Rules {
		inCharter[r] = true
	}
	if len(rec.requirements) == 0 {
		return "outside_charter", ""
	}
	for _, q := range rec.requirements {
		if !inCharter[q.Rule] {
			return "outside_charter", ""
		}
	}
	// 3. Narrowing: the same request evaluated for the supervisor must not
	// return an error (deny, no_match or bad_ttl all fail) and the resulting
	// requirement rule names must include every rule of the charter. An allow
	// result also passes: the supervisor could have had it pre-approved.
	res, perr := policy.Evaluate(s.ps.model, s.charterEvalRequest(rec, supervisor))
	if perr != nil {
		return "exceeds_supervisor", ""
	}
	if res.Decision != "allow" {
		covered := map[string]bool{}
		for _, q := range res.Requirements {
			covered[q.Rule] = true
		}
		for _, rq := range rec.requirements {
			if !covered[rq.Rule] {
				return "exceeds_supervisor", ""
			}
		}
	}
	// 4. The request's TTL ends before the charter expires.
	var ttl int
	if rec.k8sGrant != nil {
		ttl = rec.k8sGrant.TTL
	} else if rec.awsGrant != nil {
		ttl = rec.awsGrant.TTL
	} else {
		ttl = rec.grant.TTL
	}
	if now+int64(ttl) > ch.ExpiresAt {
		return "outside_charter", ""
	}
	return "", ch.ID
}

// charterEvalRequest rebuilds the policy request of an existing request with
// the agent set to supervisor; the AllowUses counts
// are recomputed for the supervisor as at submission.
func (s *Server) charterEvalRequest(rec *request, supervisor string) policy.Request {
	plReq := s.charterEvalRequestBase(rec, supervisor)
	// The supervisor's own labels, as now: the worker has none.
	plReq.Labels = s.agentLabelsLocked(supervisor)
	return plReq
}

// charterEvalRequestBase is charterEvalRequest without the labels.
func (s *Server) charterEvalRequestBase(rec *request, supervisor string) policy.Request {
	var uses map[string]int
	if !rec.legacy() && rec.grantJSON != nil {
		uses = s.allowUsesLocked(supervisor, s.Now())
	}
	if rec.awsGrant != nil {
		return policy.Request{
			Agent:      supervisor,
			Kind:       "aws",
			Account:    rec.awsGrant.Account,
			Role:       rec.awsGrant.Role,
			Actions:    rec.awsGrant.Actions,
			Resources:  rec.awsGrant.Resources,
			Regions:    rec.awsGrant.Regions,
			TTLSeconds: rec.awsGrant.TTL,
		}
	}
	if rec.k8sGrant != nil {
		plReq := policy.Request{
			Agent:      supervisor,
			Kind:       "k8s",
			Cluster:    rec.k8sGrant.Cluster,
			Namespace:  rec.k8sGrant.Namespace,
			Reason:     rec.k8sGrant.Reason,
			TTLSeconds: rec.k8sGrant.TTL,
			AllowUses:  uses,
		}
		for _, rr := range rec.k8sGrant.Rules {
			res := rr.Resource
			if rr.APIGroup != "" {
				res = rr.Resource + "." + rr.APIGroup
			}
			plReq.Rules = append(plReq.Rules, policy.K8sRule{
				Resource: res,
				Verbs:    rr.Verbs,
				Names:    rr.Names,
			})
		}
		return plReq
	}
	return policy.Request{
		Agent:      supervisor,
		Kind:       "ssh",
		Host:       rec.grant.Host,
		Login:      rec.grant.Login,
		Command:    rec.grant.Command,
		HasCommand: rec.grant.Command != "",
		Reason:     rec.grant.Reason,
		TTLSeconds: rec.grant.TTL,
		AllowUses:  uses,
	}
}

// handleAgentPending: GET /api/agent/pending (agent bearer token). Returns
// the pending requests this agent may decide: not its own, still pending,
// and the agent is in a group of one of the request's stored requirements.
// A supervisor also sees the pending requests of its own workers that pass
// the charter path, each with the extra field charter.
func (s *Server) handleAgentPending(w http.ResponseWriter, r *http.Request) {
	agent, ok, suspended := s.authenticate(r)
	if !ok {
		if suspended {
			writeError(w, http.StatusUnauthorized, agentSuspended)
			return
		}
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	// Workers have no approver key.
	if isWorkerName(agent) {
		writeError(w, http.StatusForbidden, "not_an_approver")
		return
	}
	s.mu.Lock()
	var out []map[string]any
	for _, rec := range s.requests {
		if rec.agentName == agent || rec.legacy() || s.effectiveState(rec) != statePending {
			continue
		}
		if rec.awsGrant != nil {
			continue // AWS needs a person's passkey: agents never see it as approvable
		}
		var charterID string
		if sup, _, isWorker := workerOf(rec.agentName); isWorker && agent == sup {
			// A supervisor's own worker: the charter path
			// applies unconditionally.
			if code, chID := s.charterApprovalOK(rec, agent); code == "" {
				charterID = chID
			} else {
				continue
			}
		} else if !s.eligibleApprover(rec, "agent:"+agent) {
			continue
		}
		var expires int64
		if rec.k8sGrant != nil {
			expires = rec.k8sGrant.Expires
		} else if rec.awsGrant != nil {
			expires = rec.awsGrant.Expires
		} else {
			expires = rec.grant.Expires
		}
		var id, kind string
		if rec.k8sGrant != nil {
			id, kind = rec.k8sGrant.ID, "k8s"
		} else if rec.awsGrant != nil {
			id, kind = rec.awsGrant.ID, "aws"
		} else {
			id, kind = rec.grant.ID, "ssh"
		}
		grantB64 := base64.StdEncoding.EncodeToString(rec.grantJSON)
		item := map[string]any{
			"id":                  id,
			"agent":               rec.agentName,
			"kind":                kind,
			"created_at":          expires - int64(s.cfg.Policy.ApprovalWindowSeconds),
			"approval_expires_at": expires,
			"requirements":        s.requirementsFor(rec),
			"grant_b64":           grantB64,
		}
		if charterID != "" {
			item["charter"] = charterID
		}
		out = append(out, item)
	}
	s.mu.Unlock()
	if out == nil {
		out = []map[string]any{}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i]["id"].(string) < out[j]["id"].(string)
	})
	writeJSON(w, http.StatusOK, out)
}

// handleAgentCancel: POST /api/agent/requests/{id}/cancel (agent bearer
// token; a worker too). The agent that made a request, in the same
// incarnation, may cancel it while it is still pending. Anyone else gets
// 404 not_found, so an id cannot be probed. A request that is no longer
// pending gets 409 not_pending: access that was already granted cannot be
// ended by the agent; it runs to its valid_before. The cancellation is
// stored first and audited after ("cancelled", error agent_cancelled); a
// failed write leaves the request pending.
func (s *Server) handleAgentCancel(w http.ResponseWriter, r *http.Request) {
	agent, ok, suspended := s.authenticate(r)
	if !ok {
		if suspended {
			writeError(w, http.StatusUnauthorized, agentSuspended)
			return
		}
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	id := r.PathValue("id")
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, exists := s.requests[id]
	if !exists || rec.agentName != agent {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	inst, live := s.agentInstanceLocked(agent)
	if !live {
		writeError(w, http.StatusUnauthorized, agentSuspended)
		return
	}
	if (rec.charterID != "" && charterOfInst(inst) != rec.charterID) || (rec.agentInst != "" && inst != rec.agentInst) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if st := s.effectiveState(rec); st != statePending {
		msg := "This request is not waiting any more."
		switch st {
		case stateApproved, stateIssuing:
			msg = "This request was already approved. Access that has been granted cannot be cancelled by the agent; it ends at its valid_before."
		case stateCancelled:
			msg = "This request was already cancelled."
		}
		writeJSON(w, http.StatusConflict, map[string]string{"error": "not_pending", "message": msg, "state": string(st)})
		return
	}
	prevReason := rec.cancelReason
	rec.state = stateCancelled
	rec.cancelReason = strPtr("agent_cancelled")
	if err := s.writeState(); err != nil {
		rec.state = statePending
		rec.cancelReason = prevReason
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	ev := AuditEvent{ID: id, Agent: rec.agentName, AgentInst: rec.agentInst}
	if !rec.legacy() || rec.k8sGrant != nil || rec.awsGrant != nil {
		ev = s.auditEventBase(rec)
	}
	ev.Event = "cancelled"
	ev.Error = strPtr("agent_cancelled")
	ev.Labels = labelsPtr(rec.labels)
	// Record where the cancel came from, as an agent's decision does, so a
	// cancel made with a stolen token stands out in the log.
	by := s.callerOf(r)
	ev.IP = by.ipPtr()
	ev.Peer = by.peerPtr()
	ev.Client = by.Client
	_ = s.audit.Append(ev)
	writeJSON(w, http.StatusOK, map[string]string{"state": string(stateCancelled)})
}

// handleAgentDecision: POST /api/requests/{id}/agent-decision (agent bearer
// token). Body: {decision: "approve"|"deny", signature: "<base64 of the SSH
// wire-format signature>"} (ssh.Marshal of an ssh.Signature). The checks are applied in the order
// numbered below; the decision is then applied exactly as for a person (person "agent:<name>", empty
// passkey id, never a standing approval).
func (s *Server) handleAgentDecision(w http.ResponseWriter, r *http.Request) {
	// 1. Valid agent token.
	agent, ok, suspended := s.authenticate(r)
	if !ok {
		if suspended {
			writeError(w, http.StatusUnauthorized, agentSuspended)
			return
		}
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	// Workers have no approver key.
	if isWorkerName(agent) {
		ci := s.callerOf(r)
		s.auditRefusal(AuditEvent{
			Event: AuditEventAgentDecisionRefused, ID: r.PathValue("id"), Agent: agent, AgentInst: s.agentIdentity(agent),
			IP: ci.ipPtr(), Peer: ci.peerPtr(), Client: ci.Client, Error: strPtr("not_an_approver"),
		}, "not_an_approver")
		writeError(w, http.StatusForbidden, "not_an_approver")
		return
	}
	// 2. Body parses, decision is approve or deny, signature decodes.
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	var db struct {
		Decision  string `json:"decision"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(body, &db); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	var decision requestState
	switch db.Decision {
	case "approve":
		decision = stateApproved
	case "deny":
		decision = stateDenied
	default:
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	sigRaw, err := base64.StdEncoding.DecodeString(db.Signature)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(sigRaw, &sig); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	id := r.PathValue("id")
	callerInfo := s.callerOf(r)
	// refuse answers a refused decision and audits it, so a person can see
	// an agent that tries to decide what it may not (L2). It is called with
	// s.mu released.
	refuse := func(status int, code string) {
		s.auditRefusal(AuditEvent{
			Event:     AuditEventAgentDecisionRefused,
			ID:        id,
			Agent:     agent,
			AgentInst: s.agentIdentity(agent),
			IP:        callerInfo.ipPtr(),
			Peer:      callerInfo.peerPtr(),
			Client:    callerInfo.Client,
			Error:     strPtr(code),
			Reason:    strPtr(string(decision)),
		}, code)
		writeError(w, status, code)
	}

	s.mu.Lock()
	// The deciding agent must not be suspended. The check is made
	// again under the lock that applies the decision: the agent may have
	// been suspended between the authentication and this point.
	if s.agentSuspendedLocked(agent) {
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, agentSuspended)
		return
	}
	rec, exists := s.requests[id]
	if !exists {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	// 3. Pending and not legacy.
	if rec.legacy() || s.effectiveState(rec) != statePending {
		s.mu.Unlock()
		refuse(http.StatusConflict, "not_pending")
		return
	}
	// 4. The agent is not the requester.
	if rec.agentName == agent {
		s.mu.Unlock()
		refuse(http.StatusForbidden, "self_approval")
		return
	}
	// 4a. Operator-mode clusters refuse agent decisions: the operator
	// issues only for human passkey signatures.
	if rec.operatorMode {
		s.mu.Unlock()
		refuse(http.StatusForbidden, "operator_needs_passkey")
		return
	}
	// 4b. AWS credentials are only ever issued on a human passkey approval.
	// This refusal comes before the team-approver and charter checks, so it
	// covers both agent paths. Charters are not made to skip AWS requests:
	// an agent approval (supervisor or team approver) is refused. A DENY is
	// allowed: it only removes access, so it follows the normal deny check
	// (an eligible approver); a charter gives no extra right to deny.
	if rec.awsGrant != nil && decision == stateApproved {
		s.mu.Unlock()
		refuse(http.StatusForbidden, "aws_needs_passkey")
		return
	}
	// 5. The agent is an eligible approver for the stored requirements —
	// except a supervisor deciding for one of its own workers, which goes
	// through the charter path instead of the team-based
	// eligibility, unconditionally (even if the supervisor is also in an
	// approver team).
	workerSup, _, isWorkerRequest := workerOf(rec.agentName)
	var charterID string
	if isWorkerRequest && agent == workerSup {
		code, chID := s.charterApprovalOK(rec, agent)
		if code != "" {
			s.mu.Unlock()
			refuse(http.StatusForbidden, code)
			return
		}
		charterID = chID
	} else if !s.eligibleApprover(rec, "agent:"+agent) {
		s.mu.Unlock()
		refuse(http.StatusForbidden, "not_an_approver")
		return
	}
	digest := rec.digest
	keyLine := s.agentApproverKey(agent)
	instBefore := s.agentApprovalInstLocked(agent)
	s.mu.Unlock()

	// Test seam: runs in the window between the first locked check
	// block and the re-check after the signature verification; nil in
	// production.
	if h := s.agentDecisionTestHook; h != nil {
		h()
	}

	// 6. The agent has an approver_key and it verified the message. The key
	// is verified outside s.mu, as the human handler does for passkeys.
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(keyLine))
	if err != nil || pub.Verify(agentDecisionMessage(decision, digest), &sig) != nil {
		refuse(http.StatusForbidden, "bad_signature")
		return
	}

	s.mu.Lock()
	// re-check everything the first locked block checked. The
	// signature was verified without s.mu, and in that window the agent may
	// have been removed or suspended, the request may no longer be pending,
	// and the agent may no longer be eligible (the charter may have been
	// revoked). The same checks with the same codes are run again before
	// the decision is applied.
	_, enrolled := s.enrolledAgents[agent]
	if !enrolled {
		if _, ok := s.cfg.Agents[agent]; !ok {
			s.mu.Unlock()
			refuse(http.StatusForbidden, "not_an_approver")
			return
		}
	}
	if s.agentSuspendedLocked(agent) {
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, agentSuspended)
		return
	}
	// The signature was verified against the key read above: the agent must
	// still be that agent (not replaced by a re-enrolment under the same
	// name) and the key must be unchanged.
	if s.agentApproverKey(agent) != keyLine {
		s.mu.Unlock()
		refuse(http.StatusForbidden, "bad_signature")
		return
	}
	if s.agentApprovalInstLocked(agent) != instBefore {
		s.mu.Unlock()
		refuse(http.StatusForbidden, "not_an_approver")
		return
	}
	if rec.legacy() || s.effectiveState(rec) != statePending {
		s.mu.Unlock()
		refuse(http.StatusConflict, "not_pending")
		return
	}
	if rec.agentName == agent {
		s.mu.Unlock()
		refuse(http.StatusForbidden, "self_approval")
		return
	}
	if rec.operatorMode {
		s.mu.Unlock()
		refuse(http.StatusForbidden, "operator_needs_passkey")
		return
	}
	if rec.awsGrant != nil && decision == stateApproved {
		s.mu.Unlock()
		refuse(http.StatusForbidden, "aws_needs_passkey")
		return
	}
	if isWorkerRequest && agent == workerSup {
		// The whole charter path runs again, and must find the same charter.
		code, chID := s.charterApprovalOK(rec, agent)
		if code != "" {
			s.mu.Unlock()
			refuse(http.StatusForbidden, code)
			return
		}
		if chID != charterID {
			s.mu.Unlock()
			refuse(http.StatusForbidden, "no_charter")
			return
		}
	} else if !s.eligibleApprover(rec, "agent:"+agent) {
		s.mu.Unlock()
		refuse(http.StatusForbidden, "not_an_approver")
		return
	}
	// 7. Approve only: the agent has not already approved this request.
	if decision == stateApproved {
		for _, ap := range rec.approvals {
			if ap.Person == "agent:"+agent {
				s.mu.Unlock()
				refuse(http.StatusConflict, "already_approved")
				return
			}
		}
	}
	requester, reqID := rec.agentName, rec.grant.ID
	if rec.k8sGrant != nil {
		reqID = rec.k8sGrant.ID
	} else if rec.awsGrant != nil {
		reqID = rec.awsGrant.ID
	}
	s.applyDecisionLocked(r.Context(), w, rec, "agent:"+agent, "", decision, 0, charterID, nil, s.callerOf(r))
	// FYI ntfy: sent only when the agent's decision completed or denied the
	// request (not for a partial approval). The state is final now (a denied
	// request is terminal; a completed approval issued or failed). Recipients
	// are the persons eligible for the request.
	completedOrDenied := decision == stateDenied || s.effectiveState(rec) != statePending
	var targets []ntfyTarget
	if completedOrDenied {
		persons := s.eligibleApproverPersonsLocked(rec)
		targets = s.ntfyRecipients("decided_by_agent", persons)
	}
	s.mu.Unlock()
	if completedOrDenied && len(targets) > 0 {
		body := fmt.Sprintf("agent %s %s %s's request %s", agent, string(decision), requester, reqID)
		go s.ntfyPost(targets, "aja: decided by agent", s.cfg.PublicURL+"/r/"+reqID, "low", body)
	}
}

// auditEventBase returns the per-connector fields of an audit event for rec
// (kind "k8s" or "ssh").
func (s *Server) auditEventBase(rec *request) AuditEvent {
	if rec.awsGrant != nil {
		return AuditEvent{
			ID:         rec.awsGrant.ID,
			Agent:      rec.awsGrant.Agent,
			AgentInst:  rec.agentInst,
			Kind:       "aws",
			TTLSeconds: rec.awsGrant.TTL,
			AWS:        auditAWSOf(rec.awsGrant),
		}
	}
	if rec.k8sGrant != nil {
		return AuditEvent{
			ID:         rec.k8sGrant.ID,
			Agent:      rec.k8sGrant.Agent,
			AgentInst:  rec.agentInst,
			Kind:       "k8s",
			Cluster:    rec.k8sGrant.Cluster,
			Namespace:  rec.k8sGrant.Namespace,
			Rules:      rec.k8sGrant.Rules,
			TTLSeconds: rec.k8sGrant.TTL,
		}
	}
	return AuditEvent{
		ID:         rec.grant.ID,
		Agent:      rec.grant.Agent,
		AgentInst:  rec.agentInst,
		Kind:       "ssh",
		Host:       rec.grant.Host,
		Login:      rec.grant.Login,
		Principal:  rec.grant.Principal,
		Command:    rec.grant.Command,
		TTLSeconds: rec.grant.TTL,
	}
}

// decisionAudit builds the audit event for an approve or deny decision.
// Person and CredentialName both carry the person who decided (never a
// secret): the audit event has credential_name and person "agent:<name>"
// (the same value). ViaCharter is the charter of a supervisor's charter
// approval, empty otherwise.
func (s *Server) decisionAudit(decision string, rec *request, person string, viaCharter string, by callerInfo) AuditEvent {
	ev := s.auditEventBase(rec)
	// An agent's decision records where the deciding agent called from and
	// which incarnation of it decided (a person's decision records neither).
	if name, ok := strings.CutPrefix(person, "agent:"); ok {
		ev.PersonInst = s.agentIdentityLocked(name)
		ev.IP = by.ipPtr()
		ev.Peer = by.peerPtr()
		ev.Client = by.Client
	}
	ev.Event = decision
	ev.Labels = labelsPtr(rec.labels)
	ev.Person = strPtr(person)
	ev.CredentialName = strPtr(person)
	if viaCharter != "" {
		ev.ViaCharter = strPtr(viaCharter)
	}
	return ev
}

// auditDecisionFailed records a failed approval attempt.
func (s *Server) auditDecisionFailed(rec *request, code string) {
	ev := s.auditEventBase(rec)
	ev.Event = "approve_failed"
	ev.Labels = labelsPtr(rec.labels)
	ev.Error = strPtr(code)
	_ = s.audit.Append(ev)
}
