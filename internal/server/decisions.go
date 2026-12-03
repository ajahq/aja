package server

import (
	"context"
	"net/http"
	"time"

	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/passkey"
	"github.com/ajahq/aja/internal/sshca"
)

// ---------------------------------------------------------------------------
// POST /api/requests/{id}/approve and /deny

type assertionBody struct {
	CredentialID      string `json:"credential_id"`
	ClientDataJSON    string `json:"client_data_json"`
	AuthenticatorData string `json:"authenticator_data"`
	Signature         string `json:"signature"`
	// StandingSeconds is 0 (Off, the default: the assertion is over the grant
	// digest) or one of the standing windows (the
	// assertion is over the standing challenge and a standing approval is
	// created on success).
	StandingSeconds int `json:"standing_seconds"`
}

func (s *Server) handleApprove(w http.ResponseWriter, r *http.Request) {
	// Approve may create a standing approval: the
	// assertion is verified against the standing challenge when
	// standing_seconds is set.
	s.handleDecisionWithStanding(w, r, stateApproved)
}

func (s *Server) handleDeny(w http.ResponseWriter, r *http.Request) {
	s.handleDecisionWithStanding(w, r, stateDenied)
}

// handleDecisionWithStanding is the decision handler plus the standing-approval
// logic: when decision is approve and standing_seconds
// is set, the assertion is verified against the standing challenge and, on
// success, a standing approval is stored. For deny (or approve with Off) it
// verifies only the digest challenge.
func (s *Server) handleDecisionWithStanding(w http.ResponseWriter, r *http.Request, decision requestState) {
	id := r.PathValue("id")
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

	// Standing window: 0 (Off) is the plain grant digest; anything else must
	// be one of the offered windows.
	// The challenge the assertion is verified against defaults to the grant
	// digest and becomes the standing challenge when standing_seconds is set.
	challengeForVerify := func(rec *request) []byte {
		return rec.digest
	}
	if ab.StandingSeconds != 0 {
		if decision != stateApproved {
			writeError(w, http.StatusBadRequest, "bad_request")
			return
		}
		okWindow := false
		for _, w := range standingTTLs {
			if ab.StandingSeconds == w {
				okWindow = true
				break
			}
		}
		if !okWindow {
			writeError(w, http.StatusBadRequest, "bad_standing")
			return
		}
		challengeForVerify = func(rec *request) []byte {
			return grant.StandingChallenge(rec.digest, uint64(ab.StandingSeconds))
		}
	}
	// Deny: the passkey deny assertion is verified against the deny
	// challenge, not the grant digest, so a deny signature can never count
	// as an approval. Approve is unchanged (the plain grant digest). Agent
	// decisions (handleAgentDecision) sign the decision word themselves and
	// are not affected.
	if decision == stateDenied {
		challengeForVerify = func(rec *request) []byte {
			return grant.DenyChallenge(rec.digest)
		}
	}

	s.mu.Lock()
	rec, exists := s.requests[id]
	if !exists {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	// Standing approvals are not supported in operator mode: the
	// operator only verifies assertions over the plain grant digest, so a
	// standing assertion would be rejected there. Refuse up front, before any
	// passkey verification or state change: nothing is recorded, no assertion
	// is stored, the request stays pending, no audit event.
	if (rec.operatorMode || rec.awsGrant != nil) && ab.StandingSeconds != 0 {
		s.mu.Unlock()
		writeError(w, http.StatusBadRequest, "standing_not_supported")
		return
	}
	// Legacy (old-format) requests are never usable: they can never be
	// approved or denied, only the stored history remains.
	if rec.legacy() || s.effectiveState(rec) != statePending {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, passkey.ErrNotPending)
		return
	}
	// A paused aja approves nothing (denying still works): refuse before the
	// passkey is checked, so a person is told why at once.
	if decision == stateApproved && s.refusePausedLocked(w) {
		s.mu.Unlock()
		return
	}
	pk := s.passkeys.CredentialID(ab.CredentialID)
	if pk != nil {
		c := *pk
		pk = &c
	}
	s.mu.Unlock()

	// Steps 2-7 of passkey verification (verify exactly
	// as now, then check eligibility from the policy the request was
	// evaluated under).
	counter, err := passkey.VerifyCounter(pk, a, challengeForVerify(rec), s.origin, s.cfg.RPID)
	if err != nil {
		code := passkey.Code(err)
		if code == "" {
			code = "bad_request"
		}
		if decision == stateApproved {
			s.auditDecisionFailed(rec, code)
		}
		writeError(w, http.StatusForbidden, code)
		return
	}

	// The passkey is verified; the decision itself is applied under s.mu
	// (re-checking pending first, as a concurrent decision may have won).
	var opAssertion *stateAssertion
	if rec.operatorMode && decision == stateApproved {
		opAssertion = &stateAssertion{
			CredentialID:      ab.CredentialID,
			ClientDataJSON:    ab.ClientDataJSON,
			AuthenticatorData: ab.AuthenticatorData,
			Signature:         ab.Signature,
		}
	}
	if h := s.verifyTestHook; h != nil {
		h()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// The passkey that was verified must still exist, unchanged.
	if cur := s.passkeys.CredentialID(ab.CredentialID); cur == nil || cur.Person != pk.Person || cur.PublicKeySPKI != pk.PublicKeySPKI {
		writeError(w, http.StatusForbidden, passkey.ErrUnknownCredential)
		return
	}
	if code := s.acceptCounterLocked(pk.CredentialID, counter); code != "" {
		writeError(w, http.StatusForbidden, code)
		return
	}
	s.applyDecisionLocked(r.Context(), w, rec, pk.Person, pk.CredentialID, decision, ab.StandingSeconds, "", opAssertion, callerInfo{})
}

// applyDecisionLocked applies a verified decision (approve or deny) to rec:
// eligibility and duplicate-approval checks, the approval record or the deny,
// and the issue when the approvals complete the request. The caller holds
// s.mu and has already verified the signer (passkey for a person, the
// agent's approver key for an agent). standingSeconds
// is 0 when no standing approval may be created (agent decisions never do);
// it is forced to 0 for operator-mode requests, which never create a
// standing approval. assertion, when non-nil, is the exact human
// assertion of this approval, stored on the approval record once the
// approval is actually recorded (operator-mode requests only).
// viaCharter, when set, records the approval as granted through the charter
// of the requesting worker's supervisor: the recorded
// person's eligibility is bypassed, and the approval counts for every
// requirement whose rule is in the charter.
func (s *Server) applyDecisionLocked(ctx context.Context, w http.ResponseWriter, rec *request, person, credentialID string, decision requestState, standingSeconds int, viaCharter string, assertion *stateAssertion, by callerInfo) {
	// Re-check state under the lock (a concurrent decision may have won).
	if rec.legacy() || s.effectiveState(rec) != statePending {
		writeError(w, http.StatusConflict, passkey.ErrNotPending)
		return
	}
	if decision == stateApproved {
		// Every approval ends here, a person's, an agent approver's and a
		// supervisor's charter approval alike, so this is the one check that
		// no path around the earlier ones can skip.
		if s.refusePausedLocked(w) {
			return
		}
		// The requester must still be there: a request stored just after
		// the suspension, removal or charter end of its agent is cancelled
		// instead of approved.
		if inst, live := s.agentInstanceLocked(rec.agentName); !live || (rec.agentInst != "" && inst != rec.agentInst) {
			reason := "agent_suspended"
			if isWorkerName(rec.agentName) {
				reason = "charter_ended"
			}
			s.cancelRequestLocked(rec, reason)
			if err := s.writeState(); err != nil {
				s.fatalState("cancelled request not stored", "request_id", rec.grant.ID, "err", err)
			}
			writeError(w, http.StatusConflict, passkey.ErrNotPending)
			return
		}
		// The person must be a member of an approver team of at least one
		// requirement (else 403 not_an_approver) and must not have approved
		// this request already (409 already_approved). A supervisor's charter
		// approval is already fully checked in handleAgentDecision: the
		// eligibility check is bypassed for it (the supervisor may be in no
		// approver team of a rule in its charter).
		if viaCharter == "" && !s.eligibleApprover(rec, person) {
			writeError(w, http.StatusForbidden, "not_an_approver")
			return
		}
		for _, ap := range rec.approvals {
			if ap.Person == person {
				writeError(w, http.StatusConflict, "already_approved")
				return
			}
		}

		now := s.Now()
		prevApprovals, prevAssertions := len(rec.approvals), len(rec.assertions)
		rec.approvals = append(rec.approvals, requestApproval{
			Person:     person,
			Passkey:    credentialID,
			At:         now.Unix(),
			ViaCharter: viaCharter,
			AgentInst:  s.approvalInstForPersonLocked(person),
		})
		// Store the exact assertion only once the approval is actually
		// recorded: the operator issues for it, so a refused or
		// unsaved approval must not leave an assertion behind.
		if assertion != nil && rec.operatorMode {
			rec.assertions = append(rec.assertions, *assertion)
		}

		// when this approval completes the request, the decided
		// state is set before the single write below, so it is on disk
		// before the audit entry, the webhook and any credential or
		// cluster call. A crash afterwards leaves an approved request, never
		// a pending one with every approval it needs.
		satisfied := s.allRequirementsSatisfied(rec)
		if satisfied {
			rec.state = stateApproved
			if rec.k8sGrant != nil && !rec.operatorMode {
				// Direct mode: "issuing" is the first stored decided
				// state, so a crash never leaves "approved" with no token
				// and no objects. The "approved" audit entry follows the
				// token.
				rec.state = stateIssuing
			}
			rec.decidedBy = strPtr(person)
			decidedAt := now.Unix()
			rec.decidedAt = &decidedAt
			if rec.k8sGrant != nil {
				// The requested expiry, so the orphan cleanup sees an
				// approved request with a future expiry until the issue
				// sets the real one.
				rec.validBefore = now.Add(time.Duration(rec.k8sGrant.TTL) * time.Second)
			}
		}
		if err := s.writeState(); err != nil {
			// Nothing was stored: undo the in-memory change so the request
			// is exactly as it was and the approver can try again.
			rec.approvals = rec.approvals[:prevApprovals]
			rec.assertions = rec.assertions[:prevAssertions]
			if satisfied {
				rec.state = statePending
				rec.decidedBy, rec.decidedAt = nil, nil
				rec.validBefore = time.Time{}
			}
			writeError(w, http.StatusInternalServerError, "internal")
			return
		}
		if !satisfied {
			// Not yet approved: record the approval, stay pending.
			_ = s.audit.Append(s.decisionAudit("approval_recorded", rec, person, viaCharter, by))
			writeJSON(w, http.StatusOK, s.pendingDecisionResponse(rec))
			return
		}

		// Fully approved and stored: audit once, then issue. standing
		// creates the standing approval when one may be created:
		// only when this approval completes the
		// request and every requirement needs exactly 1 approval. The
		// passkey already verified the standing challenge above.
		// Operator-mode requests never reach this point with one:
		// standing approvals are refused up front.
		var standingCreated *standingApproval
		var standingLimitHit bool
		standing := func() {
			if standingSeconds != 0 && s.completingWithOneApproval(rec) {
				standingCreated = s.maybeCreateStanding(rec, person, credentialID, standingSeconds)
				if standingCreated == nil {
					standingLimitHit = true
				}
			}
		}

		if rec.awsGrant != nil {
			// AWS: the approver is the person who approved, from the
			// decision itself and from nowhere else. issueAWS audits the
			// approval itself once the credentials are issued, so a failed
			// issue has no "approved" entry.
			// s.mu is released during the STS call and held again on
			// return: rec.state is re-read below, never assumed.
			s.issueAWS(rec, person, viaCharter)
			standing()
		} else if rec.k8sGrant != nil {
			// K8s direct mode: the decision is stored, then the request is
			// held in "issuing" while the cluster is called. The approval
			// is audited (and the standing approval created) only once the
			// token exists, so a failed issue has no "approved" entry.
			// Operator mode announces first: the operator, not aja, issues.
			// s.mu is released during the cluster calls of a direct-mode
			// issue and held again on return: rec.state is re-read below.
			s.issueK8s(ctx, rec, func() {
				_ = s.audit.Append(s.decisionAudit(string(decision), rec, person, viaCharter, by))
				standing()
			})
		} else {
			result, err := sshca.Build(s.caKey, rec.agentPub, &sshca.Grant{
				ID:        rec.grant.ID,
				Principal: rec.grant.Principal,
				Address:   rec.grant.Address,
				Command:   rec.grant.Command,
				TTL:       rec.grant.TTL,
				KeyFP:     rec.grant.KeyFP,
				Digest:    rec.digest,
			}, s.Now(), s.tv().Hosts[rec.grant.Host].HostKeys)
			if err != nil {
				// The approval was stored but no certificate exists: the
				// request is failed (stored), and "approved" is never
				// announced.
				rec.state = stateFailed
				rec.failError = strPtr("internal")
				s.mustWriteState("failed approval not stored")
				writeError(w, http.StatusInternalServerError, "internal")
				return
			}
			rec.certificate = result.Certificate
			rec.knownHosts = result.KnownHosts
			rec.address = result.Address
			rec.principal = result.Principal
			rec.validBefore = result.ValidBefore
			s.noteCertExpiryLocked(result.ValidBefore)
			_ = s.audit.Append(s.decisionAudit(string(decision), rec, person, viaCharter, by))
			standing()
		}

		if err := s.writeState(); err != nil {
			// The credential (or the decision) is in memory and the file
			// does not have it: stop while s.mu is held, so the agent cannot
			// poll it. The restart loads what the file has. (The answer
			// below is only reached when a test replaces the exit.)
			s.fatalState("approval not stored", "request_id", rec.grant.ID, "err", err)
			writeError(w, http.StatusInternalServerError, "internal")
			return
		}

		resp := map[string]string{"state": string(rec.state)}
		if rec.k8sGrant != nil && rec.state == stateFailed {
			// The stored code: k8s_error, or the reason (agent_suspended,
			// charter_ended) when the issue was discarded because the
			// agent was suspended or its charter ended during the calls.
			resp["error"] = "k8s_error"
			if rec.failError != nil {
				resp["error"] = *rec.failError
			}
		}
		if rec.awsGrant != nil && rec.state == stateFailed {
			// The stored code: aws_error, or agent_suspended when the issue
			// was discarded because the agent was suspended or its charter
			// ended during the STS call.
			resp["error"] = "aws_error"
			if rec.failError != nil {
				resp["error"] = *rec.failError
			}
		}
		if standingCreated != nil {
			resp["standing_id"] = standingCreated.ID
			s.mustWriteState("standing approval not stored")
		} else if standingLimitHit {
			// The 11th standing approval for one agent is not created; the
			// human approval still succeeds and the page says so.
			resp["standing_limit"] = "too_many_standing"
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}

	// Deny: any person eligible to approve may deny; the request becomes
	// denied.
	if !s.eligibleApprover(rec, person) {
		writeError(w, http.StatusForbidden, "not_an_approver")
		return
	}
	// a request whose approvals are already satisfied is decided
	// (a crash left it pending after it was announced as approved): it
	// cannot be denied.
	if len(rec.approvals) > 0 && s.allRequirementsSatisfied(rec) {
		writeError(w, http.StatusConflict, "already_approved")
		return
	}
	now := s.Now()
	rec.state = decision
	rec.decidedBy = strPtr(person)
	decidedAt := now.Unix()
	rec.decidedAt = &decidedAt
	// The audit line first, then the state: no decision is stored without
	// its record. A failed write stops the process (memory is ahead of the
	// file); the answer below is only reached when a test replaces the exit.
	_ = s.audit.Append(s.decisionAudit(string(decision), rec, person, "", by))
	if err := s.writeState(); err != nil {
		s.fatalState("denial not stored", "request_id", rec.grant.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"state": string(rec.state)})
}

// pendingDecisionResponse is the response of an approval that did not yet
// satisfy every requirement: {state: "pending", approvals: [...],
// requirements: [... with have/need]}. Caller holds s.mu.
func (s *Server) pendingDecisionResponse(rec *request) map[string]any {
	approvals := make([]requestApproval, 0, len(rec.approvals))
	approvals = append(approvals, rec.approvals...)
	return map[string]any{
		"state":        string(statePending),
		"approvals":    approvals,
		"requirements": s.requirementsFor(rec),
	}
}
