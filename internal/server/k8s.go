// K8s connector server logic: request validation, the issue sequence with
// rollback, status fields, and periodic/startup cleanup.

package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/k8s"
	"github.com/ajahq/aja/internal/par"
	"github.com/ajahq/aja/internal/policy"
)

const (
	// k8sLabelRequest marks all objects created for a request.
	k8sLabelRequest = "aja.dev/request"
	// k8sLabelExpires carries the unix valid_before as a label.
	k8sLabelExpires = "aja.dev/expires"
)

// k8sCreateBody is the untrusted body of POST /api/k8s/requests.
type k8sCreateBody struct {
	Cluster   string `json:"cluster"`
	Namespace string `json:"namespace"`
	Rules     []struct {
		Resource string   `json:"resource"`
		Verbs    []string `json:"verbs"`
		Names    []string `json:"names"`
	} `json:"rules"`
	TTL    *int   `json:"ttl_seconds"`
	Reason string `json:"reason"`
	// RecipientKey is the standard base64 of the 32-byte X25519 public key
	// of the requesting agent, which the operator seals the issued token to
	// (operator-mode clusters): required there, and must be absent
	// for direct clusters.
	RecipientKey string `json:"recipient_key"`
	// HasRecipientKey is true when the key was present in the body (the
	// empty string is legal JSON, so presence is tracked separately).
	HasRecipientKey bool `json:"-"`
}

// handleCreateK8sRequest implements POST /api/k8s/requests (agent bearer).
// Validation order, first failure wins: 401 token, then unknown_cluster,
// namespace_not_allowed, resource_not_allowed, verb_not_allowed, bad_names,
// names_required, bad_ttl, bad_reason.
func (s *Server) handleCreateK8sRequest(w http.ResponseWriter, r *http.Request) {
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
	if s.refuseIfPaused(w, agent, "k8s", caller) {
		return
	}
	if s.refuseIfOverRate(w, agent, "k8s", caller) || s.refuseIfOverCap(w, agent, "k8s", caller) {
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	var cb k8sCreateBody
	if err := json.Unmarshal(body, &cb); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	// Presence of recipient_key: unmarshal the raw body to tell
	// apart an absent field from an empty string.
	var rawBody map[string]json.RawMessage
	if err := json.Unmarshal(body, &rawBody); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	_, cb.HasRecipientKey = rawBody["recipient_key"]

	rules := make([]grant.K8sRuleRequest, 0, len(cb.Rules))
	for _, r := range cb.Rules {
		rules = append(rules, grant.K8sRuleRequest{
			Resource: r.Resource,
			Verbs:    r.Verbs,
			Names:    r.Names,
		})
	}
	ttlSet := cb.TTL != nil
	ttl := 0
	if ttlSet {
		ttl = *cb.TTL
	}
	req := &grant.K8sRequest{
		Cluster:   cb.Cluster,
		Namespace: cb.Namespace,
		Rules:     rules,
		TTL:       ttl,
		TTLSet:    ttlSet,
		Reason:    cb.Reason,
	}
	v := s.k8sValidator()
	if err := v.Validate(req); err != nil {
		code := grant.Code(err)
		if code == grant.K8sErrBadTTL {
			// The duration is out of range: say what the range is.
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error":   code,
				"message": s.k8sRefusalMessage(agent, code, cb.Cluster, cb.Namespace, k8sResourceNames(rules)),
			})
			return
		}
		if code == grant.K8sErrUnknownCluster || code == grant.K8sErrBadRequest {
			s.auditRefusal(AuditEvent{
				Event:      AuditEventRefused,
				Agent:      agent,
				AgentInst:  s.agentIdentity(agent),
				IP:         caller.ipPtr(),
				Peer:       caller.peerPtr(),
				Client:     caller.Client,
				Kind:       "k8s",
				Cluster:    cb.Cluster,
				Namespace:  cb.Namespace,
				Rules:      grant.NormalizedRules(rules),
				TTLSeconds: ttl,
				Error:      strPtr(code),
			}, code)
		}
		writeError(w, http.StatusBadRequest, code)
		return
	}

	// Evaluate the policy at submission. Resource names
	// use the config form ("pods", "pods/log", "deployments.apps").
	// Lock allowMu immediately before building the policy.Request: the defer
	// keeps it held until the record is in s.requests, so concurrent requests
	// cannot all see the same use count. Lock
	// order is always allowMu then s.mu.
	// allowMu is released as soon as the record is in s.requests (before any
	// cluster call), or on return.
	s.allowMu.Lock()
	allowHeld := true
	releaseAllow := func() {
		if allowHeld {
			allowHeld = false
			s.allowMu.Unlock()
		}
	}
	defer releaseAllow()
	usesNow := s.Now()
	// Read the policy model and its version together with the allow-use
	// count in one critical section: the requirement
	// snapshot is evaluated against exactly the policy version it records,
	// and every insertion below re-checks that version under the lock.
	s.mu.Lock()
	psModel, psVersion, psGen := s.ps.model, s.ps.version, s.modelGen
	agentInst, agentLive := s.agentInstanceLocked(agent)
	labels := s.agentLabelsLocked(agent)
	uses := s.allowUsesLocked(agent, usesNow)
	s.mu.Unlock()
	if !agentLive {
		writeError(w, http.StatusUnauthorized, agentSuspended)
		return
	}
	if h := s.submitTestHook; h != nil {
		h()
	}
	plReq := policy.Request{
		Agent:      agent,
		Labels:     labels,
		Kind:       "k8s",
		Cluster:    cb.Cluster,
		Namespace:  cb.Namespace,
		Reason:     cb.Reason,
		TTLSeconds: ttl,
		AllowUses:  uses,
	}
	for _, rr := range grant.NormalizedRules(rules) {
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
	res, perr := policy.Evaluate(psModel, plReq)
	if perr != nil {
		// 2.5: deny → 403 denied_by_policy (body also gives rule), no
		// match → 403 no_matching_rule, bad TTL → 400 bad_ttl.
		var ee *policy.EvaluationError
		if asError(perr, &ee) {
			status := http.StatusBadRequest
			body := map[string]any{"error": ee.Code}
			switch ee.Code {
			case policy.ErrDenied, policy.ErrNoMatch:
				status = http.StatusForbidden
				if ee.Rule != "" {
					body["rule"] = ee.Rule
				}
			case policy.ErrReasonFormat:
				ex := policy.ExplainK8s(psModel, plReq)
				status = reasonFormatBody(body, ex.ReasonPattern, ex.ReasonHint)
			}
			// The message tells the agent what to do next.
			if msg := s.k8sRefusalMessage(agent, ee.Code, cb.Cluster, cb.Namespace, k8sResourceNames(rules)); msg != "" {
				body["message"] = msg
			}
			// A person must be able to see the refusal.
			s.auditRefusal(AuditEvent{
				Event:      AuditEventRefused,
				Agent:      agent,
				AgentInst:  agentInst,
				IP:         caller.ipPtr(),
				Peer:       caller.peerPtr(),
				Client:     caller.Client,
				Kind:       "k8s",
				Cluster:    cb.Cluster,
				Namespace:  cb.Namespace,
				Rules:      grant.NormalizedRules(rules),
				TTLSeconds: ttl,
				Error:      strPtr(ee.Code),
			}, ee.Code)
			writeJSON(w, status, body)
			return
		}
		writeError(w, http.StatusBadRequest, policyCode(perr))
		return
	}
	ruleNames := make([]string, 0, len(res.Requirements))
	for _, req := range res.Requirements {
		ruleNames = append(ruleNames, req.Rule)
	}
	// The requirement rule names (in file order) are stored in the grant
	// document, evaluated under this policy version.
	now := s.Now()
	cl, ok := s.k8sClusters[cb.Cluster]
	if !ok {
		s.auditRefusal(AuditEvent{
			Event: AuditEventRefused, Agent: agent, AgentInst: agentInst, IP: caller.ipPtr(), Peer: caller.peerPtr(),
			Client: caller.Client, Kind: "k8s", Cluster: cb.Cluster, Namespace: cb.Namespace,
			Rules: grant.NormalizedRules(rules), TTLSeconds: ttl, Error: strPtr("unknown_cluster"),
		}, "unknown_cluster")
		writeError(w, http.StatusNotFound, "unknown_cluster")
		return
	}

	// recipient_key: required for operator-mode
	// clusters (400 bad_recipient_key when missing or not standard base64 of
	// 32 bytes). For direct clusters the agent always sends one too:
	// a present but invalid key is 400 bad_recipient_key, while a valid key is
	// accepted and ignored — it is not put in the v2 grant and not stored, so
	// direct-mode grants and digests stay byte-identical.
	switch cl.mode {
	case "operator":
		if !cb.HasRecipientKey || !validRecipientKey(cb.RecipientKey) {
			writeError(w, http.StatusBadRequest, "bad_recipient_key")
			return
		}
	case "direct":
		if cb.HasRecipientKey && !validRecipientKey(cb.RecipientKey) {
			writeError(w, http.StatusBadRequest, "bad_recipient_key")
			return
		}
	}

	// An allow rule has no approvers, and an operator-mode cluster is only
	// ever approved by a person. Refuse the request now: it would stay
	// pending with no requirement and nobody could approve it.
	if cl.mode == "operator" && res.Decision == "allow" {
		const code = "allow_not_supported_in_operator_mode"
		s.auditRefusal(AuditEvent{
			Event:      AuditEventRefused,
			Agent:      agent,
			AgentInst:  agentInst,
			IP:         caller.ipPtr(),
			Peer:       caller.peerPtr(),
			Client:     caller.Client,
			Kind:       "k8s",
			Cluster:    cb.Cluster,
			Namespace:  cb.Namespace,
			Rules:      grant.NormalizedRules(rules),
			TTLSeconds: ttl,
			Rule:       strPtr(res.Rule),
			Error:      strPtr(code),
		}, code)
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error": code,
			"rule":  res.Rule,
			"message": "Cluster " + cb.Cluster + " is in operator mode, and a person must approve every request there. " +
				"The allow rule " + res.Rule + " cannot approve this request. Ask the policy owner to add an approve rule for this scope.",
		})
		return
	}

	g, grantJSON, digest, err := grant.NewK8s(
		agent, cb.Cluster, cl.apiServer, cl.identityNamespace, cb.Namespace,
		grant.NormalizedRules(rules), ttl, cb.Reason,
		now.Unix(), s.cfg.Policy.ApprovalWindowSeconds, psVersion, ruleNames)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}

	rec := &request{
		k8sGrant:      &g,
		grantJSON:     grantJSON,
		digest:        digest,
		agentName:     agent,
		agentInst:     agentInst,
		caller:        caller,
		labels:        labels,
		charterID:     charterOfInst(agentInst),
		k8sCluster:    cb.Cluster,
		k8sEntry:      cl,
		state:         statePending,
		policyVersion: psVersion,
		policyGen:     psGen,
		requirements:  res.Requirements,
	}
	// Operator-mode cluster: the grant is v4 (the v2 fields in the
	// same order plus recipient_key and approvals_required last), and pre-approval and standing
	// approvals do not apply — the request always goes pending, and only a
	// human passkey signature can approve it.
	operatorMode := cl.mode == "operator"
	if operatorMode {
		rec.operatorMode = true
		rec.recipientKey = cb.RecipientKey
		g3, d3, err := grant.K8sGrantV4(g, cb.RecipientKey, approvalsRequired(psModel, res.Requirements))
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal")
			return
		}
		rec.grantJSON = g3
		rec.digest = d3
	}

	// Operator-mode clusters never auto-approve or pre-approve:
	// the request always goes pending and only a human passkey signature
	// can approve it.
	if operatorMode {
		s.pendingK8sRequest(w, &g, rec, agent, cb.Cluster, cb.Namespace)
		return
	}

	// A standing approval matches: auto-approve and issue immediately with
	// decision "standing". Deny rules still
	// won: they rejected the request above before this is reached.
	if res.Decision != "allow" {
		s.mu.Lock()
		// The policy may have changed since the snapshot above: re-check the
		// version under the same lock that stores the request, fail closed
		// with 409 when the policy version moved. A matching
		// standing approval cannot rescue a request whose version moved.
		// A suspension or removal since authenticate refuses the request too.
		if !s.agentCurrentLocked(rec) {
			s.mu.Unlock()
			writeError(w, http.StatusUnauthorized, agentSuspended)
			return
		}
		if s.refusePausedLocked(w) {
			s.mu.Unlock()
			return
		}
		if s.refuseOverCapLocked(w, rec) {
			s.mu.Unlock()
			return
		}
		if s.policyMovedLocked(rec) {
			s.mu.Unlock()
			writeError(w, http.StatusConflict, "policy_changed")
			return
		}
		if st := s.applyStandingAutoApproval(rec); st != nil {
			// "standing_used" is the announcement; the issue holds the
			// request in "issuing" while s.mu is released. The record is
			// stored: other creates need not wait for the cluster.
			releaseAllow()
			s.issueK8s(r.Context(), rec, nil)
			finalState := rec.state
			s.mu.Unlock()
			// FYI notification for the standing auto-approval, same as the SSH path; only when access
			// was given.
			if finalState == stateApproved {
				s.notifyStandingUsed(rec, agent, st)
			}
			resp := map[string]any{
				"id":          g.ID,
				"approve_url": s.cfg.PublicURL + "/r/" + g.ID,
				"state":       string(finalState),
				"standing_id": st.ID,
			}
			if finalState == stateFailed {
				resp["error"] = "k8s_error"
			}
			writeJSON(w, http.StatusCreated, resp)
			return
		}
		s.mu.Unlock()
		s.pendingK8sRequest(w, &g, rec, agent, cb.Cluster, cb.Namespace)
		return
	}

	// An allow rule pre-approved the request: it is created already approved
	// and issued immediately, with decision "allow" and
	// allow_rule in the grant.
	if res.Decision == "allow" {
		// "issuing" is the first stored decided state (see issueK8s).
		rec.state = stateIssuing
		rec.allowRule = res.Rule
		grantJSON = g.SetAllow(res.Rule)
		rec.k8sGrant = &g
		var d = [32]byte(sha256.Sum256(grantJSON))
		rec.grantJSON = grantJSON
		rec.digest = d[:]
		now2 := s.Now()
		decidedAt := now2.Unix()
		rec.decidedAt = &decidedAt
		s.mu.Lock()
		// The policy may have changed since the snapshot above: re-check the
		// version under the same lock that stores the request, fail closed
		// with 409 when the policy version moved.
		// A suspension or removal since authenticate refuses the request too.
		if !s.agentCurrentLocked(rec) {
			s.mu.Unlock()
			writeError(w, http.StatusUnauthorized, agentSuspended)
			return
		}
		if s.refusePausedLocked(w) {
			s.mu.Unlock()
			return
		}
		if s.refuseOverCapLocked(w, rec) {
			s.mu.Unlock()
			return
		}
		if s.policyMovedLocked(rec) {
			s.mu.Unlock()
			writeError(w, http.StatusConflict, "policy_changed")
			return
		}
		s.recordAgentSeenLocked(agent)
		s.requests[g.ID] = rec
		if stateErr := s.writeState(); stateErr != nil {
			// Nothing was stored: the request does not exist (it would stay
			// issuing for ever and count against the allow rule).
			delete(s.requests, g.ID)
			s.mu.Unlock()
			writeError(w, http.StatusInternalServerError, "internal")
			return
		}
		releaseAllow()
		// Issue the K8s token now, exactly as after a human approval. s.mu
		// is held from the store to the start of the issue, which then
		// persists "issuing" (issueK8s releases s.mu during the cluster
		// calls). The auto_approved entry is written only once the token
		// exists.
		s.issueK8s(r.Context(), rec, func() {
			_ = s.audit.Append(AuditEvent{
				Event:         "auto_approved",
				ID:            g.ID,
				Agent:         agent,
				AgentInst:     agentInst,
				IP:            caller.ipPtr(),
				Peer:          caller.peerPtr(),
				Client:        caller.Client,
				Kind:          "k8s",
				Cluster:       g.Cluster,
				Namespace:     g.Namespace,
				Rules:         g.Rules,
				TTLSeconds:    g.TTL,
				Rule:          strPtr(res.Rule),
				PolicyVersion: intPtr(rec.policyVersion),
				Labels:        labelsPtr(rec.labels),
			})
		})
		finalState := rec.state
		s.mu.Unlock()

		// The notice says access was given: send it only when it was.
		if finalState == stateApproved {
			s.notifyK8sPreApproved(&g, agent, cb.Cluster, cb.Namespace, res.Rule)
		}

		resp := map[string]any{
			"id":          g.ID,
			"approve_url": s.cfg.PublicURL + "/r/" + g.ID,
			"state":       string(finalState),
			"allow_rule":  res.Rule,
		}
		if finalState == stateFailed {
			resp["error"] = "k8s_error"
		}
		writeJSON(w, http.StatusCreated, resp)
		return
	}

	// Unreachable: the operator, standing and allow paths above all return.
	panic("unreachable")
}

// pendingK8sRequest stores the K8s request as pending, writes the state
// file and responds 201 with the request ID and approve URL. It is the only
// pending path for direct clusters (no matching standing approval) and the
// only path for operator-mode clusters (pre-approval and standing
// approvals are off, the request always goes pending). Caller holds
// allowMu; s.mu is taken briefly.
func (s *Server) pendingK8sRequest(w http.ResponseWriter, g *grant.K8sGrant, rec *request, agent, cluster, namespace string) {
	s.mu.Lock()
	// The policy may have changed since the snapshot above: re-check the
	// version under the same lock that stores the request, fail closed
	// with 409 when the policy version moved.
	// A suspension or removal since authenticate refuses the request too.
	if !s.agentCurrentLocked(rec) {
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, agentSuspended)
		return
	}
	if s.refusePausedLocked(w) {
		s.mu.Unlock()
		return
	}
	if s.refuseOverCapLocked(w, rec) {
		s.mu.Unlock()
		return
	}
	if s.policyMovedLocked(rec) {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "policy_changed")
		return
	}
	s.recordAgentSeenLocked(agent)
	s.requests[g.ID] = rec
	if stateErr := s.writeState(); stateErr != nil {
		delete(s.requests, g.ID)
		s.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	// The approval summary of the pending request: who may decide
	// it and where to load it. For an operator-mode cluster the list of
	// approver agents is empty: only a human passkey may decide it. Audited
	// under the lock, so no decision is logged before the request.
	_ = s.audit.Append(AuditEvent{
		Event:      "requested",
		ID:         g.ID,
		Agent:      agent,
		AgentInst:  rec.agentInst,
		IP:         rec.caller.ipPtr(),
		Peer:       rec.caller.peerPtr(),
		Client:     rec.caller.Client,
		Kind:       "k8s",
		Cluster:    g.Cluster,
		Namespace:  g.Namespace,
		Rules:      g.Rules,
		TTLSeconds: g.TTL,
		Approval:   s.approvalInfoLocked(rec),
		Labels:     labelsPtr(rec.labels),
	})
	s.mu.Unlock()
	s.notifyK8sRequest(g, agent, cluster, namespace)
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":          g.ID,
		"approve_url": s.cfg.PublicURL + "/r/" + g.ID,
		"state":       string(statePending),
	})
}

// validRecipientKey reports whether s is the standard base64 encoding of
// exactly 32 bytes (an X25519 public key). The decoding must be
// exact: a single invalid character, non-canonical padding or any other
// length is rejected.
func validRecipientKey(s string) bool {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw) != 32 {
		return false
	}
	return true
}

// k8sValidator builds the K8s request validator from the configuration.
func (s *Server) k8sValidator() *grant.K8sValidator {
	clusters := make(map[string]grant.K8sClusterInfo, len(s.tv().Clusters))
	for name, c := range s.tv().Clusters {
		ns := make(map[string]map[string][]string, len(c.Namespaces))
		for n, res := range c.Namespaces {
			ns[n] = res
		}
		clusters[name] = grant.K8sClusterInfo{APIServer: c.APIServer, Namespaces: ns}
	}
	return grant.NewK8sValidator(grant.K8sOptions{
		Clusters:      clusters,
		MaxTTLSeconds: s.tv().K8sMaxTTLSeconds,
	})
}

// notifyK8sRequest sends an ntfy push for a new K8s request (same rules as
// SSH: 5 s timeout, failures logged and ignored). Recipients: the global
// channel plus the personal channels of the persons eligible to approve the
// request. It never includes any secret.
func (s *Server) notifyK8sRequest(g *grant.K8sGrant, agent, cluster, namespace string) {
	s.mu.Lock()
	rec := s.requests[g.ID]
	if rec == nil || s.effectiveState(rec) != statePending {
		// Decided or gone meanwhile: nobody needs to be asked.
		s.mu.Unlock()
		return
	}
	persons := s.eligibleApproverPersonsLocked(rec)
	targets := s.ntfyRecipients("approval_needed", persons)
	s.mu.Unlock()
	if len(targets) == 0 {
		return
	}
	ttlMin := (g.TTL + 59) / 60
	if ttlMin < 1 {
		ttlMin = 1
	}
	body := k8sSentence(agent, "wants to", g.Rules, namespace, cluster, ttlMin, g.Reason)
	go s.ntfyPost(targets, "aja: approval needed", s.cfg.PublicURL+"/r/"+g.ID, "high", body)
}

// notifyK8sPreApproved sends the FYI push notification for a pre-approved
// K8s request. Sent only when the matching allow rule
// has notify set (default true). Recipients: the personal channels of the
// persons eligible for the request, or of the owners when the allow
// rule names no approver (preApprovedPersonsLocked).
func (s *Server) notifyK8sPreApproved(g *grant.K8sGrant, agent, cluster, namespace, rule string) {
	s.mu.Lock()
	notify := true
	for _, r := range s.ps.model.Rules {
		if r.Name == rule {
			notify = r.Notify == nil || *r.Notify
			break
		}
	}
	persons := s.preApprovedPersonsLocked(s.requests[g.ID])
	var targets []ntfyTarget
	if notify {
		targets = s.ntfyRecipients("pre_approved", persons)
	}
	s.mu.Unlock()
	if !notify || len(targets) == 0 {
		return
	}
	ttlMin := (g.TTL + 59) / 60
	if ttlMin < 1 {
		ttlMin = 1
	}
	body := k8sSentence(agent, "was allowed to", g.Rules, namespace, cluster, ttlMin, "") + " (rule " + rule + ")"
	go s.ntfyPost(targets, "aja: pre-approved", s.cfg.PublicURL+"/r/"+g.ID, "low", body)
}

// ---------------------------------------------------------------------------
// Issue sequence, called from handleDecision after a
// verified approval.

// k8sIssueResult is what the cluster calls of a direct-mode issue return.
type k8sIssueResult struct {
	token   string
	expires time.Time
	created []string // object kinds created, in order
	step    string   // the failed step, when err is set
	err     error
}

// issueK8s issues the access of an approved Kubernetes request. announce, when
// not nil, writes the approval to the audit log and the webhooks (and the
// standing approval, if any). The caller holds s.mu.
//
// Operator mode: announce runs first, then the AccessGrant is created with
// s.mu released (and held again on return, so callers re-read rec.state).
// The request stays approved until the operator issues.
//
// Direct mode follows the AWS protocol (issueAWS). s.mu is RELEASED during the
// issuer-token read and the cluster calls and held again on return, so callers
// re-read rec.state.
//
//  1. under s.mu: rec.state = issuing and the state file is written. A crash
//     now leaves "issuing", which startup turns into failed after it deletes
//     the labelled objects (never re-issued);
//  2. s.mu released: ServiceAccount, Role, RoleBinding and token. On any
//     failure the objects created so far are deleted;
//  3. s.mu re-taken: if rec is still issuing it becomes approved with the
//     token (in memory only), the state is written, then announce runs. On
//     a failure it becomes failed with "issue_failed" audited and no
//     "approved" entry. If the state changed meanwhile (agent suspended,
//     charter ended) the objects are deleted and "issue_discarded" is
//     audited.
func (s *Server) issueK8s(ctx context.Context, rec *request, announce func()) {
	// Issuing must finish, and roll back on failure, even when the
	// approver's connection drops: the decision is already stored.
	ctx = context.WithoutCancel(ctx)
	id := rec.k8sGrant.ID
	kg := rec.k8sGrant
	cl, ok := s.k8sClusters[rec.k8sCluster]
	if !ok {
		s.failK8s(rec, "token")
		return
	}
	// The token file is read without s.mu (a disk read must not block the
	// server). The request may change meanwhile (agent suspended, charter
	// ended): the state is re-checked after s.mu is taken again, and a
	// changed request is not issued.
	entryState := rec.state
	if rec.operatorMode {
		// An operator-mode request is approved with no AccessGrant yet while
		// the file is read: the sweeps must not take the 404 of the missing
		// grant for an operator that never issued (opCreating, as during the
		// create call below).
		rec.opCreating = true
	}
	s.mu.Unlock()
	issuerToken, err := cl.loadToken()
	s.mu.Lock()
	if rec.operatorMode {
		// Every return (discard, token error, create done) clears the mark
		// with s.mu held, as the callers expect the lock held on return.
		defer func() { rec.opCreating = false }()
	}
	if rec.state != entryState {
		_ = s.audit.Append(AuditEvent{
			Event:     "issue_discarded",
			ID:        id,
			Agent:     kg.Agent,
			AgentInst: rec.agentInst,
			Kind:      "k8s",
			Cluster:   kg.Cluster,
			Namespace: kg.Namespace,
			Rules:     kg.Rules,
			Error:     strPtr("request is " + string(rec.state) + " after the issuer token was read; nothing was created"),
			Reason:    rec.failError,
		})
		return
	}
	if err != nil {
		s.logger().Error("k8s issue: cannot read issuer token", "request_id", id, "err", err)
		s.failK8s(rec, "token")
		return
	}
	if rec.operatorMode {
		// Operator-mode cluster: do not run the direct issue
		// sequence. Create the AccessGrant with the stored grant bytes and
		// the stored human assertions; the operator issues the token and
		// seals it to the agent's recipient key. Any other failure than a
		// 409 fails the request with k8s_error, audited, and nothing is
		// retried. Until the operator marks it issued the request stays
		// approved (issuing); the k8s sweeper polls its status.
		if announce != nil {
			announce()
		}
		name := strings.ReplaceAll(id, "_", "-")
		ag := &k8s.AccessGrant{
			APIVersion: "aja.dev/v1alpha1",
			Kind:       "AccessGrant",
			Metadata:   k8s.ObjectMeta{Name: name},
			Spec: k8s.AccessGrantSpec{
				Grant:     base64.StdEncoding.EncodeToString(rec.grantJSON),
				Approvals: grantAssertions(rec.assertions),
			},
		}
		// The create call runs without s.mu (the poll skips the request
		// meanwhile, since the grant may not exist yet).
		rec.opCreating = true
		s.mu.Unlock()
		cerr := k8s.CreateAccessGrant(ctx, cl.apiServer, cl.transport, issuerToken, ag)
		s.mu.Lock()
		rec.opCreating = false
		if rec.state != stateApproved || rec.k8sCleaned {
			// Suspended or revoked during the call: the revoke path already
			// failed the request. A grant that was created anyway is
			// deleted, not left for the operator to issue.
			if cerr == nil {
				s.mu.Unlock()
				gone := s.deleteOperatorGrant(rec)
				s.mu.Lock()
				if !gone {
					// A revoke may have marked the request cleaned on a 404
					// before the create landed; the sweep must retry.
					rec.k8sCleaned = false
				}
			}
			_ = s.audit.Append(AuditEvent{
				Event:     "issue_discarded",
				ID:        id,
				Agent:     kg.Agent,
				AgentInst: rec.agentInst,
				Kind:      "k8s",
				Cluster:   kg.Cluster,
				Namespace: kg.Namespace,
				Rules:     kg.Rules,
				Error:     strPtr("request is " + string(rec.state) + " after the cluster call; access deleted, not delivered"),
				Reason:    rec.failError,
			})
			return
		}
		if cerr != nil {
			s.logger().Error("k8s issue: create accessgrant failed", "request_id", id, "err", cerr)
			rec.state = stateFailed
			code := "k8s_error"
			rec.failError = &code
			if werr := s.writeState(); werr != nil {
				s.fatalState("k8s issue: state write failed", "request_id", id, "err", werr)
			}
			_ = s.audit.Append(AuditEvent{
				Event:     "issue_failed",
				ID:        id,
				Agent:     kg.Agent,
				AgentInst: rec.agentInst,
				Kind:      "k8s",
				Cluster:   kg.Cluster,
				Namespace: kg.Namespace,
				Rules:     kg.Rules,
				Error:     strPtr(k8sFailureError("accessgrant", cerr)),
			})
			return
		}
		rec.validBefore = s.Now().Add(time.Duration(kg.TTL) * time.Second)
		rec.opGrantCreatedAt = s.Now()
		if werr := s.writeState(); werr != nil {
			s.fatalState("k8s issue: state write failed", "request_id", id, "err", werr)
		}
		return
	}

	// 1. Persist "issuing" before any cluster call (the callers store it
	// as the decided state already; the write is repeated only if not).
	rec.k8sToken = ""
	if rec.state != stateIssuing {
		rec.state = stateIssuing
		if werr := s.writeState(); werr != nil {
			s.fatalState("k8s issue: state write failed", "request_id", id, "err", werr)
			s.failK8s(rec, "state")
			return
		}
	}

	// 2. The cluster calls without s.mu.
	name := grant.K8sObjectName(id)
	// The expires label carries the unix valid_before. The cluster may
	// shorten (never lengthen) the token, so the label is the requested
	// expiry (now + TTL): startup cleanup may therefore keep an object for
	// at most one TTL past its real expiry, and the token itself is already
	// dead by then (deleting the ServiceAccount invalidates it anyway).
	labels := map[string]string{
		k8sLabelRequest: id,
		k8sLabelExpires: strconv.FormatInt(s.Now().Add(time.Duration(kg.TTL)*time.Second).Unix(), 10),
	}
	s.mu.Unlock()
	res := s.k8sCreateAccess(ctx, cl, issuerToken, kg, name, labels)
	s.mu.Lock()

	// 3. Record the result, unless the request changed meanwhile.
	if rec.state != stateIssuing {
		if res.err == nil {
			// The objects exist and nobody may use them: delete them.
			s.mu.Unlock()
			s.rollbackK8s(ctx, cl, issuerToken, name, kg.Namespace, res.created)
			s.mu.Lock()
		}
		_ = s.audit.Append(AuditEvent{
			Event:     "issue_discarded",
			ID:        id,
			Agent:     kg.Agent,
			AgentInst: rec.agentInst,
			Kind:      "k8s",
			Cluster:   kg.Cluster,
			Namespace: kg.Namespace,
			Rules:     kg.Rules,
			Error:     strPtr("request is " + string(rec.state) + " after the cluster calls; access deleted, not delivered"),
			Reason:    rec.failError,
		})
		return
	}
	if res.err != nil {
		s.failK8s(rec, k8sFailureError(res.step, res.err))
		return
	}
	// Success: the token is a bearer secret, kept in memory only.
	rec.k8sToken = res.token
	rec.validBefore = res.expires
	rec.state = stateApproved
	if werr := s.writeState(); werr != nil {
		s.fatalState("k8s issue: state write failed", "request_id", id, "err", werr)
	}
	// The approval is announced only now that the token exists, so a failed
	// issue has no "approved" entry.
	if announce != nil {
		announce()
	}
}

// k8sCreateAccess runs the cluster calls of a direct-mode issue without s.mu:
// ServiceAccount, Role, RoleBinding and TokenRequest. On a failure it
// deletes what it created (reverse order, 404 counts as done) and returns
// the failed step. On success the caller owns the created objects.
func (s *Server) k8sCreateAccess(ctx context.Context, cl *k8sCluster, issuerToken string, kg *grant.K8sGrant, name string, labels map[string]string) k8sIssueResult {
	var res k8sIssueResult
	fail := func(step string, err error) k8sIssueResult {
		s.rollbackK8s(ctx, cl, issuerToken, name, kg.Namespace, res.created)
		res.step, res.err = step, err
		return res
	}

	// 1. ServiceAccount in the identity namespace and 2. Role in the target
	// namespace, built from the stored grant only. Neither needs the other,
	// so they are created together; the RoleBinding below needs the Role
	// (the API server reads the Role it binds), so it waits for both.
	sa := &k8s.ServiceAccount{
		APIVersion: "v1",
		Kind:       "ServiceAccount",
		Metadata:   k8s.ObjectMeta{Name: name, Namespace: cl.identityNamespace, Labels: labels},
		Automount:  boolPtr(false),
	}
	role := &k8s.Role{
		APIVersion: "rbac.authorization.k8s.io/v1",
		Kind:       "Role",
		Metadata:   k8s.ObjectMeta{Name: name, Namespace: kg.Namespace, Labels: labels},
		Rules:      roleRules(kg.Rules),
	}
	first := par.Errors(2,
		func() error { return k8s.CreateServiceAccount(ctx, cl.apiServer, cl.transport, issuerToken, sa) },
		func() error { return k8s.CreateRole(ctx, cl.apiServer, cl.transport, issuerToken, role) },
	)
	// What was created is rolled back whichever of the two failed; the
	// failure reported is the first in the old order (ServiceAccount, Role).
	if first[0] == nil {
		res.created = append(res.created, "serviceaccount")
	}
	if first[1] == nil {
		res.created = append(res.created, "role")
	}
	if first[0] != nil {
		return fail("serviceaccount", first[0])
	}
	if first[1] != nil {
		return fail("role", first[1])
	}

	// 3. RoleBinding in the target namespace. The token is minted only once
	// it exists, so no token is ever live without its binding.
	rb := &k8s.RoleBinding{
		APIVersion: "rbac.authorization.k8s.io/v1",
		Kind:       "RoleBinding",
		Metadata:   k8s.ObjectMeta{Name: name, Namespace: kg.Namespace, Labels: labels},
		RoleRef:    k8s.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: name},
		Subjects:   []k8s.Subject{{Kind: "ServiceAccount", Name: name, Namespace: cl.identityNamespace}},
	}
	if err := k8s.CreateRoleBinding(ctx, cl.apiServer, cl.transport, issuerToken, rb); err != nil {
		return fail("rolebinding", err)
	}
	res.created = append(res.created, "rolebinding")

	// 4. TokenRequest; check the response before marking approved (the
	// cluster may shorten a token, never lengthen it).
	tokenStatus, err := k8s.CreateToken(ctx, cl.apiServer, cl.transport, issuerToken,
		cl.identityNamespace, name, kg.TTL)
	if err != nil {
		return fail("token", err)
	}
	if tokenStatus.Token == "" {
		return fail("token", fmt.Errorf("empty token"))
	}
	exp, err := time.Parse(time.RFC3339, tokenStatus.ExpirationTimestamp)
	if err != nil {
		return fail("token", err)
	}
	if !exp.After(s.Now()) {
		return fail("token", fmt.Errorf("expiry %s is not in the future", tokenStatus.ExpirationTimestamp))
	}
	if s.k8sExpiryTooLong(exp, kg.TTL) {
		return fail("token", fmt.Errorf("expiry %s exceeds now+ttl+60s", tokenStatus.ExpirationTimestamp))
	}
	res.token, res.expires = tokenStatus.Token, exp
	return res
}

// k8sExpiryTooLong reports whether a token expiry the cluster sent is past
// now+ttl+60s: the cluster may shorten a token, never lengthen it. The direct
// and the operator path both use it.
func (s *Server) k8sExpiryTooLong(exp time.Time, ttl int) bool {
	return exp.After(s.Now().Add(time.Duration(ttl)*time.Second + 60*time.Second))
}

// failK8s marks the request failed with error "k8s_error" and audits
// "issue_failed" with detail (a step, or a step with the HTTP status). The
// caller holds s.mu.
func (s *Server) failK8s(rec *request, detail string) {
	rec.state = stateFailed
	rec.k8sToken = ""
	rec.failError = strPtr("k8s_error")
	if werr := s.writeState(); werr != nil {
		s.fatalState("k8s: state write failed", "err", werr)
	}
	kg := rec.k8sGrant
	_ = s.audit.Append(AuditEvent{
		Event:     "issue_failed",
		ID:        kg.ID,
		Agent:     kg.Agent,
		AgentInst: rec.agentInst,
		Kind:      "k8s",
		Cluster:   kg.Cluster,
		Namespace: kg.Namespace,
		Rules:     kg.Rules,
		Error:     strPtr(detail),
	})
	s.logger().Warn("k8s issue failed", "request_id", kg.ID, "agent", kg.Agent, "cluster", kg.Cluster, "step", detail)
}

// k8sFailureError builds the issue_failed audit error from the step and the
// failure: "<step> <status>: <message>" when the Kubernetes API returned an
// error Status, else "<step> <status>" or, for a non-API failure, just the
// step. The token never appears in it.
func k8sFailureError(step string, err error) string {
	var re *k8s.RequestError
	if !errors.As(err, &re) {
		return step
	}
	s := strconv.Itoa(re.Status)
	if re.Message != "" {
		return step + " " + s + ": " + re.Message
	}
	return step + " " + s
}

// rollbackK8s deletes whatever was created, in reverse order (RoleBinding,
// Role, ServiceAccount); 404 counts as done. Errors are logged, never
// returned to the client. created lists the object kinds that were
// successfully created (e.g. ["serviceaccount", "role"]).
func (s *Server) rollbackK8s(ctx context.Context, cl *k8sCluster, issuerToken, name, namespace string, created []string) {
	// Delete in reverse order of creation.
	for i := len(created) - 1; i >= 0; i-- {
		switch created[i] {
		case "rolebinding":
			if err := k8s.DeleteRoleBinding(ctx, cl.apiServer, cl.transport, issuerToken, namespace, name); err != nil {
				s.logger().Error("k8s rollback failed", "object", name, "kind", "rolebinding", "err", err)
			}
		case "role":
			if err := k8s.DeleteRole(ctx, cl.apiServer, cl.transport, issuerToken, namespace, name); err != nil {
				s.logger().Error("k8s rollback failed", "object", name, "kind", "role", "err", err)
			}
		case "serviceaccount":
			if err := k8s.DeleteServiceAccount(ctx, cl.apiServer, cl.transport, issuerToken, cl.identityNamespace, name); err != nil {
				s.logger().Error("k8s rollback failed", "object", name, "kind", "serviceaccount", "err", err)
			}
		}
	}
}

// k8sObjectsParallel is how many of one request's objects are deleted at
// once (a RoleBinding, a Role and a ServiceAccount).
const k8sObjectsParallel = 3

// k8sSweepParallel bounds the requests a sweep works on at once, so a large
// backlog does not flood the API server.
const k8sSweepParallel = 6

// k8sDeleteTimeout bounds the deletes of deleteRequestObjects.
const k8sDeleteTimeout = 20 * time.Second

// deleteRequestObjects deletes the RoleBinding, Role and ServiceAccount of a
// direct-mode request (404 counts as done). It tries every kind and returns
// the first error. It does not need s.mu: it reads only immutable fields.
func (s *Server) deleteRequestObjects(rec *request) error {
	cl, ok := s.clusterOf(rec)
	if !ok {
		return fmt.Errorf("cluster %q is not configured", rec.k8sCluster)
	}
	issuerToken, err := cl.loadToken()
	if err != nil {
		s.logger().Error("k8s cleanup: cannot read issuer token", "request_id", rec.k8sGrant.ID, "err", err)
		return err
	}
	ctx, cancel := context.WithTimeout(s.bg(), k8sDeleteTimeout)
	defer cancel()
	name := grant.K8sObjectName(rec.k8sGrant.ID)
	ns := rec.k8sGrant.Namespace
	// The three deletes do not depend on each other and every one is tried
	// whatever the others return, so they run together; the error returned
	// is the first in the order RoleBinding, Role, ServiceAccount.
	firstErr := s.deleteDirectObjects(ctx, cl, issuerToken, ns, name)
	if firstErr != nil {
		s.logger().Error("k8s cleanup failed", "request_id", rec.k8sGrant.ID, "err", firstErr)
	}
	return firstErr
}

// deleteDirectObjects deletes the RoleBinding, the Role and the
// ServiceAccount of a direct-mode request together (404 counts as done) and
// returns the first error in that order. Every delete is tried whatever the
// others return.
func (s *Server) deleteDirectObjects(ctx context.Context, cl *k8sCluster, issuerToken, ns, name string) error {
	return par.First(par.Errors(k8sObjectsParallel,
		func() error { return k8s.DeleteRoleBinding(ctx, cl.apiServer, cl.transport, issuerToken, ns, name) },
		func() error { return k8s.DeleteRole(ctx, cl.apiServer, cl.transport, issuerToken, ns, name) },
		func() error {
			return k8s.DeleteServiceAccount(ctx, cl.apiServer, cl.transport, issuerToken, cl.identityNamespace, name)
		},
	))
}

// roleRules builds the Role rules from the stored grant. resourceNames is
// set only when Names is non-empty; the Role contains exactly what the grant
// allows.
func roleRules(rules []grant.K8sRule) []k8s.RoleRule {
	out := make([]k8s.RoleRule, 0, len(rules))
	for _, r := range rules {
		rr := k8s.RoleRule{
			APIGroups: []string{r.APIGroup},
			Resources: []string{r.Resource},
			Verbs:     r.Verbs,
		}
		if len(r.Names) > 0 {
			rr.ResourceNames = r.Names
		}
		out = append(out, rr)
	}
	return out
}

// ---------------------------------------------------------------------------
// Cleanup.

// periodicK8sCleanup runs every 30 s: for every approved K8s request whose
// valid_before has passed and is not yet cleaned, it deletes RoleBinding,
// Role, then ServiceAccount (404 counts as success), marks it cleaned and
// audits "cleaned".
func (s *Server) periodicK8sCleanup() {
	s.flushRevokeCleanup()
	s.sweepAWSExpired()
	// Objects and AccessGrants aja's state does not account for.
	if err := s.sweepK8sLeftovers(); err != nil {
		s.logger().Error("k8s cleanup failed", "err", err)
	}
	// Operator-mode requests: poll the AccessGrants of approved
	// (issuing) requests for the operator's status.
	s.sweepOperatorGrants()
	// Operator-mode requests that failed with their AccessGrant still on
	// the cluster: delete it until it is gone.
	s.sweepFailedOperatorGrants()

	s.mu.Lock()
	var due []*request
	for _, rec := range s.requests {
		if rec.k8sGrant != nil && rec.state == stateApproved && !rec.k8sCleaned {
			// Operator-mode requests expire when the operator does:
			// until the sealed token arrives there is no broker-side expiry
			// and the request stays approved (issuing) until it is issued,
			// rejected or timed out.
			if rec.operatorMode && rec.k8sSealedToken == "" {
				continue
			}
			if s.Now().After(rec.validBefore) {
				due = append(due, rec)
			}
		}
	}
	s.mu.Unlock()

	// Background work: no request owns it; Stop cancels the base context.
	ctx := s.bg()
	par.Each(len(due), k8sSweepParallel, func(i int) {
		rec := due[i]
		// The cluster table in force, read once (a Targets apply replaces it as a whole).
		tbl := s.tv().K8s
		if tbl == nil {
			tbl = s.k8sClusters
		}
		clusterName := rec.k8sCluster
		if clusterName == "" {
			// A record from an older state file without the cluster field:
			// use the single configured cluster when there is
			// exactly one, otherwise keep the request for manual cleanup
			// and log loudly.
			if len(tbl) == 1 {
				for cn := range tbl {
					clusterName = cn
				}
				s.logger().Warn("k8s cleanup: no cluster in the state file; using the single configured cluster", "request_id", rec.k8sGrant.ID, "cluster", clusterName)
			} else {
				s.logger().Warn("k8s cleanup: no cluster in the state file and several clusters are configured; keeping the request for manual cleanup", "request_id", rec.k8sGrant.ID, "clusters", len(tbl))
				return
			}
		}
		cl, ok := tbl[clusterName]
		if rec.k8sEntry != nil {
			cl, ok = rec.k8sEntry, true
		}
		if !ok {
			return
		}
		issuerToken, err := cl.loadToken()
		if err != nil {
			s.logger().Error("k8s cleanup: cannot read issuer token", "request_id", rec.k8sGrant.ID, "err", err)
			return
		}
		name := grant.K8sObjectName(rec.k8sGrant.ID)
		ns := rec.k8sGrant.Namespace
		var firstErr error
		if rec.operatorMode {
			// Operator-mode expiry: expiry is the operator's job.
			// Delete only the AccessGrant (404 is fine) so the cluster
			// garbage-collects the rest.
			err := k8s.DeleteAccessGrant(ctx, cl.apiServer, cl.transport, issuerToken, opGrantName(rec.k8sGrant.ID))
			if err != nil {
				s.logger().Error("k8s cleanup: delete accessgrant failed", "request_id", rec.k8sGrant.ID, "err", err)
				return
			}
		} else {
			firstErr = s.deleteDirectObjects(ctx, cl, issuerToken, ns, name)
			if firstErr != nil {
				s.logger().Error("k8s cleanup failed", "request_id", rec.k8sGrant.ID, "err", firstErr)
				return
			}
		}
		s.mu.Lock()
		if rec.state != stateApproved {
			// The request was concurrently failed/issued in between; don't
			// mark it cleaned.
			s.mu.Unlock()
			return
		}
		rec.k8sCleaned = true
		// Drop the token from memory once the objects are gone.
		rec.k8sToken = ""
		rec.k8sSealedToken = ""
		werr := s.writeState()
		s.mu.Unlock()
		if werr != nil {
			s.fatalState("k8s cleanup: state write failed", "request_id", rec.k8sGrant.ID, "err", werr)
			return
		}
		_ = s.audit.Append(AuditEvent{
			Event:     "cleaned",
			ID:        rec.k8sGrant.ID,
			Agent:     rec.k8sGrant.Agent,
			AgentInst: rec.agentInst,
			Kind:      "k8s",
			Cluster:   rec.k8sGrant.Cluster,
			Namespace: rec.k8sGrant.Namespace,
			Rules:     rec.k8sGrant.Rules,
		})
	})
}

// startupK8sCleanup runs the leftover sweep once at startup (see
// sweepK8sLeftovers). This covers a server that was down at expiry or that
// crashed while issuing.
func (s *Server) startupK8sCleanup() error {
	return s.sweepK8sLeftovers()
}

// sweepK8sLeftovers deletes the cluster objects aja created that its state
// no longer accounts for. It runs at startup and on every
// periodic tick.
//
// A request that is in the state but is not approved with a future expiry
// (pending, denied, failed, cancelled, expired) is accounted for as holding
// no access, so its objects are orphans. A request ID that is not in the
// state at all is not an orphan: it belongs to another aja install sharing
// the cluster, or this broker started with a missing or older state file, so
// those objects are left alone except for the expiry label below.
//
// Direct-mode clusters: in each configured target namespace every labelled
// RoleBinding and Role, and in the identity namespace every labelled
// ServiceAccount, is deleted when its aja.dev/expires label has passed or
// when its request is in the state and is not approved with a future expiry
// (a failed issue whose rollback failed too).
//
// Operator-mode clusters: the operator creates the Role, the RoleBinding and
// the ServiceAccount and garbage-collects them, so the broker does
// not delete those. Only the AccessGrant is the broker's business
// there: one named like a request of aja ("req-" prefix) whose request is in
// the state and is not approved (issuing or issued) with a future expiry is
// deleted. An AccessGrant spec carries no expiry, so one whose request is not
// in the state is left alone.
//
// Objects without aja's label (direct mode) or without the grant name prefix
// (operator mode) are never touched. Each deleted request gets one "cleaned"
// audit entry per sweep: reason "orphan" when the request is in the state,
// "expired_unknown" when it is not. The normal expiry cleanup audits the
// requests it still owns.
func (s *Server) sweepK8sLeftovers() error {
	// Background work: no request owns it; Stop cancels the base context.
	ctx := s.bg()
	selector := k8sLabelRequest
	// One task per list: the lists (and the deletes that follow each) of
	// different clusters, namespaces and kinds do not depend on each other,
	// so they run together, a few at a time.
	var tasks []func() bool
	var preFailed int
	seen := map[string]bool{}
	for _, cl := range s.k8sClusters {
		cl := cl
		issuerToken, err := cl.loadToken()
		if err != nil {
			s.logger().Error("k8s startup cleanup: cannot read issuer token", "cluster", cl.name, "err", err)
			preFailed++
			continue
		}
		if cl.mode == "operator" {
			tasks = append(tasks, func() bool {
				err := s.deleteOrphanAccessGrants(ctx, cl, issuerToken, seen)
				if err == nil {
					s.operatorAbsent.Delete(cl.name)
					return true
				}
				if why := operatorMissing(err); why != "" {
					// The cluster is in operator mode and the operator is not
					// there: a misconfiguration, so an error, with the way out.
					// The sweep runs every 30 s: the same error is logged once, and
					// again after the operator was found and then lost.
					if _, logged := s.operatorAbsent.LoadOrStore(cl.name, true); !logged {
						s.logger().Error(fmt.Sprintf("cluster %q is set to operator mode, but aja-operator is not installed there (%s). Install the operator or change the mode of the target.", cl.name, why),
							"cluster", cl.name, "err", err)
					}
					// Reported above: not a second, vaguer error for the sweep.
					return true
				}
				if storageInitializing(err) {
					// The next sweep lists them again. A warning each time, so a
					// cluster that stays like this is seen.
					s.logger().Warn("the cluster is still setting up the AccessGrant resource; the cleanup tries again in the next sweep", "cluster", cl.name, "err", err)
					return true
				}
				s.logger().Error("k8s startup cleanup failed", "cluster", cl.name, "kind", "accessgrants", "err", err)
				return false
			})
			continue
		}
		now := s.Now().Unix()
		add := func(kind, ns, logKind string) {
			tasks = append(tasks, func() bool {
				if err := s.deleteExpired(ctx, cl, issuerToken, kind, ns, now, selector, seen); err != nil {
					s.logger().Error("k8s startup cleanup failed", "cluster", cl.name, "namespace", ns, "kind", logKind, "err", err)
					return false
				}
				return true
			})
		}
		for _, ns := range cl.namespaces {
			add("rolebinding", ns, "rolebindings")
			add("role", ns, "roles")
		}
		add("serviceaccount", cl.identityNamespace, "serviceaccounts")
	}
	ok := make([]bool, len(tasks))
	par.Each(len(tasks), k8sSweepParallel, func(i int) { ok[i] = tasks[i]() })
	failed := preFailed
	for _, o := range ok {
		if !o {
			failed++
		}
	}
	if failed > 0 {
		return fmt.Errorf("k8s startup cleanup: %d failures", failed)
	}
	return nil
}

// orphanedLocked reports whether the objects of request id on cluster are
// access aja's state does not account for, and whether the normal expiry
// cleanup still owns the request (so it, not the orphan sweep, audits it).
// A request is accounted for while it is approved with a future expiry.
//
// A request ID that is not in the state at all is never an orphan: a request
// is stored before any cluster call is made, so an unknown ID only means the
// objects belong to another aja install sharing the cluster, or that this
// broker started from a missing or older state file. Deleting those would
// remove live access that is not this state's to remove. Such objects are
// left to their own expiry label (see deleteExpired).
func (s *Server) orphanedLocked(id, cluster string, now time.Time) (orphan, owned bool) {
	rec := s.requests[id]
	if rec == nil {
		return false, false
	}
	if rec.revokeInFlight {
		// The revoke flush is deleting the objects and audits "cleaned"
		// itself: the sweep leaves them alone.
		return false, true
	}
	if rec.k8sGrant == nil {
		return true, false
	}
	if rec.k8sCluster != "" && rec.k8sCluster != cluster {
		// Another cluster's request: not this cluster's business.
		return false, false
	}
	if !rec.operatorMode && rec.state == stateIssuing {
		// The cluster calls of the issue are in flight (s.mu is not held
		// during them): the issue owns the objects and rolls them back.
		return false, true
	}
	owned = !rec.k8sCleaned && (rec.state == stateApproved || (rec.operatorMode && rec.state == stateFailed))
	if rec.state == stateApproved && rec.validBefore.After(now) {
		return false, owned
	}
	return true, owned
}

// auditOrphan writes the "cleaned" audit entry of request id once per sweep.
// reason is "orphan" (the request is in the state and holds no access) or
// "expired_unknown" (the request is not in the state, and the expiry label of
// its object has passed or is not a number).
func (s *Server) auditOrphan(id, cluster, namespace, reason string, seen map[string]bool) {
	// seen is read and written under s.mu: the sweep's list tasks run
	// together and may meet the same request.
	s.mu.Lock()
	defer s.mu.Unlock()
	if seen[id] {
		return
	}
	seen[id] = true
	ev := AuditEvent{Event: "cleaned", ID: id, Kind: "k8s", Cluster: cluster, Namespace: namespace, Reason: strPtr(reason)}
	if rec := s.requests[id]; rec != nil && rec.k8sGrant != nil {
		if rec.k8sCleaned {
			// Another path cleaned and audited it already.
			return
		}
		ev.Agent, ev.Rules = rec.k8sGrant.Agent, rec.k8sGrant.Rules
		if namespace == "" {
			ev.Namespace = rec.k8sGrant.Namespace
		}
		// The sweep cleaned a request that aja knows: it is marked cleaned,
		// so no other path audits "cleaned" for it again.
		rec.k8sCleaned = true
		rec.k8sToken = ""
		rec.k8sSealedToken = ""
		if werr := s.writeState(); werr != nil {
			s.fatalState("k8s sweep: state write failed", "request_id", id, "err", werr)
		}
	}
	_ = s.audit.Append(ev)
}

// deleteExpired lists objects by label selector and deletes the ones whose
// aja.dev/expires label is at or before now, or whose request (the
// aja.dev/request label) is in the state and is not approved with a future
// expiry (404 counts as success). An object whose request is not in the
// state is deleted only when its expiry label has passed. An object without
// aja's request label is never touched.
func (s *Server) deleteExpired(ctx context.Context, cl *k8sCluster, issuerToken, kind, namespace string, now int64, selector string, seen map[string]bool) error {
	var list *k8s.ListResponse
	var err error
	switch kind {
	case "rolebinding":
		list, err = k8s.ListRoleBindings(ctx, cl.apiServer, cl.transport, issuerToken, namespace, selector)
	case "role":
		list, err = k8s.ListRoles(ctx, cl.apiServer, cl.transport, issuerToken, namespace, selector)
	case "serviceaccount":
		list, err = k8s.ListServiceAccounts(ctx, cl.apiServer, cl.transport, issuerToken, namespace, selector)
	default:
		return fmt.Errorf("unknown kind %q", kind)
	}
	if err != nil {
		return err
	}
	for _, item := range list.Items {
		reqID, labelled := item.Metadata.Labels[k8sLabelRequest]
		if !labelled || reqID == "" {
			continue
		}
		expired := false
		if expRaw, ok := item.Metadata.Labels[k8sLabelExpires]; ok {
			// A label that is not a number can only come from tampering or
			// a bug: the object counts as expired.
			if exp, perr := strconv.ParseInt(expRaw, 10, 64); perr != nil || exp <= now {
				expired = true
			}
		}
		s.mu.Lock()
		orphan, owned := s.orphanedLocked(reqID, cl.name, s.Now())
		known := s.requests[reqID] != nil
		inFlight := known && s.requests[reqID].revokeInFlight
		s.mu.Unlock()
		if inFlight || (!expired && !orphan) {
			continue
		}
		name := item.Metadata.Name
		switch kind {
		case "rolebinding":
			err = k8s.DeleteRoleBinding(ctx, cl.apiServer, cl.transport, issuerToken, namespace, name)
		case "role":
			err = k8s.DeleteRole(ctx, cl.apiServer, cl.transport, issuerToken, namespace, name)
		case "serviceaccount":
			err = k8s.DeleteServiceAccount(ctx, cl.apiServer, cl.transport, issuerToken, namespace, name)
		}
		if err != nil {
			return fmt.Errorf("%s %s/%s: %w", kind, namespace, name, err)
		}
		if !owned {
			reason := "orphan"
			if !known {
				reason = "expired_unknown"
			}
			s.auditOrphan(reqID, cl.name, "", reason, seen)
		}
	}
	return nil
}

// operatorMissing says why the operator is missing when err from listing the
// AccessGrants shows it: the API server does not serve the AccessGrant kind
// (404 with a Status message: the CRD is not installed), or the ClusterRole
// that the chart of aja-operator makes for aja does not exist (the 403 of the
// RBAC authorizer says that a clusterrole was not found). It returns "" for any
// other error: a 403 for another reason, or a 404 from a wrong address, is a
// real failure of another kind.
func operatorMissing(err error) string {
	var re *k8s.RequestError
	if !errors.As(err, &re) {
		return ""
	}
	m := strings.ToLower(re.Message)
	switch {
	case re.Status == http.StatusNotFound && strings.Contains(m, "could not find the requested resource"):
		return "the AccessGrant resource definition was not found"
	case re.Status == http.StatusForbidden && strings.Contains(m, "clusterrole") && strings.Contains(m, "not found"):
		return "the ClusterRole of aja-operator for aja was not found"
	}
	return ""
}

// storageInitializing reports whether err is the answer of an API server that
// has just got the AccessGrant CRD and is not ready to serve it: for a few
// seconds after aja-operator is installed, a list gets a 429 with this message.
// Any other 429 is a real failure.
func storageInitializing(err error) bool {
	var re *k8s.RequestError
	return errors.As(err, &re) && re.Status == http.StatusTooManyRequests &&
		strings.Contains(re.Message, "storage is (re)initializing")
}

// deleteOrphanAccessGrants deletes the AccessGrants of an operator-mode
// cluster that aja created (name prefix "req-", the request ID with "_"
// replaced) and whose request is in the state and is not approved with a
// future expiry. An AccessGrant of a request that is not in the state, and
// any other AccessGrant, is left alone (the spec has no expiry to honour).
func (s *Server) deleteOrphanAccessGrants(ctx context.Context, cl *k8sCluster, issuerToken string, seen map[string]bool) error {
	list, err := k8s.ListAccessGrants(ctx, cl.apiServer, cl.transport, issuerToken)
	if err != nil {
		return err
	}
	for _, item := range list.Items {
		name := item.Metadata.Name
		if !strings.HasPrefix(name, opGrantName("req_")) {
			continue
		}
		// Request IDs hold no "-", so the mapping back is exact.
		id := "req_" + strings.TrimPrefix(name, opGrantName("req_"))
		s.mu.Lock()
		orphan, owned := s.orphanedLocked(id, cl.name, s.Now())
		s.mu.Unlock()
		if !orphan {
			continue
		}
		if err := k8s.DeleteAccessGrant(ctx, cl.apiServer, cl.transport, issuerToken, name); err != nil {
			return fmt.Errorf("accessgrant %s: %w", name, err)
		}
		if !owned {
			s.auditOrphan(id, cl.name, "", "orphan", seen)
		}
	}
	return nil
}

// boolPtr returns a pointer to b.
func boolPtr(b bool) *bool { return &b }

// grantAssertions maps the stored human assertions to the AccessGrant
// spec.approvals entries in the same order.
func grantAssertions(assertions []stateAssertion) []k8s.GrantApproval {
	out := make([]k8s.GrantApproval, 0, len(assertions))
	for _, a := range assertions {
		out = append(out, k8s.GrantApproval{
			CredentialID:      a.CredentialID,
			ClientDataJSON:    a.ClientDataJSON,
			AuthenticatorData: a.AuthenticatorData,
			Signature:         a.Signature,
		})
	}
	return out
}

// operatorGrantTimeout is how long an operator-mode request may wait for
// the operator to respond before it fails with operator_timeout.
const operatorGrantTimeout = 2 * time.Minute

// opGrantName is the AccessGrant name for a request ID: the grant id with
// every "_" replaced by "-".
func opGrantName(id string) string { return strings.ReplaceAll(id, "_", "-") }

// sweepOperatorGrants reads the status of every AccessGrant of an approved
// (issuing) operator-mode request: Issued stores the sealed token,
// Rejected fails the request with operator_rejected:<reason>, and no status
// after operatorGrantTimeout fails it with operator_timeout. It is called
// from the existing k8s sweeper's timer.
func (s *Server) sweepOperatorGrants() {
	s.mu.Lock()
	var due, late []*request
	for _, rec := range s.requests {
		// An operator request nobody issued that is past its access end
		// would be polled no more, and stay approved for ever when the
		// status keeps failing: it fails like a timeout.
		if rec.k8sGrant != nil && rec.operatorMode && rec.state == stateApproved && !rec.opIssued &&
			!rec.k8sCleaned && !rec.opCreating && !rec.validBefore.IsZero() && !s.Now().Before(rec.validBefore) {
			late = append(late, rec)
			continue
		}
		// once the sealed token is stored the operator is done with
		// the grant: no further status polling is needed (Issued is the
		// only status that still matters for a stored token, and it cannot
		// change again).
		//
		// "Not issued" is the persisted opIssued marker, not an empty
		// sealed token: the token is cleared again at expiry cleanup, and
		// a finished grant (deleted AccessGrant, 404) must not be failed
		// with operator_timeout. A request past valid_before or already
		// cleaned is finished too.
		if rec.k8sGrant != nil && rec.operatorMode && rec.state == stateApproved && !rec.opIssued &&
			!rec.k8sCleaned && !rec.opCreating && (rec.validBefore.IsZero() || s.Now().Before(rec.validBefore)) {
			due = append(due, rec)
		}
	}
	s.mu.Unlock()
	for _, rec := range late {
		s.failOperatorGrant(rec, "operator_timeout")
	}
	// Background work: no request owns it; Stop cancels the base context.
	ctx := s.bg()
	par.Each(len(due), k8sSweepParallel, func(i int) {
		rec := due[i]
		cl, ok := s.clusterOf(rec)
		if !ok {
			return
		}
		issuerToken, err := cl.loadToken()
		if err != nil {
			s.logger().Error("k8s operator: cannot read issuer token", "request_id", rec.k8sGrant.ID, "err", err)
			return
		}
		ag, err := k8s.GetAccessGrant(ctx, cl.apiServer, cl.transport, issuerToken, opGrantName(rec.k8sGrant.ID))
		if err != nil {
			if k8s.IsNotFound(err) {
				// The AccessGrant is gone (cluster deleted it): the operator
				// never issued, fail the request.
				s.failOperatorGrant(rec, "operator_timeout")
				return
			}
			s.logger().Error("k8s operator: get accessgrant failed", "request_id", rec.k8sGrant.ID, "err", err)
			return
		}
		switch {
		case ag.Status != nil && ag.Status.Phase == "Issued":
			if ag.Status.ExpiresAt == 0 || ag.Status.SealedToken == "" {
				// Not ready yet: check again on the next tick.
				return
			}
			// The AccessGrant is deleted by the failed-grant sweep.
			if s.k8sExpiryTooLong(time.Unix(ag.Status.ExpiresAt, 0), rec.k8sGrant.TTL) {
				s.failOperatorGrant(rec, "k8s_error")
				return
			}
			s.mu.Lock()
			// process an Issued status only once — the first tick
			// that has not stored the token yet. An approved request with
			// phase Issued stays in the due list until expiry, so without
			// this check the token and the "issued" audit event would be
			// re-stored and re-appended on every tick. Later ticks do
			// nothing for this request; the expiry and cleanup paths still
			// apply.
			if rec.k8sSealedToken != "" || rec.opIssued {
				s.mu.Unlock()
				return
			}
			if rec.state == stateApproved {
				rec.k8sSealedToken = ag.Status.SealedToken
				rec.opIssued = true
				rec.k8sServiceAccount = ag.Status.ServiceAccount
				rec.validBefore = time.Unix(ag.Status.ExpiresAt, 0)
				werr := s.writeState()
				if werr == nil {
					// Audited under the lock, so a later "revoked" cannot be
					// logged before it.
					_ = s.audit.Append(AuditEvent{
						Event:     "issued",
						ID:        rec.k8sGrant.ID,
						Agent:     rec.k8sGrant.Agent,
						AgentInst: rec.agentInst,
						Kind:      "k8s",
						Cluster:   rec.k8sGrant.Cluster,
						Namespace: rec.k8sGrant.Namespace,
						Rules:     rec.k8sGrant.Rules,
					})
				}
				s.mu.Unlock()
				if werr != nil {
					s.logger().Error("k8s operator: state write failed", "request_id", rec.k8sGrant.ID, "err", werr)
					return
				}
			} else {
				s.mu.Unlock()
			}
		case ag.Status != nil && ag.Status.Phase == "Rejected":
			code := "operator_rejected:" + operatorReasonCode(ag.Status.Reason)
			detail := ""
			if code == operatorUnsupportedVersion {
				detail = cleanOperatorMessage(ag.Status.Message)
			}
			s.failOperatorGrantDetail(rec, code, detail)
		case ag.Status != nil && ag.Status.Phase == "Expired":
			// The operator expired the grant. If it never issued, the
			// request fails with operator_expired; if it was already issued
			// the existing expiry handling applies and the request is left
			// alone. In both cases polling stops: an expired status does not
			// change again, and the sweep only acts on approved requests.
			code := "operator_expired"
			s.mu.Lock()
			if rec.state == stateApproved && !rec.opIssued && !rec.k8sCleaned {
				rec.state = stateFailed
				rec.failError = &code
				werr := s.writeState()
				if werr != nil {
					s.fatalState("k8s operator: state write failed", "request_id", rec.k8sGrant.ID, "err", werr)
				}
				_ = s.audit.Append(AuditEvent{
					Event:     "issue_failed",
					ID:        rec.k8sGrant.ID,
					Agent:     rec.k8sGrant.Agent,
					AgentInst: rec.agentInst,
					Kind:      "k8s",
					Cluster:   rec.k8sGrant.Cluster,
					Namespace: rec.k8sGrant.Namespace,
					Rules:     rec.k8sGrant.Rules,
					Error:     &code,
				})
				s.mu.Unlock()
			} else {
				s.mu.Unlock()
			}
		default:
			// No status yet. A restored request from an old state file has
			// no creation time: the timeout counts from the first poll.
			s.mu.Lock()
			created := rec.opGrantCreatedAt
			if created.IsZero() && rec.state == stateApproved && !rec.opIssued {
				rec.opGrantCreatedAt = s.Now()
				created = rec.opGrantCreatedAt
				if werr := s.writeState(); werr != nil {
					s.fatalState("k8s operator: state write failed", "request_id", rec.k8sGrant.ID, "err", werr)
				}
			}
			s.mu.Unlock()
			if !created.IsZero() && s.Now().Sub(created) > operatorGrantTimeout {
				s.failOperatorGrant(rec, "operator_timeout")
			}
		}
	})
}

// deleteOperatorGrant deletes the AccessGrant of an operator-mode request
// and reports whether the access is gone: true on success and when
// the AccessGrant no longer exists (404), false when the cluster is not
// configured, the issuer token cannot be read or the delete failed (logged).
// It makes a network call, bounded by k8sDeleteTimeout, and reads only
// fields of rec that never change after creation. It must run without s.mu.
func (s *Server) deleteOperatorGrant(rec *request) bool {
	cl, ok := s.clusterOf(rec)
	if !ok {
		return false
	}
	issuerToken, err := cl.loadToken()
	if err != nil {
		s.logger().Error("k8s cleanup: cannot read issuer token", "request_id", rec.k8sGrant.ID, "err", err)
		return false
	}
	ctx, cancel := context.WithTimeout(s.bg(), k8sDeleteTimeout)
	defer cancel()
	if err := k8s.DeleteAccessGrant(ctx, cl.apiServer, cl.transport, issuerToken, opGrantName(rec.k8sGrant.ID)); err != nil {
		s.logger().Error("k8s cleanup: delete accessgrant failed", "request_id", rec.k8sGrant.ID, "err", err)
		return false
	}
	return true
}

// sweepFailedOperatorGrants deletes the AccessGrant of every operator-mode
// request that is failed and not yet cleaned: a request whose
// access was taken away by a charter revoke or an agent suspension and whose
// immediate delete failed, and a request the operator never issued. The
// delete runs outside s.mu; the record is marked cleaned, under s.mu, only
// once the access is gone (success or 404), so a failed delete is retried on
// the next tick. It is called from the existing k8s sweeper's timer.
func (s *Server) sweepFailedOperatorGrants() {
	s.mu.Lock()
	var due []*request
	for _, rec := range s.requests {
		if rec.k8sGrant != nil && rec.operatorMode && rec.state == stateFailed && !rec.k8sCleaned && !rec.opCreating {
			due = append(due, rec)
		}
	}
	s.mu.Unlock()
	par.Each(len(due), k8sSweepParallel, func(i int) {
		rec := due[i]
		if !s.deleteOperatorGrant(rec) {
			return
		}
		s.mu.Lock()
		if rec.k8sCleaned {
			// Cleaned concurrently (the next tick, or a revoke path).
			s.mu.Unlock()
			return
		}
		if rec.opCreating {
			// The create call is in flight: the 404 proves nothing.
			s.mu.Unlock()
			return
		}
		rec.k8sCleaned = true
		// Drop the tokens from memory once the access is gone.
		rec.k8sToken = ""
		rec.k8sSealedToken = ""
		werr := s.writeState()
		s.mu.Unlock()
		if werr != nil {
			s.fatalState("k8s cleanup: state write failed", "request_id", rec.k8sGrant.ID, "err", werr)
			return
		}
		_ = s.audit.Append(AuditEvent{
			Event:     "cleaned",
			ID:        rec.k8sGrant.ID,
			Agent:     rec.k8sGrant.Agent,
			AgentInst: rec.agentInst,
			Kind:      "k8s",
			Cluster:   rec.k8sGrant.Cluster,
			Namespace: rec.k8sGrant.Namespace,
			Rules:     rec.k8sGrant.Rules,
		})
	})
}

// failOperatorGrant marks an operator-mode request failed with the given
// error and audits it. The request's state is re-checked under
// s.mu so a concurrently handled grant (e.g. just issued) wins.
func (s *Server) failOperatorGrant(rec *request, code string) {
	s.failOperatorGrantDetail(rec, code, "")
}

// operatorUnsupportedVersion is the failure code for an operator that does
// not accept the grant format this aja sends.
const operatorUnsupportedVersion = "operator_rejected:unsupported_grant_version"

// maxOperatorMessage is the most runes of an operator's status message that
// aja keeps and shows.
const maxOperatorMessage = 300

// cleanOperatorMessage makes the operator's status message safe to store and
// show: printable characters only, at most maxOperatorMessage of them.
// operatorReasonCode passes through a reason that has the shape of the
// operator's codes (bad_grant, already_issued, ...) and maps anything else to
// invalid_reason. Whoever can write AccessGrant status in the cluster controls
// the reason, and it reaches the API, the audit log and the agent's terminal.
func operatorReasonCode(r string) string {
	if r == "" || len(r) > 64 {
		return "invalid_reason"
	}
	for _, c := range r {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return "invalid_reason"
		}
	}
	return r
}

func cleanOperatorMessage(m string) string {
	var b strings.Builder
	n := 0
	for _, r := range strings.TrimSpace(m) {
		if !unicode.IsPrint(r) {
			r = ' '
		}
		if n == maxOperatorMessage {
			b.WriteString("...")
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// operatorFailMessage is the plain-words message of a request that failed with
// operator_rejected:unsupported_grant_version ("" for any other failure).
// Call it with s.mu held or on a request nobody else changes.
func operatorFailMessage(rec *request) string {
	if rec.failError == nil || *rec.failError != operatorUnsupportedVersion || rec.k8sGrant == nil {
		return ""
	}
	m := "The aja-operator in cluster " + rec.k8sGrant.Cluster +
		" does not accept the grant format that this aja sends (" + grant.K8sGrantVersion4 +
		"). Upgrade the operator to the version of this aja: they are released together."
	if rec.failDetail != nil && *rec.failDetail != "" {
		m += " The operator says: " + *rec.failDetail + "."
	}
	return m
}

// failOperatorGrantDetail is failOperatorGrant with the operator's own
// message, kept for operatorFailMessage.
func (s *Server) failOperatorGrantDetail(rec *request, code, detail string) {
	s.mu.Lock()
	if rec.state != stateApproved || rec.opIssued || rec.k8sCleaned || rec.opCreating {
		// Issued (or finished) in the meantime: the operator is done with
		// it and the normal expiry handling applies. While the AccessGrant is
		// being created a 404 proves nothing (see sweepFailedOperatorGrants).
		s.mu.Unlock()
		return
	}
	rec.state = stateFailed
	rec.k8sSealedToken = ""
	rec.failError = &code
	rec.failDetail = nil
	if detail != "" {
		rec.failDetail = &detail
	}
	if werr := s.writeState(); werr != nil {
		s.fatalState("k8s operator: state write failed", "request_id", rec.k8sGrant.ID, "err", werr)
	}
	_ = s.audit.Append(AuditEvent{
		Event:     "issue_failed",
		ID:        rec.k8sGrant.ID,
		Agent:     rec.k8sGrant.Agent,
		AgentInst: rec.agentInst,
		Kind:      "k8s",
		Cluster:   rec.k8sGrant.Cluster,
		Namespace: rec.k8sGrant.Namespace,
		Rules:     rec.k8sGrant.Rules,
		Error:     strPtr(code),
	})
	s.mu.Unlock()
}

// approvalsRequired is the quorum that goes into an operator-mode grant
// (aja/k8s-grant/4 approvals_required): a number of distinct approvers that
// aja always needs for these requirements, never more than it enforces. Each
// requirement's approver entries (teams, role:<name>) are expanded to
// people; requirements whose people overlap (transitively) form a component,
// where one person may count for all of them, so the component needs the
// largest Approvals in it; components share no person, so their needs add
// up. The result is at least 1 and at most grant.K8sMaxApprovalsRequired,
// which is all the operator accepts. A nil policy gives plain components of
// one requirement each, so only use it when no expansion is possible.
func approvalsRequired(p *policy.Policy, reqs []policy.Requirement) int {
	parent := make([]int, len(reqs))
	for i := range parent {
		parent[i] = i
	}
	find := func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	owner := map[string]int{} // person -> first requirement that has them
	for i, q := range reqs {
		set, _ := policy.ApproverSet(p, q.Approvers)
		for person := range set {
			if j, ok := owner[person]; ok {
				parent[find(i)] = find(j)
			} else {
				owner[person] = i
			}
		}
	}
	most := map[int]int{}
	for i, q := range reqs {
		r := find(i)
		if q.Approvals > most[r] {
			most[r] = q.Approvals
		}
	}
	n := 0
	for _, m := range most {
		n += m
	}
	if n < 1 {
		n = 1
	}
	if n > grant.K8sMaxApprovalsRequired {
		n = grant.K8sMaxApprovalsRequired
	}
	return n
}
