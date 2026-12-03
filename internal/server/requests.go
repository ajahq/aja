package server

import (
	"crypto/sha256"
	"net/http"
	"os"
	"time"

	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/policy"
	"github.com/ajahq/aja/internal/sshca"

	"golang.org/x/crypto/ssh"
)

// ---------------------------------------------------------------------------
// POST /api/requests

type createRequestBody struct {
	Host      string `json:"host"`
	Login     string `json:"login"`
	PublicKey string `json:"public_key"`
	TTL       *int   `json:"ttl_seconds"`
	Command   string `json:"command"`
	Reason    string `json:"reason"`
}

func (s *Server) handleCreateRequest(w http.ResponseWriter, r *http.Request) {
	// The targets in force are read once: the address, the limit and the host
	// keys of this request come from one view, whatever an apply does meanwhile.
	tv := s.tv()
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
	if s.refuseIfPaused(w, agent, "ssh", caller) {
		return
	}
	if s.refuseIfOverRate(w, agent, "ssh", caller) || s.refuseIfOverCap(w, agent, "ssh", caller) {
		return
	}

	var crb createRequestBody
	if !readJSONBody(w, r, &crb) {
		return
	}

	ttlSet := crb.TTL != nil
	ttl := 0
	if ttlSet {
		ttl = *crb.TTL
	}
	v := grant.NewValidator(grant.Options{
		// No FullShellLogins: full shell access is
		// controlled exclusively by the policy engine. Step 6 must not
		// reject a command-less request before the evaluation below can
		// check whether an applying rule sets full_shell.
		Hosts:         validatorHostsOf(tv),
		MaxTTLSeconds: tv.MaxTTLSeconds,
	})
	req := &grant.Request{
		Host:      crb.Host,
		Login:     crb.Login,
		PublicKey: crb.PublicKey,
		TTL:       ttl,
		TTLSet:    ttlSet,
		Command:   crb.Command,
		Reason:    crb.Reason,
	}
	if err := v.Validate(req); err != nil {
		code := grant.Code(err)
		if code == grant.ErrBadTTL {
			// The duration is out of range: say what the range is.
			polReq := sshPolicyRequest(agent, crb.Host, crb.Login, crb.Command, crb.Reason, ttl, nil)
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error":   code,
				"message": s.sshRefusalMessage(agent, code, s.policyModel(), polReq),
			})
			return
		}
		if code == grant.ErrUnknownHost {
			// An agent that asks for hosts that do not exist is probing the
			// names: a person can see it (L1).
			s.auditRefusal(AuditEvent{
				Event:      AuditEventRefused,
				Agent:      agent,
				AgentInst:  s.agentIdentity(agent),
				IP:         caller.ipPtr(),
				Peer:       caller.peerPtr(),
				Client:     caller.Client,
				Kind:       "ssh",
				Host:       crb.Host,
				Login:      crb.Login,
				Principal:  crb.Login + "@" + crb.Host,
				Command:    crb.Command,
				TTLSeconds: ttl,
				Error:      strPtr(code),
			}, code)
		}
		writeError(w, http.StatusBadRequest, code)
		return
	}
	pub, _, _, _, perr := ssh.ParseAuthorizedKey([]byte(crb.PublicKey))
	if perr != nil || pub == nil {
		writeError(w, http.StatusBadRequest, grant.ErrBadPublicKey)
		return
	}

	// Evaluate the policy at submission: the request is
	// rejected with the policy's error code (denied_by_policy /
	// no_matching_rule / bad_ttl) and never stored.
	// Lock allowMu immediately before building the policy.Request: the defer
	// keeps it held until the record is in s.requests, so concurrent requests
	// cannot all see the same use count. Lock
	// order is always allowMu then s.mu.
	s.allowMu.Lock()
	defer s.allowMu.Unlock()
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
	polReq := sshPolicyRequest(agent, crb.Host, crb.Login, crb.Command, crb.Reason, ttl, uses)
	polReq.Labels = labels
	res, perr := policy.Evaluate(psModel, polReq)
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
				ex := policy.ExplainSSH(psModel, polReq)
				status = reasonFormatBody(body, ex.ReasonPattern, ex.ReasonHint)
			}
			// The message tells the agent what to do next.
			if msg := s.sshRefusalMessage(agent, ee.Code, psModel, polReq); msg != "" {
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
				Kind:       "ssh",
				Host:       crb.Host,
				Login:      crb.Login,
				Principal:  crb.Login + "@" + crb.Host,
				Command:    crb.Command,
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
	g, grantJSON, digest, err := grant.New(agent, crb.Host,
		tv.Hosts[crb.Host].Address, crb.Login, crb.Command,
		ssh.FingerprintSHA256(pub), ttl, crb.Reason,
		now.Unix(), s.cfg.Policy.ApprovalWindowSeconds, psVersion, ruleNames)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}

	rec := &request{
		grant:         g,
		grantJSON:     grantJSON,
		digest:        digest,
		agentPub:      pub,
		agentName:     agent,
		agentInst:     agentInst,
		caller:        caller,
		labels:        labels,
		charterID:     charterOfInst(agentInst),
		state:         statePending,
		policyVersion: psVersion,
		policyGen:     psGen,
		requirements:  res.Requirements,
	}

	// A standing approval matches: auto-approve and issue immediately with
	// decision "standing". Deny rules still
	// won: they rejected the request above before this is reached. The allow
	// rule is the first file-order rule that matched; the standing check
	// only applies when the request needs human approval.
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
			// mint the certificate and store it on the record under
			// the same lock that persists the approved state, so no other
			// locked code sees approved without a certificate. Signing is
			// local and fast; on failure the request becomes failed, as today.
			result, err := sshca.Build(s.caKey, rec.agentPub, &sshca.Grant{
				ID:        rec.grant.ID,
				Principal: rec.grant.Principal,
				Address:   rec.grant.Address,
				Command:   rec.grant.Command,
				TTL:       rec.grant.TTL,
				KeyFP:     rec.grant.KeyFP,
				Digest:    rec.digest,
			}, s.Now(), tv.Hosts[rec.grant.Host].HostKeys)
			if err != nil {
				rec.state = stateFailed
				rec.failError = strPtr("internal")
				if fErr := s.writeState(); fErr != nil {
					// Memory is ahead of the file: stop (the answer below
					// is only reached when a test replaces the exit).
					s.fatalState("failed auto-approval not stored", "request_id", rec.grant.ID, "err", fErr)
					s.mu.Unlock()
					writeError(w, http.StatusInternalServerError, "internal")
					return
				}
				s.mu.Unlock()
				writeError(w, http.StatusInternalServerError, "internal")
				return
			}
			rec.certificate = result.Certificate
			rec.knownHosts = result.KnownHosts
			rec.address = result.Address
			rec.principal = result.Principal
			rec.validBefore = result.ValidBefore
			s.noteCertExpiryLocked(result.ValidBefore)
			if err := s.writeState(); err != nil {
				// The certificate is in memory and nothing is on disk: stop
				// before any caller can read it (s.mu is held; the answer
				// below is only reached when a test replaces the exit).
				s.fatalState("auto-approved request not stored", "request_id", rec.grant.ID, "err", err)
				s.mu.Unlock()
				writeError(w, http.StatusInternalServerError, "internal")
				return
			}
			s.recordAgentSeenLocked(agent)
			s.mu.Unlock()
			s.notifyStandingUsed(rec, agent, st)
			writeJSON(w, http.StatusCreated, map[string]any{
				"id":          g.ID,
				"approve_url": s.cfg.PublicURL + "/r/" + g.ID,
				"state":       string(stateApproved),
				"standing_id": st.ID,
			})
			return
		}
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
			// Nothing was stored: the request does not exist.
			delete(s.requests, g.ID)
			s.mu.Unlock()
			writeError(w, http.StatusInternalServerError, "internal")
			return
		}
		// The approval summary of the pending request: who may
		// decide it and where to load it. It is built under the same lock
		// that stored the request, so it names the approvers of the
		// requirements the request was evaluated under. The audit entry is
		// written under the lock too, so no decision is logged before it.
		_ = s.audit.Append(AuditEvent{
			Event:      "requested",
			ID:         g.ID,
			Agent:      agent,
			AgentInst:  agentInst,
			IP:         caller.ipPtr(),
			Peer:       caller.peerPtr(),
			Client:     caller.Client,
			Kind:       "ssh",
			Host:       crb.Host,
			Login:      crb.Login,
			Principal:  g.Principal,
			Command:    crb.Command,
			TTLSeconds: g.TTL,
			Approval:   s.approvalInfoLocked(rec),
			Labels:     labelsPtr(rec.labels),
		})
		s.mu.Unlock()
		s.notifyRequest(&g, agent, crb.Host, crb.Login, crb.Command)
		writeJSON(w, http.StatusCreated, map[string]any{
			"id":          g.ID,
			"approve_url": s.cfg.PublicURL + "/r/" + g.ID,
			"state":       string(statePending),
		})
		return
	}

	// An allow rule pre-approved the request: it is created already
	// approved and issued immediately, with decision
	// "allow" and allow_rule in the grant. No passkey assertion exists.
	rec.allowRule = res.Rule
	grantJSON = g.SetAllow(res.Rule)
	rec.grant = g
	d := sha256.Sum256(grantJSON)
	rec.grantJSON = grantJSON
	rec.digest = d[:]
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
	// mint the certificate and store it on the record before the
	// state is persisted as approved, all under s.mu (s.caKey and the record
	// of the latest expiry change at a CA switch, under s.mu), so no other locked
	// code sees approved without a certificate. It is minted from the final
	// grant bytes above (decision "allow" set, digest recomputed): the
	// certificate serial is the first 8 bytes of the stored grant's digest.
	// Signing is local and fast; on failure the request is not stored at
	// all (500, as today).
	result, err := sshca.Build(s.caKey, rec.agentPub, &sshca.Grant{
		ID:        rec.grant.ID,
		Principal: rec.grant.Principal,
		Address:   rec.grant.Address,
		Command:   crb.Command,
		TTL:       rec.grant.TTL,
		KeyFP:     rec.grant.KeyFP,
		Digest:    rec.digest,
	}, s.Now(), tv.Hosts[rec.grant.Host].HostKeys)
	if err != nil {
		s.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	rec.certificate = result.Certificate
	rec.knownHosts = result.KnownHosts
	rec.address = result.Address
	rec.principal = result.Principal
	rec.validBefore = result.ValidBefore
	s.noteCertExpiryLocked(result.ValidBefore)
	rec.state = stateApproved
	now2 := s.Now()
	decidedAt := now2.Unix()
	rec.decidedAt = &decidedAt
	s.recordAgentSeenLocked(agent)
	s.requests[g.ID] = rec
	if stateErr := s.writeState(); stateErr != nil {
		delete(s.requests, g.ID)
		s.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	// Audited under the lock: the certificate is fetchable only once the
	// entry exists.
	_ = s.audit.Append(AuditEvent{
		Event:         "auto_approved",
		ID:            g.ID,
		Agent:         agent,
		AgentInst:     agentInst,
		IP:            caller.ipPtr(),
		Peer:          caller.peerPtr(),
		Client:        caller.Client,
		Kind:          "ssh",
		Host:          crb.Host,
		Login:         crb.Login,
		Principal:     g.Principal,
		Command:       crb.Command,
		TTLSeconds:    g.TTL,
		Rule:          strPtr(res.Rule),
		PolicyVersion: intPtr(rec.policyVersion),
		Labels:        labelsPtr(rec.labels),
	})
	s.mu.Unlock()

	s.notifyPreApproved(&g, agent, crb.Host, crb.Login, crb.Command, res.Rule)

	writeJSON(w, http.StatusCreated, map[string]any{
		"id":          g.ID,
		"approve_url": s.cfg.PublicURL + "/r/" + g.ID,
		"state":       string(stateApproved),
		"allow_rule":  res.Rule,
	})
}

// allowUsesLocked counts, per allow rule, the requests from agent that were
// pre-approved in the hour before now. Caller holds s.mu.
func (s *Server) allowUsesLocked(agent string, now time.Time) map[string]int {
	cutoff := now.Add(-time.Hour).Unix()
	uses := map[string]int{}
	for _, rec := range s.requests {
		if rec.agentName != agent || rec.allowRule == "" {
			continue
		}
		created := rec.grant.Created
		if rec.k8sGrant != nil {
			created = rec.k8sGrant.Created
		} else if rec.awsGrant != nil {
			created = rec.awsGrant.Created
		}
		if created > cutoff {
			uses[rec.allowRule]++
		}
	}
	return uses
}

// ---------------------------------------------------------------------------
// GET /api/requests/{id}

type getRequestResponse struct {
	ID    string `json:"id"`
	State string `json:"state"`
	// OperatorMode is true for requests on operator-mode clusters:
	// the human request JSON carries it so the web page can adapt (no
	// standing choice). Omitted for non-operator requests (omitempty).
	OperatorMode bool      `json:"operator_mode,omitempty"`
	Certificate  *string   `json:"certificate,omitempty"`
	KnownHosts   *[]string `json:"known_hosts,omitempty"`
	Address      *string   `json:"address,omitempty"`
	Principal    *string   `json:"principal,omitempty"`
	ValidBefore  *string   `json:"valid_before,omitempty"`
	Error        *string   `json:"error,omitempty"`
	// Note is a plain-words explanation of Error, for a person who reads
	// the response (set with error "token_not_available").
	Note *string `json:"note,omitempty"`
	// Message is plain words for Error when the code needs more than a
	// name: an operator that does not accept this aja's grant format.
	Message *string `json:"message,omitempty"`
	// K8s only, returned to the requesting agent only. The token is a
	// bearer secret and never appears in any other API, page or audit entry.
	// For operator-mode requests the plaintext token never exists on the
	// server; sealed_token (base64, sealed to the agent's recipient key) is
	// returned instead.
	Cluster     *string `json:"cluster,omitempty"`
	APIServer   *string `json:"api_server,omitempty"`
	CA          *string `json:"ca,omitempty"`
	Namespace   *string `json:"namespace,omitempty"`
	Token       *string `json:"token,omitempty"`
	SealedToken *string `json:"sealed_token,omitempty"`
	// AWS only, returned to the requesting agent only: the session
	// credentials sealed to the agent's recipient key (standard base64 of
	// an anonymous box over a JSON object), and the account and role.
	Account           *string `json:"account,omitempty"`
	Role              *string `json:"role,omitempty"`
	SealedCredentials *string `json:"sealed_credentials,omitempty"`
}

func (s *Server) handleGetRequest(w http.ResponseWriter, r *http.Request) {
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
	rec, exists := s.requests[id]
	own := exists && rec.agentName == agent
	legacy := exists && rec.legacy()
	s.mu.Unlock()
	if !own {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if h := s.submitTestHook; h != nil {
		h()
	}
	s.mu.Lock()
	// The agent (or its worker's charter) may have been suspended, removed
	// or ended since authenticate; a worker reads only the requests of its
	// own charter.
	if inst, live := s.agentInstanceLocked(agent); !live {
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, agentSuspended)
		return
	} else if (rec.charterID != "" && charterOfInst(inst) != rec.charterID) || (rec.agentInst != "" && inst != rec.agentInst) {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	state := s.wireState(rec)
	certificate := rec.certificate
	knownHosts := rec.knownHosts
	address := rec.address
	principal := rec.principal
	validBefore := rec.validBefore
	k8sGrant := rec.k8sGrant
	k8sCluster := rec.k8sCluster
	k8sToken := rec.k8sToken
	k8sSealedToken := rec.k8sSealedToken
	awsGrant := rec.awsGrant
	awsSealed := rec.awsSealed
	operatorMode := rec.operatorMode
	// copy every field the response needs while holding the lock
	// (the failure code and cancelReason were read after unlocking).
	var cancelReason *string
	if rec.cancelReason != nil {
		cr := *rec.cancelReason
		cancelReason = &cr
	}
	failCode := failureCode(rec)
	failMessage := operatorFailMessage(rec)
	s.mu.Unlock()

	resp := getRequestResponse{ID: id, State: string(state), OperatorMode: operatorMode}
	if legacy {
		// Legacy (old-format) requests can never be issued or signed for.
		// If the state is approved the agent is fetching the
		// certificate/token: refuse with 409. Otherwise show the stored
		// state; if it was cancelled by the version bump, explain why.
		if state == stateApproved {
			writeError(w, http.StatusConflict, "legacy_grant")
			return
		}
		if state == stateCancelled {
			reason := "grant_format_changed"
			resp.Error = &reason
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}
	switch {
	case state == stateApproved && awsGrant != nil:
		// AWS: the sealed credentials, until the session ends.
		if awsSealed != "" {
			resp.Account = &awsGrant.Account
			resp.Role = &awsGrant.Role
			resp.SealedCredentials = &awsSealed
			vb := validBefore.Format(time.RFC3339)
			resp.ValidBefore = &vb
		}
	case state == stateApproved && k8sGrant == nil:
		resp.Certificate = &certificate
		resp.KnownHosts = &knownHosts
		resp.Address = &address
		resp.Principal = &principal
		vb := validBefore.Format(time.RFC3339)
		resp.ValidBefore = &vb
	case state == stateApproved && k8sGrant != nil:
		// K8s: return the token together with cluster, api_server, ca (PEM
		// of ca_file), namespace and valid_before. Drop it at valid_before
		// (the token is memory-only and a restart loses it anyway).
		// Operator-mode requests carry sealed_token instead of the
		// plaintext token: aja never has the plaintext token.
		if !operatorMode && k8sToken == "" {
			// The token of a direct-mode grant lives in memory only
			// (docs/connectors.md): a restart loses it. The access
			// stays on the cluster until valid_before, but nobody can
			// read the token again, so no field that looks usable is
			// sent.
			resp.Error = strPtr("token_not_available")
			resp.Note = strPtr("The token is not available after a restart of the server. Request the access again.")
			writeJSON(w, http.StatusOK, resp)
			return
		}
		apiServer, ca, token := s.k8sIssueFields(k8sCluster, k8sToken)
		resp.Cluster = &k8sCluster
		resp.APIServer = &apiServer
		resp.CA = &ca
		ns := k8sGrant.Namespace
		resp.Namespace = &ns
		if operatorMode {
			if k8sSealedToken != "" {
				resp.SealedToken = &k8sSealedToken
			}
		} else {
			resp.Token = &token
		}
		vb := validBefore.Format(time.RFC3339)
		resp.ValidBefore = &vb
	case state == stateFailed:
		resp.Error = failCode
		if failMessage != "" {
			resp.Message = &failMessage
		}
	case state == stateCancelled && cancelReason != nil:
		resp.Error = cancelReason
	}
	writeJSON(w, http.StatusOK, resp)
}

// k8sIssueFields returns (apiServer, caPEM, token) for an approved K8s
// request. The token is only ever passed here, in memory, and only to the
// requesting agent.
func (s *Server) k8sIssueFields(cluster, token string) (string, string, string) {
	cl, ok := s.k8sClusters[cluster]
	if !ok {
		return "", "", ""
	}
	caPEM, _ := os.ReadFile(cl.caFilePath())
	return cl.apiServer, string(caPEM), token
}

// ---------------------------------------------------------------------------
// GET /api/requests/{id}/grant

func (s *Server) handleGetGrant(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	viewer := s.sessionPerson(r)
	s.mu.Lock()
	rec, exists := s.requests[id]
	state, wire := requestState(""), requestState("")
	var grantJSON []byte
	agentName := ""
	if exists {
		state = s.effectiveState(rec)
		wire = s.wireState(rec)
		grantJSON = rec.grantJSON
		agentName = rec.agentName
	}
	legacy := exists && rec.legacy()
	// A member who may not decide the request and did not decide it reads
	// nothing of a non-pending grant (404, like an unknown id).
	if exists && state != statePending {
		if viewer != "" && !s.canManageEnrollmentsLocked(viewer) && !s.requestVisibleToMemberLocked(rec, viewer) {
			s.mu.Unlock()
			writeError(w, http.StatusNotFound, "not_found")
			return
		}
	}
	s.mu.Unlock()
	// A non-pending grant needs a session or the requesting agent's token;
	// pending grants stay open to anyone holding the id (one-tap approve).
	// An unknown id answers 401 just like a non-pending one, so the
	// response does not reveal whether an id exists.
	if state != statePending && s.sessionName(r) == "" {
		agent, ok, suspended := s.authenticate(r)
		if !ok {
			if suspended {
				writeError(w, http.StatusUnauthorized, agentSuspended)
				return
			}
			writeError(w, http.StatusUnauthorized, "unauthenticated")
			return
		}
		// A non-pending grant belongs to the request's own agent:
		// another agent's token reads nothing (404 not_found, so the
		// response does not reveal that the id exists). A session reads
		// every grant (unchanged).
		if exists && agent != agentName {
			writeError(w, http.StatusNotFound, "not_found")
			return
		}
	}
	if !exists {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if legacy {
		// The stored document is from an older format: the passkey must not
		// be asked to sign it.
		writeError(w, http.StatusConflict, "legacy_grant")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Aja-State", string(wire))
	_, _ = w.Write(grantJSON)
}
