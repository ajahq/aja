// AWS connector server logic: request validation, the issue step (STS
// AssumeRoleWithSAML through the connector, credentials sealed to the agent's key)
// and the expiry sweep. It follows the Kubernetes path (k8s.go): the grant
// document the passkey signs carries the whole scope.

package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/ajahq/aja/internal/connector"
	awsconn "github.com/ajahq/aja/internal/connector/aws"
	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/policy"

	"golang.org/x/crypto/nacl/box"
)

// awsMinTTLSeconds is the STS minimum session duration.
const awsMinTTLSeconds = awsconn.MinTTLSeconds

// Limits on one request's lists.
const (
	awsMaxItems     = 20
	awsMaxItemBytes = 1024
)

var awsRegionNameRe = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)

// auditAWS is the AWS part of an audit event. It never holds a secret:
// only names, patterns, the agent as source identity and the (public)
// access key id and expiry of an issued session.
type auditAWS struct {
	Account        string   `json:"account"`
	Role           string   `json:"role"`
	Actions        []string `json:"actions"`
	Resources      []string `json:"resources"`
	Regions        []string `json:"regions"`
	SourceIdentity string   `json:"source_identity"`
	AccessKeyID    string   `json:"access_key_id,omitempty"`
	Expiration     string   `json:"expiration,omitempty"`
}

func auditAWSOf(g *grant.AWSGrant) *auditAWS {
	return &auditAWS{
		Account:        g.Account,
		Role:           g.Role,
		Actions:        g.Actions,
		Resources:      g.Resources,
		Regions:        g.Regions,
		SourceIdentity: g.Agent,
	}
}

// awsCreateBody is the untrusted body of POST /api/aws/requests. Unknown
// fields (an "approver", say) are ignored: the approver is only ever the
// person whose passkey approved.
type awsCreateBody struct {
	Account      string   `json:"account"`
	Role         string   `json:"role"`
	Actions      []string `json:"actions"`
	Resources    []string `json:"resources"`
	Regions      []string `json:"regions"`
	TTL          *int     `json:"ttl_seconds"`
	Reason       string   `json:"reason"`
	RecipientKey string   `json:"recipient_key"`
}

// awsConnector returns the AWS connector, or nil when none is configured.
func (s *Server) awsConnector() connector.Connector {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.connectors[connector.KindAWS]
}

func awsListOK(list []string, max int, required bool) bool {
	if required && len(list) == 0 {
		return false
	}
	if len(list) > max {
		return false
	}
	for _, v := range list {
		if v == "" || len(v) > awsMaxItemBytes {
			return false
		}
	}
	return true
}

// awsValidate checks the request in the documented order and returns the
// error code and HTTP status of the first failure ("" when valid).
func (s *Server) awsValidate(agent string, cb *awsCreateBody, ttl int, ttlSet bool) (string, int) {
	if s.tv().AWS == nil || s.awsConnector() == nil {
		return "unknown_account_or_role", http.StatusNotFound
	}
	acct, ok := s.tv().AWS.Accounts[cb.Account]
	if !ok {
		return "unknown_account_or_role", http.StatusNotFound
	}
	if _, ok := acct.Roles[cb.Role]; !ok {
		return "unknown_account_or_role", http.StatusNotFound
	}
	if !awsListOK(cb.Actions, awsMaxItems, true) {
		return "bad_actions", http.StatusBadRequest
	}
	for _, a := range cb.Actions {
		if err := awsconn.ValidateAction(a); err != nil {
			if awsconn.Code(err) == awsconn.CodeForbidden {
				return "aws_denied_service", http.StatusBadRequest
			}
			return "bad_actions", http.StatusBadRequest
		}
	}
	if !awsListOK(cb.Resources, awsMaxItems, true) {
		return "bad_resources", http.StatusBadRequest
	}
	for _, r := range cb.Resources {
		if awsconn.ValidateResource(r) != nil {
			return "bad_resources", http.StatusBadRequest
		}
	}
	if !awsListOK(cb.Regions, 10, false) {
		return "bad_regions", http.StatusBadRequest
	}
	for _, r := range cb.Regions {
		if !awsRegionNameRe.MatchString(r) {
			return "bad_regions", http.StatusBadRequest
		}
	}
	if !ttlSet || ttl < awsMinTTLSeconds || ttl > s.tv().AWS.RoleMaxTTLSeconds(cb.Account, cb.Role) {
		return grant.ErrBadTTL, http.StatusBadRequest
	}
	if !grant.ValidPrintable(cb.Reason, 500) {
		return grant.ErrBadReason, http.StatusBadRequest
	}
	if !validRecipientKey(cb.RecipientKey) {
		return "bad_recipient_key", http.StatusBadRequest
	}
	// The connector's own check: the role ceiling for actions, resources
	// and the session policy size, and the agent name.
	err := s.awsConnector().Validate(awsScopeOf(agent, cb.Account, cb.Role, cb.Actions, cb.Resources, cb.Regions, ttl, ""))
	if err == nil {
		return "", 0
	}
	var ae *awsconn.Error
	if errors.As(err, &ae) {
		switch ae.Code {
		case awsconn.CodeUnknownResource:
			return "unknown_account_or_role", http.StatusNotFound
		case awsconn.CodeForbidden:
			if strings.HasPrefix(ae.Detail, "agent") {
				return "agent_not_allowed", http.StatusForbidden
			}
			return "aws_denied_service", http.StatusBadRequest
		case awsconn.CodeInvalidParams:
			switch {
			case strings.HasPrefix(ae.Detail, "action "):
				return "action_not_allowed", http.StatusBadRequest
			case strings.HasPrefix(ae.Detail, "resource "):
				return "resource_not_allowed", http.StatusBadRequest
			case strings.HasPrefix(ae.Detail, "ttl_seconds"):
				return grant.ErrBadTTL, http.StatusBadRequest
			}
			return "bad_request", http.StatusBadRequest
		}
	}
	return "bad_request", http.StatusBadRequest
}

// awsScopeOf builds the connector scope. approver is the approving person
// and is set by the server at issue time only; it is "" at submission.
func awsScopeOf(agent, account, role string, actions, resources, regions []string, ttl int, approver string) connector.Scope {
	return connector.Scope{
		Kind:       connector.KindAWS,
		TTLSeconds: ttl,
		AWS: &connector.AWSScope{
			Account:   account,
			Role:      role,
			Actions:   append([]string(nil), actions...),
			Resources: append([]string(nil), resources...),
			Regions:   append([]string(nil), regions...),
			Agent:     agent,
			Approver:  approver,
		},
	}
}

// awsRefusalMessage returns the agent-facing message for a refused AWS
// request: "" when the code has no message.
func (s *Server) awsRefusalMessage(agent, code string, cb *awsCreateBody) string {
	switch code {
	case policy.ErrNoMatch:
		return s.noRuleMessage(agent, fmt.Sprintf("AWS account %s, role %s, actions %s on resources %s",
			cb.Account, cb.Role, strings.Join(cb.Actions, ", "), strings.Join(cb.Resources, ", ")))
	case policy.ErrBadTTL:
		max := awsMinTTLSeconds
		if s.tv().AWS != nil {
			max = s.tv().AWS.RoleMaxTTLSeconds(cb.Account, cb.Role)
		}
		return ttlMessage(awsMinTTLSeconds, max)
	}
	return ""
}

// handleCreateAWSRequest implements POST /api/aws/requests (agent bearer).
// Validation order: 401 token, unknown_account_or_role, bad_actions,
// aws_denied_service, action_not_allowed, bad_resources,
// resource_not_allowed, bad_regions, bad_ttl, bad_reason,
// bad_recipient_key; then the policy (denied_by_policy, no_matching_rule,
// bad_ttl, reason_format). An AWS request is always pending: only a human
// passkey approval issues credentials.
func (s *Server) handleCreateAWSRequest(w http.ResponseWriter, r *http.Request) {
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
	if s.refuseIfPaused(w, agent, "aws", caller) {
		return
	}
	if s.refuseIfOverRate(w, agent, "aws", caller) || s.refuseIfOverCap(w, agent, "aws", caller) {
		return
	}
	var cb awsCreateBody
	if !readJSONBody(w, r, &cb) {
		return
	}
	ttlSet := cb.TTL != nil
	ttl := 0
	if ttlSet {
		ttl = *cb.TTL
	}
	refusedAudit := func(code string) {
		s.mu.Lock()
		agentInst := s.agentIdentityLocked(agent)
		s.mu.Unlock()
		s.auditRefusal(AuditEvent{
			Event: AuditEventRefused, Agent: agent, AgentInst: agentInst, IP: caller.ipPtr(), Peer: caller.peerPtr(), Client: caller.Client, Kind: "aws", TTLSeconds: ttl, Error: strPtr(code),
			AWS: &auditAWS{Account: cb.Account, Role: cb.Role, Actions: cb.Actions, Resources: cb.Resources, Regions: cb.Regions, SourceIdentity: agent},
		}, code)
	}
	if code, status := s.awsValidate(agent, &cb, ttl, ttlSet); code != "" {
		if code == grant.ErrBadTTL {
			writeJSON(w, status, map[string]any{"error": code, "message": s.awsRefusalMessage(agent, code, &cb)})
			return
		}
		if code == "action_not_allowed" || code == "resource_not_allowed" || code == "aws_denied_service" || code == "unknown_account_or_role" {
			refusedAudit(code)
		}
		writeError(w, status, code)
		return
	}

	// Evaluate the policy at submission (see handleCreateK8sRequest).
	s.allowMu.Lock()
	defer s.allowMu.Unlock()
	s.mu.Lock()
	psModel, psVersion, psGen := s.ps.model, s.ps.version, s.modelGen
	agentInst, agentLive := s.agentInstanceLocked(agent)
	labels := s.agentLabelsLocked(agent)
	s.mu.Unlock()
	if !agentLive {
		writeError(w, http.StatusUnauthorized, agentSuspended)
		return
	}
	if h := s.submitTestHook; h != nil {
		h()
	}
	res, perr := policy.Evaluate(psModel, policy.Request{
		Agent:      agent,
		Labels:     labels,
		Kind:       "aws",
		Account:    cb.Account,
		Role:       cb.Role,
		Actions:    cb.Actions,
		Resources:  cb.Resources,
		Regions:    cb.Regions,
		TTLSeconds: ttl,
		Reason:     cb.Reason,
	})
	if perr != nil {
		var ee *policy.EvaluationError
		if asError(perr, &ee) {
			status := http.StatusBadRequest
			out := map[string]any{"error": ee.Code}
			switch ee.Code {
			case policy.ErrDenied, policy.ErrNoMatch:
				status = http.StatusForbidden
				if ee.Rule != "" {
					out["rule"] = ee.Rule
				}
			}
			if msg := s.awsRefusalMessage(agent, ee.Code, &cb); msg != "" {
				out["message"] = msg
			}
			refusedAudit(ee.Code)
			writeJSON(w, status, out)
			return
		}
		writeError(w, http.StatusBadRequest, policyCode(perr))
		return
	}
	ruleNames := make([]string, 0, len(res.Requirements))
	for _, rq := range res.Requirements {
		ruleNames = append(ruleNames, rq.Rule)
	}
	acct := s.tv().AWS.Accounts[cb.Account]
	now := s.Now()
	g, grantJSON, digest, err := grant.NewAWS(grant.AWSGrant{
		Agent:           agent,
		Account:         cb.Account,
		AccountID:       acct.ID,
		Role:            cb.Role,
		RoleARN:         acct.Roles[cb.Role].ARN,
		SAMLProviderARN: acct.SAMLProviderARN,
		Actions:         cb.Actions,
		Resources:       cb.Resources,
		Regions:         cb.Regions,
		TTL:             ttl,
		Reason:          cb.Reason,
		Created:         now.Unix(),
		Expires:         now.Unix() + int64(s.cfg.Policy.ApprovalWindowSeconds),
		RecipientKey:    cb.RecipientKey,
		PolicyVersion:   psVersion,
		PolicyRules:     ruleNames,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	rec := &request{
		awsGrant:      &g,
		grantJSON:     grantJSON,
		digest:        digest,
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
	s.mu.Lock()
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
	_ = s.audit.Append(AuditEvent{
		Event: "requested", ID: g.ID, Agent: agent, AgentInst: agentInst, IP: caller.ipPtr(), Peer: caller.peerPtr(), Client: caller.Client, Kind: "aws", TTLSeconds: g.TTL,
		Approval: s.approvalInfoLocked(rec), AWS: auditAWSOf(&g), Labels: labelsPtr(rec.labels),
	})
	s.mu.Unlock()
	s.notifyAWSRequest(&g)
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":          g.ID,
		"approve_url": s.cfg.PublicURL + "/r/" + g.ID,
		"state":       string(statePending),
	})
}

// samlMetadataRateLimit is the requests per minute one client IP may make to the metadata endpoint.
const samlMetadataRateLimit = 30

// handleSAMLMetadata serves aja's SAML IdP metadata (GET /aws/saml/metadata.xml,
// public, no authentication): the entity id and the public signing
// certificate, which the deployer uploads when creating the IAM SAML
// provider. It holds no private material. 404 when no aws section exists.
func (s *Server) handleSAMLMetadata(w http.ResponseWriter, r *http.Request) {
	if !s.allowRate("samlmeta:"+s.clientIP(r), samlMetadataRateLimit) {
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	m, ok := s.awsConnector().(interface{ SAMLMetadata() ([]byte, error) })
	if !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	doc, err := m.SAMLMetadata()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	w.Header().Set("Content-Disposition", `attachment; filename="metadata.xml"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(doc)
}

// awsSentence is the one-line description of an AWS request.
func awsSentence(agent, verbPhrase string, g *grant.AWSGrant) string {
	s := fmt.Sprintf("%s %s AWS access to %s/%s", agent, verbPhrase, g.Account, g.Role)
	if len(g.Actions) > 0 {
		s += ": " + g.Actions[0]
		if len(g.Actions) > 1 {
			s += fmt.Sprintf(" (+%d more actions)", len(g.Actions)-1)
		}
	}
	ttlMin := (g.TTL + 59) / 60
	s += fmt.Sprintf(" for %d min", ttlMin)
	if g.Reason != "" {
		s += "\nReason: " + g.Reason
	}
	return s
}

func (s *Server) notifyAWSRequest(g *grant.AWSGrant) {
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
	go s.ntfyPost(targets, "aja: approval needed", s.cfg.PublicURL+"/r/"+g.ID, "high", awsSentence(g.Agent, "wants", g))
}

// ---------------------------------------------------------------------------
// Issue

// awsCredentials is the plaintext that is sealed to the agent's key. It
// exists only inside issueAWS.
type awsCredentials struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token"`
	Expiration      string `json:"expiration"`
}

// awsIssueTimeout bounds the STS call of one issue.
const awsIssueTimeout = 30 * time.Second

// issueAWS issues the credentials for an approved AWS request: one STS
// AssumeRoleWithSAML through the connector for exactly the approved scope (the
// signed role ARN and account id are in the scope), the result sealed to
// the recipient key in the signed grant. approver is the person whose
// passkey approved: it is the only source of the aja-approver session tag
// (the grant, the request body and the state file carry none). The
// plaintext credentials are never stored, logged or audited.
//
// Lock protocol: the caller holds s.mu and holds it again on return, but
// s.mu is RELEASED while STS is called, so a slow STS endpoint (up to
// awsIssueTimeout) never blocks other requests. In order:
//
//  1. under s.mu: drift check against the configuration, Prepare (offline),
//     then rec.state = issuing and the state file is written. From here a
//     second decision answers not_pending and a crash leaves "issuing",
//     which startup turns into failed (never re-issued);
//  2. s.mu released: connector Issue (STS, 30 s timeout) and the sealing;
//  3. s.mu re-taken: if rec is still issuing, it becomes approved with the
//     sealed credentials (or failed on an error) and the state is written;
//     if the state changed meanwhile (agent suspended, charter ended) the
//     credentials are discarded unrecorded and "issue_discarded" is audited.
//
// Callers must not assume s.mu was held throughout: they re-read rec.state
// afterwards. The approved decision was stored by applyDecisionLocked before
// this is called, and the "approved" audit entry is written here,
// once credentials exist.
//
// Only a person's passkey approval reaches here: handleAgentDecision
// refuses an agent approval of an AWS request (aws_needs_passkey).
func (s *Server) issueAWS(rec *request, approver, viaCharter string) {
	g := rec.awsGrant
	conn := s.connectors[connector.KindAWS]
	if conn == nil {
		s.failAWS(rec, "aws_error", "connector not configured")
		return
	}
	// Identity drift: what the approver saw (account id, role ARN, SAML provider ARN) must still
	// be what the configuration says now, else nothing is issued.
	if s.tv().AWS == nil {
		s.failAWS(rec, "aws_error", "aws_error: role configuration changed since approval")
		return
	}
	if acct, ok := s.tv().AWS.Accounts[g.Account]; !ok || acct.ID != g.AccountID || acct.Roles[g.Role].ARN != g.RoleARN || acct.SAMLProviderARN != g.SAMLProviderARN {
		s.failAWS(rec, "aws_error", "aws_error: role configuration changed since approval")
		return
	}
	// The scope carries the ARN and account id the person signed; the
	// connector assumes exactly that ARN and re-checks it against its own
	// configuration (fail closed).
	scope := awsScopeOf(g.Agent, g.Account, g.Role, g.Actions, g.Resources, g.Regions, g.TTL, approver)
	scope.AWS.AccountID, scope.AWS.RoleARN, scope.AWS.SAMLProviderARN = g.AccountID, g.RoleARN, g.SAMLProviderARN
	scope.GrantID, scope.GrantDigest = g.ID, rec.digest
	scope.RuleNames, scope.PolicyVersion = g.PolicyRules, g.PolicyVersion
	now := s.Now()
	prepCtx, prepCancel := context.WithTimeout(s.bg(), awsIssueTimeout)
	prep, err := conn.Prepare(prepCtx, scope, now)
	prepCancel()
	if err != nil {
		s.failAWS(rec, awsFailCode(err), awsFailDetail(err))
		return
	}
	lease := connector.Lease{
		ID: g.ID, Connector: connector.KindAWS, Scope: scope, IssuedAt: now,
		NotAfter: now.Add(time.Duration(g.TTL) * time.Second), State: connector.LeaseStateIssuing,
		PlanDigest: prep.PlanDigest, GrantDigest: rec.digest,
	}

	// 1. Persist "issuing" before the STS call.
	rec.state = stateIssuing
	if werr := s.writeState(); werr != nil {
		s.failAWS(rec, "aws_error", "cannot persist issuing state")
		return
	}

	// 2. STS and sealing without s.mu.
	s.mu.Unlock()
	sealed, creds, detail, ierr := s.awsCallSTS(conn, scope, prep, lease, now, g.RecipientKey)
	s.mu.Lock()

	// 3. Record the result, unless the request changed meanwhile.
	if rec.state != stateIssuing {
		sealed = ""
		ev := AuditEvent{
			Event: "issue_discarded", ID: g.ID, Agent: g.Agent, AgentInst: rec.agentInst, Kind: "aws", TTLSeconds: g.TTL,
			Error: strPtr("request is " + string(rec.state) + " after STS returned; credentials discarded, not delivered"),
			AWS:   auditAWSOf(g),
		}
		if creds != nil {
			ev.AWS.AccessKeyID = creds.AccessKeyID // public; the session cannot be revoked
			ev.AWS.Expiration = creds.Expiration
		}
		_ = s.audit.Append(ev)
		return
	}
	if ierr != nil {
		s.failAWS(rec, awsFailCode(ierr), awsFailDetail(ierr))
		return
	}
	if detail != "" {
		s.failAWS(rec, "aws_error", detail)
		return
	}
	nb, _ := time.Parse(time.RFC3339, creds.Expiration)
	rec.awsSealed = sealed
	rec.validBefore = nb
	rec.state = stateApproved
	if werr := s.writeState(); werr != nil {
		s.fatalState("aws issue: state write failed", "request_id", g.ID, "err", werr)
	}
	// the approval is announced (audit entry and webhook) only now
	// that credentials exist, directly followed by "issued". A failed issue
	// never reaches here, so it has no "approved" entry.
	_ = s.audit.Append(s.decisionAudit(string(stateApproved), rec, approver, viaCharter, callerInfo{}))
	a := auditAWSOf(g)
	a.AccessKeyID = creds.AccessKeyID
	a.Expiration = creds.Expiration
	_ = s.audit.Append(AuditEvent{
		Event: "issued", ID: g.ID, Agent: g.Agent, AgentInst: rec.agentInst, Kind: "aws", TTLSeconds: g.TTL,
		Person: strPtr(approver), AWS: a,
	})
	s.logger().Info("aws credentials issued", "request_id", g.ID, "agent", g.Agent, "account", g.Account, "role", g.Role, "person", approver)
}

// awsCallSTS is the part of the issue that runs without s.mu: the connector
// Issue call and the sealing. It returns the sealed credentials and their
// public parts (nil when STS gave none), a fixed detail text for a local
// failure, or a connector error. Plaintext buffers are zeroed.
func (s *Server) awsCallSTS(conn connector.Connector, scope connector.Scope, prep connector.Prepared, lease connector.Lease, now time.Time, recipientKey string) (string, *awsCredentials, string, error) {
	ctx, cancel := context.WithTimeout(s.bg(), awsIssueTimeout)
	defer cancel()
	issued, err := conn.Issue(ctx, scope, prep, connector.Delivery{}, lease, now)
	if err != nil {
		return "", nil, "", err
	}
	var raw struct {
		SecretAccessKey string `json:"secret_access_key"`
		SessionToken    string `json:"session_token"`
	}
	uerr := json.Unmarshal(issued.Secret, &raw)
	for i := range issued.Secret {
		issued.Secret[i] = 0
	}
	if uerr != nil || raw.SecretAccessKey == "" || raw.SessionToken == "" {
		return "", nil, "unexpected connector output", nil
	}
	creds := &awsCredentials{
		AccessKeyID:     issued.Public["access_key_id"],
		SecretAccessKey: raw.SecretAccessKey,
		SessionToken:    raw.SessionToken,
		Expiration:      issued.NotAfter.UTC().Format(time.RFC3339),
	}
	plain, _ := json.Marshal(creds)
	sealed, serr := sealToRecipient(plain, recipientKey)
	for i := range plain {
		plain[i] = 0
	}
	// Only the public parts leave this function in the struct.
	creds.SecretAccessKey, creds.SessionToken = "", ""
	if serr != nil {
		return "", creds, "cannot seal credentials", nil
	}
	return sealed, creds, "", nil
}

// sealToRecipient seals plain to the X25519 public key (standard base64)
// with an anonymous box and returns the standard base64 of the result.
func sealToRecipient(plain []byte, recipientKey string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(recipientKey)
	if err != nil || len(raw) != 32 {
		return "", errors.New("bad recipient key")
	}
	var pub [32]byte
	copy(pub[:], raw)
	out, err := box.SealAnonymous(nil, plain, &pub, rand.Reader)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(out), nil
}

// awsFailCode maps a connector error to the request's stored failure code
// (safe to show to anyone who can read the request).
func awsFailCode(err error) string {
	if c := awsconn.Code(err); c != "" {
		return c
	}
	return "aws_error"
}

// awsFailDetail is the audited detail of a connector error. The connector
// guarantees its error text holds no credentials.
func awsFailDetail(err error) string {
	var ae *awsconn.Error
	if errors.As(err, &ae) {
		return ae.Code + ": " + ae.Detail
	}
	return "aws_error"
}

// failAWS marks the request failed. Caller holds s.mu.
func (s *Server) failAWS(rec *request, code, detail string) {
	g := rec.awsGrant
	rec.state = stateFailed
	rec.awsSealed = ""
	rec.failError = strPtr(code)
	if werr := s.writeState(); werr != nil {
		s.fatalState("aws issue: state write failed", "request_id", g.ID, "err", werr)
	}
	_ = s.audit.Append(AuditEvent{
		Event: "issue_failed", ID: g.ID, Agent: g.Agent, AgentInst: rec.agentInst, Kind: "aws", TTLSeconds: g.TTL,
		Error: strPtr(detail), AWS: auditAWSOf(g),
	})
	s.logger().Warn("aws issue failed", "request_id", g.ID, "agent", g.Agent, "account", g.Account, "role", g.Role, "code", code)
}

// revokeAWSLocked takes the access of an approved AWS request away when its
// agent is suspended or its charter ended: the sealed credentials are
// dropped so the agent can no longer fetch them. STS sessions cannot be
// revoked, so a copy the agent already fetched lives until it expires; the
// audit entry says so. Caller holds s.mu.
func (s *Server) revokeAWSLocked(rec *request, reason string) {
	g := rec.awsGrant
	rec.awsSealed = ""
	rec.state = stateFailed
	rec.failError = strPtr(reason)
	// A request that is still issuing has its STS call in flight (s.mu is
	// not held during it): issueAWS finds the state changed and discards the
	// credentials instead of delivering them.
	_ = s.audit.Append(AuditEvent{
		Event: "revoke_unsupported", ID: g.ID, Agent: g.Agent, AgentInst: rec.agentInst, Kind: "aws", TTLSeconds: g.TTL,
		Error: strPtr(reason), AWS: auditAWSOf(g),
	})
}

// sweepAWSExpired drops the sealed credentials of AWS requests whose
// session has ended and audits "cleaned" once.
func (s *Server) sweepAWSExpired() {
	s.mu.Lock()
	var done []*request
	for _, rec := range s.requests {
		if rec.awsGrant != nil && rec.state == stateApproved && !rec.k8sCleaned && s.Now().After(rec.validBefore) {
			rec.awsSealed = ""
			rec.k8sCleaned = true
			done = append(done, rec)
		}
	}
	if len(done) > 0 {
		if err := s.writeState(); err != nil {
			s.fatalState("aws cleanup: state write failed", "err", err)
		}
	}
	s.mu.Unlock()
	for _, rec := range done {
		g := rec.awsGrant
		_ = s.audit.Append(AuditEvent{Event: "cleaned", ID: g.ID, Agent: g.Agent, AgentInst: rec.agentInst, Kind: "aws", TTLSeconds: g.TTL, AWS: auditAWSOf(g)})
	}
}

// awsRisk is the deterministic risk level of an AWS request: high for any
// action that is not a Get/List/Describe/Head read or a "*" resource,
// medium otherwise. It is never low: the credentials leave the broker as
// real AWS session keys that cannot be revoked before they expire
// (revoke_unsupported), and the action list is only a session policy the
// request asks for, so even a read-only grant is not the contained access
// "low" tells the approver it is.
func awsRisk(actions, resources []string) string {
	for _, r := range resources {
		if r == "*" {
			return "high"
		}
	}
	for _, a := range actions {
		_, name, _ := strings.Cut(a, ":")
		read := false
		for _, p := range []string{"Get", "List", "Describe", "Head"} {
			if strings.HasPrefix(name, p) {
				read = true
			}
		}
		if !read {
			return "high"
		}
	}
	return "medium"
}
