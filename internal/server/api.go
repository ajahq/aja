package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/ajahq/aja/internal/passkey"
)

// passkeyReauthWindow: adding or removing a passkey requires a sign-in within
// this window.
const passkeyReauthWindow = 5 * time.Minute

// oidcFirstPasskeyWindow is how long after an OIDC sign-in a person with
// no passkey at all may register their first one. It is the one
// exception to the re-authentication window above: a person who signed in
// with the provider and owns no passkey yet needs a way to get one.
const oidcFirstPasskeyWindow = 10 * time.Minute

// passkeySessionVia is how /api/me reports a session that was created by a
// passkey sign-in (the other one is the OIDC sign-in).
const passkeySessionVia = "passkey"

// handleMeAPI serves GET /api/me: the answer of the sign-in handler plus
// the two fields the SSO sign-in needs — "signed_in_via" (how the session
// was created: "passkey" or "oidc") and "passkey_count" (the number of
// passkeys the person owns).
//
// The two fields are added to the JSON the sign-in handler writes, so the
// two answers cannot drift apart.
func (s *Server) handleMeAPI(w http.ResponseWriter, r *http.Request) {
	s.handleMe(&meWriter{ResponseWriter: w, s: s, r: r}, r)
}

// meWriter adds the two SSO fields to the JSON answer of the /api/me
// handler.
type meWriter struct {
	http.ResponseWriter
	s *Server
	r *http.Request
}

// Write writes the JSON answer of the /api/me handler with the two SSO
// fields added.
func (w *meWriter) Write(b []byte) (int, error) {
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		// Not the answer we know: write it as it is.
		return w.ResponseWriter.Write(b)
	}
	if _, isError := out["error"]; isError {
		// An error answer (no session) names no person: write it as it is.
		return w.ResponseWriter.Write(b)
	}
	out["signed_in_via"] = w.s.signInVia(w.r)
	out["passkey_count"] = w.s.personPasskeyCount(w.s.sessionPerson(w.r))
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		return w.ResponseWriter.Write(b)
	}
	return w.ResponseWriter.Write(buf.Bytes())
}

// signInVia returns how the caller's session was created: "oidc" for an
// SSO sign-in and "passkey" for a passkey sign-in ("" when there is no
// valid session).
func (s *Server) signInVia(r *http.Request) string {
	token := s.sessionToken(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	se, ok := s.sessions[s.sessionKey(token)]
	if !ok || !s.sessionLiveLocked(se) {
		return ""
	}
	if se.via == oidcSessionVia {
		return oidcSessionVia
	}
	return passkeySessionVia
}

// personPasskeyCount returns the number of passkeys the person owns.
func (s *Server) personPasskeyCount(person string) int {
	if person == "" {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, pk := range s.passkeys {
		if personOfPasskey(s.cfg, pk) == person {
			n++
		}
	}
	return n
}

// K8sSummaryRule is one rule of a K8s request summary, as the approval page
// shows it.
type K8sSummaryRule struct {
	APIGroup string   `json:"api_group"`
	Resource string   `json:"resource"`
	Verbs    []string `json:"verbs"`
	Names    []string `json:"names"`
}

// Request summary S: kind ("ssh" or "k8s"), and for K8s the
// cluster, namespace and rules.
type requestSummary struct {
	ID        string           `json:"id"`
	Agent     string           `json:"agent"`
	Kind      string           `json:"kind"`
	Host      string           `json:"host,omitempty"`
	Login     string           `json:"login,omitempty"`
	Principal string           `json:"principal,omitempty"`
	Command   string           `json:"command,omitempty"`
	Cluster   string           `json:"cluster,omitempty"`
	Namespace string           `json:"namespace,omitempty"`
	Rules     []K8sSummaryRule `json:"rules,omitempty"`
	// AWS only: the scope the passkey signs.
	Account           string   `json:"account,omitempty"`
	Role              string   `json:"role,omitempty"`
	RoleARN           string   `json:"role_arn,omitempty"`
	SAMLProviderARN   string   `json:"saml_provider_arn,omitempty"`
	Actions           []string `json:"actions,omitempty"`
	Resources         []string `json:"resources,omitempty"`
	Regions           []string `json:"regions,omitempty"`
	TTLSeconds        int      `json:"ttl_seconds"`
	Reason            string   `json:"reason"`
	State             string   `json:"state"`
	CreatedAt         int64    `json:"created_at"`
	ApprovalExpiresAt int64    `json:"approval_expires_at"`
	DecidedBy         *string  `json:"decided_by,omitempty"`
	DecidedAt         *int64   `json:"decided_at,omitempty"`
	ValidBefore       *string  `json:"valid_before,omitempty"`
	// TokenLost is true for an approved direct-mode K8s request whose
	// token a restart of the server lost: the request page tells the
	// person that the agent must request again.
	TokenLost bool `json:"token_lost,omitempty"`
	// The deterministic risk level, computed in Go.
	Risk string `json:"risk"`
	// the inbox summaries gain can_approve, requirements
	// ([{rule, approvers, approvals, have}]) and approvals ([{person, at}]).
	CanApprove   bool                 `json:"can_approve"`
	Requirements []requirementSummary `json:"requirements"`
	Approvals    []summaryApproval    `json:"approvals"`
	// for an allow rule that pre-approved the request,
	// the summary carries the rule name so the Inbox/History can show
	// "Pre-approved by rule <name>" instead of an approver.
	AllowRule *string `json:"allow_rule,omitempty"`
	// The request page shows "Approved automatically by rule <rule>"
	// for a request an allow rule auto-approved and "Approved automatically
	// by a standing approval from <person> (until HH:MM)" for one a standing
	// approval auto-approved. AutoRule is the allow rule's name (rule auto-
	// approvals only) and StandingID/StandingBy name the standing approval
	// and its approver (standing auto-approvals only).
	AutoRule   *string `json:"auto_rule,omitempty"`
	StandingID *string `json:"standing_id,omitempty"`
	StandingBy *string `json:"standing_by,omitempty"`
	// The failure code of a failed request ("k8s_error",
	// "operator_rejected:", "operator_timeout", "operator_expired"), so the
	// request page can say "the access could not be created: <reason>" even
	// for viewers who cannot read the audit log (no timeline).
	FailError *string `json:"fail_error,omitempty"`
	// FailMessage is plain words for FailError when the code alone is not
	// enough (an operator that does not accept this aja's grant format).
	FailMessage *string `json:"fail_message,omitempty"`
	// agent_name is the raw
	// stored agent name ("<supervisor>/<name>" for a worker's request, so
	// the UI can show "worker-3, delegated by architect (charter chr_…)"),
	// and via_charter is the ID of the charter whose supervisor decided the
	// request.
	AgentName  string `json:"agent_name,omitempty"`
	ViaCharter string `json:"via_charter,omitempty"`
	// Why a cancelled request was cancelled ("policy_changed", …), so
	// the request page and the Inbox Recent row can say what happened.
	CancelReason *string `json:"cancel_reason,omitempty"`
	// AgentInst is the incarnation of the agent that submitted the request
	// (see incarnation.go): it tells two agents of one name apart.
	AgentInst string `json:"agent_inst,omitempty"`
	// SourceIP and Client are where the request came from (client IP and
	// client version). Evidence, not identity; only admins get them.
	SourceIP string `json:"source_ip,omitempty"`
	Client   string `json:"client,omitempty"`
	// SourcePeer is the address that opened the connection (a proxy, when
	// there is one); admins only.
	SourcePeer string `json:"source_peer,omitempty"`
}

// summaryApproval is one recorded approval as shown in the inbox summary.
type summaryApproval struct {
	Person string `json:"person"`
	At     int64  `json:"at"`
	// ViaCharter is the charter ID when this approval was granted through
	// a supervisor's charter (the UI shows "approved by
	// architect agent, via charter"); empty otherwise.
	ViaCharter string `json:"via_charter,omitempty"`
}

// readCommands is the allow-list of SSH commands with a low-risk prefix:
// systemctl status, journalctl, cat, ls, tail,
// head, df, uptime.
var readCommands = []string{"systemctl status", "journalctl", "cat", "ls", "tail", "head", "df", "uptime"}

// sshRisk is the risk level of one SSH request:
// high for full shell, any "*" in the host and any command with ; | & ` $( > <
// or a newline; medium when the command's first word is not one of the read
// commands; low otherwise.
func sshRisk(host, command string) string {
	if strings.Contains(host, "*") {
		return "high"
	}
	if command == "" {
		return "high" // full shell
	}
	// A command that chains, pipes, substitutes or redirects is more than
	// its first word (L8): high, whatever it starts with.
	if strings.ContainsAny(command, ";|&`<>\n\r") || strings.Contains(command, "$(") {
		return "high"
	}
	// One leading "sudo " is ignored: "sudo systemctl status nginx" and
	// "sudo journalctl -u x" are read commands, "sudo systemctl restart x"
	// is not.
	command = strings.TrimPrefix(command, "sudo ")
	for _, c := range readCommands {
		if command == c || strings.HasPrefix(command, c+" ") {
			return "low"
		}
	}
	return "medium"
}

// k8sRisk is the risk level of one K8s request: high
// for a delete/patch/create/update/deletecollection/escalate/bind/impersonate
// verb, a "*" verb, or any requested name or namespace containing "*"; low
// otherwise (read-only).
func k8sRisk(namespace string, rules []K8sSummaryRule) string {
	if strings.Contains(namespace, "*") {
		return "high"
	}
	for _, r := range rules {
		for _, v := range r.Verbs {
			if v == "delete" || v == "patch" || v == "create" || v == "update" ||
				v == "deletecollection" || v == "escalate" || v == "bind" || v == "impersonate" || strings.Contains(v, "*") {
				return "high"
			}
		}
		for _, n := range r.Names {
			if strings.Contains(n, "*") {
				return "high"
			}
		}
	}
	return "low"
}

func (s *Server) summary(rec *request, viewer string) requestSummary {
	st := s.wireState(rec)
	if rec.legacy() {
		// Legacy (old-format) requests keep their history but carry no
		// readable grant: kind "legacy", summary "Request from an older
		// version".
		var hdr struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(rec.grantJSON, &hdr)
		sum := requestSummary{
			ID:           hdr.ID,
			Agent:        rec.agentName,
			Kind:         "legacy",
			Reason:       "Request from an older version",
			State:        string(st),
			DecidedBy:    rec.decidedBy,
			DecidedAt:    rec.decidedAt,
			CanApprove:   false,
			Requirements: []requirementSummary{},
			Approvals:    []summaryApproval{},
			AgentInst:    rec.agentInst,
		}
		if st == stateApproved {
			vb := rec.validBefore.Format(time.RFC3339)
			sum.ValidBefore = &vb
		}
		for _, a := range rec.approvals {
			sum.Approvals = append(sum.Approvals, summaryApproval{Person: a.Person, At: a.At, ViaCharter: a.ViaCharter})
			if a.ViaCharter != "" {
				sum.ViaCharter = a.ViaCharter
			}
		}
		return sum
	}
	sum := requestSummary{
		ID:                rec.grant.ID,
		Agent:             rec.grant.Agent,
		Kind:              "ssh",
		Host:              rec.grant.Host,
		Login:             rec.grant.Login,
		Principal:         rec.grant.Principal,
		Command:           rec.grant.Command,
		TTLSeconds:        rec.grant.TTL,
		Reason:            rec.grant.Reason,
		State:             string(st),
		CreatedAt:         rec.grant.Created,
		ApprovalExpiresAt: rec.grant.Expires,
		DecidedBy:         rec.decidedBy,
		DecidedAt:         rec.decidedAt,
	}
	if rec.awsGrant != nil {
		g := rec.awsGrant
		sum.ID, sum.Agent, sum.Kind = g.ID, g.Agent, "aws"
		sum.Host, sum.Login, sum.Principal, sum.Command = "", "", "", ""
		sum.Account, sum.Role, sum.RoleARN, sum.SAMLProviderARN = g.Account, g.Role, g.RoleARN, g.SAMLProviderARN
		sum.Actions = append([]string(nil), g.Actions...)
		sum.Resources = append([]string(nil), g.Resources...)
		sum.Regions = append([]string(nil), g.Regions...)
		sum.TTLSeconds, sum.Reason = g.TTL, g.Reason
		sum.CreatedAt, sum.ApprovalExpiresAt = g.Created, g.Expires
		sum.Risk = awsRisk(g.Actions, g.Resources)
	} else if rec.k8sGrant != nil {
		sum.ID = rec.k8sGrant.ID
		sum.Agent = rec.k8sGrant.Agent
		sum.Kind = "k8s"
		sum.Host = ""
		sum.Login = ""
		sum.Principal = ""
		sum.Command = ""
		sum.Cluster = rec.k8sGrant.Cluster
		sum.Namespace = rec.k8sGrant.Namespace
		sum.TTLSeconds = rec.k8sGrant.TTL
		sum.Reason = rec.k8sGrant.Reason
		sum.CreatedAt = rec.k8sGrant.Created
		sum.ApprovalExpiresAt = rec.k8sGrant.Expires
		rules := make([]K8sSummaryRule, 0, len(rec.k8sGrant.Rules))
		for _, r := range rec.k8sGrant.Rules {
			rules = append(rules, K8sSummaryRule{
				APIGroup: r.APIGroup,
				Resource: r.Resource,
				Verbs:    append([]string(nil), r.Verbs...),
				Names:    append([]string(nil), r.Names...),
			})
		}
		sum.Rules = rules
		sum.Risk = k8sRisk(rec.k8sGrant.Namespace, rules)
	} else {
		sum.Risk = sshRisk(rec.grant.Host, rec.grant.Command)
	}
	if st == stateApproved || (st == stateExpired && !rec.validBefore.IsZero()) {
		vb := rec.validBefore.Format(time.RFC3339)
		sum.ValidBefore = &vb
	}
	if st == stateApproved {
		sum.TokenLost = rec.k8sGrant != nil && !rec.operatorMode && rec.k8sToken == "" &&
			!rec.k8sCleaned && s.Now().Before(rec.validBefore)
	}
	sum.CanApprove = s.eligibleApprover(rec, viewer)
	sum.Requirements = s.requirementsFor(rec)
	// the Inbox/History show "Pre-approved by rule
	// <name>" for a request that an allow rule auto-approved.
	if rec.allowRule != "" {
		sum.AllowRule = strPtr(rec.allowRule)
		// The request page distinguishes "Approved automatically by
		// rule <rule>" from a human approval.
		sum.AutoRule = strPtr(rec.allowRule)
	} else if rec.state == stateApproved && rec.grantJSON != nil {
		// standing auto-approvals carry the standing ID in the grant
		// document; the approver and the standing's
		// expiry come from the stored standing approval (it may already be
		// expired by the time the page renders, which is fine: the message
		// only reports who set it up).
		var id struct {
			StandingID *string `json:"standing_id"`
		}
		_ = json.Unmarshal(rec.grantJSON, &id)
		if id.StandingID != nil && *id.StandingID != "" {
			sum.StandingID = strPtr(*id.StandingID)
			if s.standings != nil {
				if sta, ok := s.standings[*id.StandingID]; ok && sta.ApprovedBy != nil {
					sum.StandingBy = strPtr(sta.ApprovedBy.Person)
				}
			}
		}
	}
	approvals := make([]summaryApproval, 0, len(rec.approvals))
	for _, a := range rec.approvals {
		approvals = append(approvals, summaryApproval{Person: a.Person, At: a.At, ViaCharter: a.ViaCharter})
	}
	sum.Approvals = approvals
	// The request page reports "Approved by <person>, but the access
	// could not be created: <reason>" for a failed request; the reason is the
	// stored failure code (the issue_failed audit error is more specific but
	// only readable by approvers — the code is always available). A failed
	// K8s request that was never issued carries "k8s_error" (the direct
	// issue sequence marks the request failed but does not always store the
	// code), so the summary falls back to it for that case.
	if st == stateFailed {
		sum.FailError = failureCode(rec)
		if m := operatorFailMessage(rec); m != "" {
			sum.FailMessage = &m
		}
	}
	// the raw stored agent name
	// ("<supervisor>/<name>" for a worker) and the charter the supervisor
	// decided the request through.
	sum.AgentName = rec.agentName
	for _, a := range rec.approvals {
		if a.ViaCharter != "" {
			sum.ViaCharter = a.ViaCharter
			break
		}
	}
	sum.CancelReason = rec.cancelReason
	sum.AgentInst = rec.agentInst
	if s.isAdmin(viewer) {
		sum.SourceIP, sum.Client, sum.SourcePeer = rec.caller.IP, rec.caller.Client, rec.caller.Peer
	}
	return sum
}

// Get /api/inbox (session auth): pending newest first, plus the last 50
// non-pending, newest decision first, plus "active": every approved
// request whose access has not ended (valid_before in the future), the one
// that ends first at the top. "recent" is capped at 50 and follows the since
// and until days, so an approved request that is still in use can drop out of
// it; "active" is neither capped nor filtered, so the Inbox counts and lists
// the access in use from it. The same viewers see it as see pending and
// recent.
//
// The optional since and until query parameters narrow the list to the
// requests created on those days, whatever their state: whole days (YYYY-MM-DD) in the server's
// UTC, the until day included. A malformed value is refused with 400
// bad_date.
func (s *Server) handleInbox(w http.ResponseWriter, r *http.Request) {
	viewer, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	since, until, ok := inboxDateRange(w, r)
	if !ok {
		return
	}

	s.mu.Lock()
	type entry struct {
		rec   *request
		state requestState
	}
	var pending []entry
	var nonPending []entry
	var active []entry
	// ?agent=NAME and ?inst=INCARNATION narrow the lists to one agent and
	// to one incarnation of it (a name can be used again).
	agentF, instF := r.URL.Query().Get("agent"), r.URL.Query().Get("inst")
	seeAll := s.canManageEnrollmentsLocked(viewer)
	for _, rec := range s.requests {
		// A member sees only the requests they may decide or did decide.
		if !seeAll && !s.requestVisibleToMemberLocked(rec, viewer) {
			continue
		}
		if agentF != "" && rec.agentName != agentF {
			continue
		}
		if instF != "" && rec.agentInst != instF {
			continue
		}
		e := entry{rec: rec, state: s.wireState(rec)}
		if e.state == stateApproved && !rec.validBefore.IsZero() && s.Now().Before(rec.validBefore) {
			active = append(active, e)
		}
		if e.state == statePending {
			pending = append(pending, e)
			continue
		}
		if !createdInRange(requestTimeOf(rec), since, until) {
			continue
		}
		nonPending = append(nonPending, e)
	}
	// The order must be total: the entries are collected from a map,
	// so a comparison that stops at the timestamp would leave the order to
	// the map iteration, which changes on every call. The request ID is
	// the tie-break.
	sort.Slice(pending, func(i, j int) bool {
		ci, cj := createdAtOf(pending[i].rec), createdAtOf(pending[j].rec)
		if ci != cj {
			return ci > cj
		}
		return requestIDOf(pending[i].rec) < requestIDOf(pending[j].rec)
	})
	sort.Slice(nonPending, func(i, j int) bool {
		di, dj := decidedAtOf(nonPending[i].rec), decidedAtOf(nonPending[j].rec)
		if di != dj {
			return di > dj
		}
		ci, cj := createdAtOf(nonPending[i].rec), createdAtOf(nonPending[j].rec)
		if ci != cj {
			return ci > cj
		}
		return requestIDOf(nonPending[i].rec) < requestIDOf(nonPending[j].rec)
	})
	// The access that ends first is first; the request ID breaks a tie.
	sort.Slice(active, func(i, j int) bool {
		vi, vj := active[i].rec.validBefore, active[j].rec.validBefore
		if !vi.Equal(vj) {
			return vi.Before(vj)
		}
		return requestIDOf(active[i].rec) < requestIDOf(active[j].rec)
	})
	pendingSum := make([]requestSummary, 0, len(pending))
	for _, e := range pending {
		pendingSum = append(pendingSum, s.summary(e.rec, viewer))
	}
	recent := make([]requestSummary, 0, len(nonPending))
	for i, e := range nonPending {
		if i >= 50 {
			break
		}
		recent = append(recent, s.summary(e.rec, viewer))
	}
	activeSum := make([]requestSummary, 0, len(active))
	for _, e := range active {
		activeSum = append(activeSum, s.summary(e.rec, viewer))
	}
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{"pending": pendingSum, "recent": recent, "active": activeSum})
}

// inboxDateRange parses the optional since and until query parameters of
// GET /api/inbox: whole days (YYYY-MM-DD) in the server's UTC, the until
// day included. A malformed value is answered with 400 bad_date.
func inboxDateRange(w http.ResponseWriter, r *http.Request) (time.Time, time.Time, bool) {
	var since, until time.Time
	q := r.URL.Query()
	if v := q.Get("since"); v != "" {
		t, err := time.Parse("2006-01-02", v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_date")
			return since, until, false
		}
		since = t.UTC()
	}
	if v := q.Get("until"); v != "" {
		t, err := time.Parse("2006-01-02", v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_date")
			return since, until, false
		}
		// The last moment of the day, so the whole day is included.
		until = t.UTC().Add(24*time.Hour - time.Nanosecond)
	}
	return since, until, true
}

// requestTimeOf is the time the date presets and ranges of the history
// filter on: when the request was created, the same for every state. A
// cancelled or expired request carries no decision time, so filtering on
// that dropped it from every preset. A legacy record has no readable
// creation time and falls back to its decision time.
func requestTimeOf(rec *request) int64 {
	if c := createdAtOf(rec); c != 0 {
		return c
	}
	return decidedAtOf(rec)
}

// createdInRange reports whether the unix time falls in the range. A zero
// since or until means "no bound on that side"; a zero time belongs to no
// day, so it is left out of every bounded range.
func createdInRange(decidedAt int64, since, until time.Time) bool {
	if since.IsZero() && until.IsZero() {
		return true
	}
	if decidedAt == 0 {
		return false
	}
	t := time.Unix(decidedAt, 0).UTC()
	if !since.IsZero() && t.Before(since) {
		return false
	}
	if !until.IsZero() && t.After(until) {
		return false
	}
	return true
}

// requestIDOf returns the ID of the request as the inbox summary shows it:
// the K8s grant's ID for a K8s request, the ID of the stored grant document
// for a legacy record, the SSH grant's ID otherwise. It is the
// tie-break of the inbox lists. A legacy record whose stored
// document carries no ID falls back to the document itself, so the
// tie-break is never empty and the order stays total.
func requestIDOf(rec *request) string {
	if rec.awsGrant != nil {
		return rec.awsGrant.ID
	}
	if rec.k8sGrant != nil {
		return rec.k8sGrant.ID
	}
	if rec.legacy() {
		var hdr struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(rec.grantJSON, &hdr)
		if hdr.ID != "" {
			return hdr.ID
		}
		return string(rec.grantJSON)
	}
	return rec.grant.ID
}

// createdAtOf returns the creation time of the request's grant, using the
// K8s grant when the request is a K8s one (its rec.grant is a zero value);
// legacy records have no readable grant and sort as oldest.
func createdAtOf(rec *request) int64 {
	if rec.awsGrant != nil {
		return rec.awsGrant.Created
	}
	if rec.k8sGrant != nil {
		return rec.k8sGrant.Created
	}
	if rec.legacy() {
		return 0
	}
	return rec.grant.Created
}

func decidedAtOf(rec *request) int64 {
	if rec.decidedAt != nil {
		return *rec.decidedAt
	}
	return 0
}

// Passkeys endpoints.

type passkeySummary struct {
	Name         string `json:"name"`
	CredentialID string `json:"credential_id"`
	Alg          int    `json:"alg"`
	CreatedAt    int64  `json:"created_at"`
	LastUsedAt   int64  `json:"last_used_at"`
	// Fingerprint is the SHA-256 fingerprint of the public key (see
	// passkey.Fingerprint): the person compares it with the one that the
	// operator of a cluster logs for them.
	Fingerprint string `json:"fingerprint"`
}

// Get /api/passkeys (session auth). Only the caller's own passkeys are
// returned: passkeys are scoped to the person who owns them.
func (s *Server) handleGetPasskeys(w http.ResponseWriter, r *http.Request) {
	_, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	person := s.sessionPerson(r)

	s.mu.Lock()
	out := make([]passkeySummary, 0, len(s.passkeys))
	for _, pk := range s.passkeys {
		if personOfPasskey(s.cfg, pk) != person {
			continue
		}
		// A stored key that cannot be read has no fingerprint; the page
		// shows it without one.
		fp, _ := passkey.Fingerprint(pk.PublicKeySPKI)
		out = append(out, passkeySummary{
			Name:         pk.Name,
			CredentialID: pk.CredentialID,
			Alg:          pk.Alg,
			CreatedAt:    pk.CreatedAt,
			LastUsedAt:   pk.LastUsedAt,
			Fingerprint:  fp,
		})
	}
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, out)
}

type passkeyAddBody struct {
	Name string `json:"name"`
	passkey.Registration
}

// recentSigninLocked reports whether the request's session is a passkey
// sign-in within the re-authentication window. Caller holds s.mu.
func (s *Server) recentSigninLocked(r *http.Request) bool {
	se, ok := s.sessions[s.sessionKey(s.sessionToken(r))]
	return ok && se.via != oidcSessionVia && !s.Now().After(se.signedInAt.Add(passkeyReauthWindow))
}

// requireRecentSignin rejects requests older than the re-auth window
// (checked after the session and X-Aja checks, before anything else).
//
// An OIDC session is never a recent passkey sign-in: it carries no
// passkey signature, so it never opens the re-authentication window. The
// only thing an OIDC session may do without a passkey is register the
// person's own first passkey (see passkeyAddAllowedLocked).
func (s *Server) requireRecentSignin(w http.ResponseWriter, r *http.Request) bool {
	s.mu.Lock()
	recent := s.recentSigninLocked(r)
	s.mu.Unlock()
	if !recent {
		writeError(w, http.StatusForbidden, "reauth_required")
		return false
	}
	return true
}

// requirePasskeyAddAllowed checks the re-authentication rule of
// POST /api/passkeys. A passkey session needs a sign-in within the
// re-auth window. An OIDC session for a person who owns no passkey at all
// may register their first one within 10 minutes of the OIDC sign-in;
// every other case keeps the unchanged rule.
//
// The decision is taken again under the lock that stores the passkey
// (handleAddPasskey), so two concurrent calls cannot both take the first
// passkey of a person who owns none.
func (s *Server) requirePasskeyAddAllowed(w http.ResponseWriter, r *http.Request, person string) bool {
	token := s.sessionToken(r)
	s.mu.Lock()
	allowed := s.passkeyAddAllowedLocked(token, person)
	s.mu.Unlock()
	if !allowed {
		writeError(w, http.StatusForbidden, "reauth_required")
		return false
	}
	return true
}

// passkeyAddAllowedLocked reports whether the session of the given token
// may register a passkey for the person: an OIDC session for a person who
// owns no passkey at all may register their first one within 10 minutes of
// the OIDC sign-in; every other case keeps the unchanged rule (a
// sign-in within the five-minute re-authentication window).
//
// An OIDC session never falls through to the five-minute rule: it is not a
// passkey sign-in, so it never opens the re-authentication window. A
// person who already owns a passkey has one: the OIDC session adds nothing
// and is refused.
//
// A name that carries authority in the policy never gets its first passkey
// through an OIDC session: whoever holds the linked IdP account
// would become that person's approver signature. Such a person uses an
// owner's invite instead. The bootstrap person is excepted while the policy
// has no roles block: they are the installation's owner then
// and the only person who may create an invite, so the rule
// must not lock them out of their own installation.
// Caller holds s.mu.
func (s *Server) passkeyAddAllowedLocked(token, person string) bool {
	se, ok := s.sessions[s.sessionKey(token)]
	if !ok {
		return false
	}
	if se.via == oidcSessionVia {
		own := 0
		for _, pk := range s.passkeys {
			if personOfPasskey(s.cfg, pk) == person {
				own++
			}
		}
		if own != 0 {
			return false
		}
		// A person an owner re-keyed gets a passkey only through the invite.
		if _, waiting := s.rekey[person]; waiting {
			return false
		}
		// The first passkey makes a person: not under a retired name.
		if s.retiredNameLocked(person) {
			return false
		}
		// While the installation has no passkey at all, setup is still
		// open: only the bootstrap person may register the first one, so a
		// linked OIDC user cannot close the setup before them.
		if len(s.passkeys) == 0 && !strings.EqualFold(person, s.cfg.BootstrapPerson) {
			return false
		}
		if s.carriesAuthorityLocked(person) && !s.bootstrapOwnerLocked(person) {
			return false
		}
		return !s.Now().After(se.signedInAt.Add(oidcFirstPasskeyWindow))
	}
	return !s.Now().After(se.signedInAt.Add(passkeyReauthWindow))
}

// Get /api/passkeys/add-allowed (session auth): whether POST /api/passkeys
// would pass its re-authentication rule now (200 {"allowed":true}, else 403
// reauth_required). The page asks before it runs the browser ceremony, so a
// refused add does not leave an orphan passkey on the person's device.
func (s *Server) handlePasskeyAddAllowed(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	if !s.requirePasskeyAddAllowed(w, r, person) {
		return
	}
	s.mu.Lock()
	for _, a := range s.passkeyAdds {
		if a.person == person {
			s.mu.Unlock()
			writeError(w, http.StatusConflict, "addition_pending")
			return
		}
	}
	cooling := s.additionCooldown[person] > s.Now().Unix()
	s.mu.Unlock()
	if cooling {
		writeError(w, http.StatusConflict, "addition_cooldown")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"allowed": true})
}

// Post /api/passkeys (session auth + X-Aja): register another passkey with
// the same validation as /api/register.
func (s *Server) handleAddPasskey(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	if !s.requirePasskeyAddAllowed(w, r, person) {
		return
	}

	var pb passkeyAddBody
	if !readJSONBody(w, r, &pb) {
		return
	}

	if err := validatePasskeyName(pb.Name); err != nil {
		writeError(w, http.StatusBadRequest, "bad_name")
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.sessionValidLocked(r, person) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	// The decision is taken again here, under the same lock that stores
	// the passkey: the OIDC window opens one passkey for a person who
	// owns none, so two concurrent calls must not both take it.
	if !s.passkeyAddAllowedLocked(s.sessionToken(r), person) {
		writeError(w, http.StatusForbidden, "reauth_required")
		return
	}

	// The registration must prove the authenticator holds the key; the id
	// and key come from its attestation, never from a separate field.
	cred, status, code := s.verifyRegistrationLocked(&pb.Registration, regScopeAdd(s.sessionKey(s.sessionToken(r)), person))
	if cred == nil {
		writeError(w, status, code)
		return
	}

	for i := range s.passkeys {
		if s.passkeys[i].CredentialID == cred.CredentialID {
			writeError(w, http.StatusConflict, "duplicate_credential")
			return
		}
		if passkeyNameTaken(s.passkeys[i], person, pb.Name) {
			writeError(w, http.StatusConflict, "duplicate_name")
			return
		}
	}
	for _, a := range s.passkeyAdds {
		if a.cred.CredentialID == cred.CredentialID {
			writeError(w, http.StatusConflict, "duplicate_credential")
			return
		}
	}

	// One addition at a time per person: a pile of them is refused. (The
	// page asks add-allowed first, which says so before the ceremony.)
	for _, a := range s.passkeyAdds {
		if a.person == person {
			writeError(w, http.StatusConflict, "addition_pending")
			return
		}
	}
	if until := s.additionCooldown[person]; until > s.Now().Unix() {
		writeError(w, http.StatusConflict, "addition_cooldown")
		return
	}

	// A person who already has a passkey does not get another at once: the
	// new one waits for an owner other than the person, or for 24 hours when
	// the person is the only owner. The first passkey (an invite, or the
	// first OIDC one) is stored as before.
	if len(s.ownCredentialsLocked(person)) > 0 {
		a := &passkeyAddition{
			id: randomHex(16), person: person, name: pb.Name, ip: s.clientIP(r), requested: s.Now().Unix(),
			cred: passkey.Passkey{
				Person: person, Name: pb.Name, CredentialID: cred.CredentialID,
				PublicKeySPKI: cred.PublicKeySPKI, Alg: cred.Alg, SignCount: cred.SignCount,
			},
		}
		s.passkeyAdds[a.id] = a
		who := s.callerOf(r)
		_ = s.audit.Append(AuditEvent{
			Event: "passkey_addition_requested", ID: cred.CredentialID, Person: strPtr(person), CredentialName: strPtr(pb.Name),
			IP: who.ipPtr(), Peer: who.peerPtr(), Client: who.Client,
		})
		solo := s.enrollmentOwnerLocked(person) && !s.otherOwnerExistsLocked(person)
		out := map[string]any{"state": "pending", "id": a.id, "needs": "owner"}
		if solo {
			out["needs"] = "24_hours"
			out["apply_at"] = a.requested + int64(passkeyAddAutoAfter/time.Second)
		}
		// The push takes s.mu itself: it runs once this handler lets go.
		go s.notifyPerson("passkey_requested", person, "aja: passkey addition requested", fmt.Sprintf("A new passkey %q was requested for %s (from %s). It is not in force until approved.", pb.Name, person, a.ip))
		writeJSON(w, http.StatusOK, out)
		return
	}

	newPk := make(passkey.PasskeyFile, 0, len(s.passkeys)+1)
	newPk = append(newPk, s.passkeys...)
	newPk = append(newPk, passkey.Passkey{
		Person:        person, // the new passkey belongs to the caller's person
		Name:          pb.Name,
		CredentialID:  cred.CredentialID,
		PublicKeySPKI: cred.PublicKeySPKI,
		Alg:           cred.Alg,
		CreatedAt:     s.Now().Unix(),
		SignCount:     cred.SignCount,
	})
	if err := s.writePasskeysLocked(newPk); err != nil {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}

	// Audit the added passkey (security event; never carries tokens,
	// nonces or assertions).
	_ = s.audit.Append(AuditEvent{
		Event:          "passkey_added",
		ID:             cred.CredentialID,
		Person:         strPtr(person),
		CredentialName: strPtr(pb.Name),
	})

	writeJSON(w, http.StatusOK, map[string]string{"state": "registered"})
}

// validatePasskeyName checks a passkey name: 1–64 characters after
// trimming spaces, no control characters.
func validatePasskeyName(name string) error {
	trimmed := strings.TrimSpace(name)
	if len(trimmed) == 0 || len(trimmed) > 64 {
		return errors.New("bad name length")
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return errors.New("control character")
		}
	}
	return nil
}

// Delete /api/passkeys/{credential_id} (session auth + X-Aja). Refuses to
// remove the last passkey (409 last_passkey); removing a passkey ends every
// session tied to it.
func (s *Server) handleDeletePasskey(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	if !s.requireRecentSignin(w, r) {
		return
	}
	credID := r.PathValue("credential_id")

	s.mu.Lock()
	if !s.sessionValidLocked(r, person) {
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if !s.recentSigninLocked(r) {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "reauth_required")
		return
	}
	var target *passkey.Passkey
	var kept passkey.PasskeyFile
	ownRemaining := 0
	for i, pk := range s.passkeys {
		if pk.CredentialID == credID {
			if personOfPasskey(s.cfg, pk) != person {
				// A passkey that belongs to another person is treated
				// exactly like an unknown one.
				s.mu.Unlock()
				writeError(w, http.StatusNotFound, "not_found")
				return
			}
			target = &s.passkeys[i]
			continue
		}
		if personOfPasskey(s.cfg, pk) == person {
			ownRemaining++
		}
		kept = append(kept, pk)
	}
	if target == nil {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if ownRemaining == 0 {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "last_passkey")
		return
	}
	if err := s.writePasskeysLocked(kept); err != nil {
		s.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	// Removing any passkey of a person ends every session of that person
	// (this one too: the page signs in again), and drops their pending
	// additions.
	s.endSessionsOfLocked(person)
	s.cancelPasskeyAdditionsOfLocked(person, "a passkey was removed")
	// Audit the removed passkey (security event; never carries tokens,
	// nonces or assertions).
	_ = s.audit.Append(AuditEvent{
		Event:          "passkey_removed",
		ID:             credID,
		Person:         strPtr(person),
		CredentialName: strPtr(target.Name),
	})
	removedName := target.Name
	s.mu.Unlock()

	s.notifyPerson("passkey_removed", person, "aja: passkey removed", fmt.Sprintf("%s removed the passkey %q (from %s)", person, removedName, s.clientIP(r)))
	writeJSON(w, http.StatusOK, map[string]string{"state": "removed"})
}

// sessionName returns the name of the caller's valid session ("" if none).
func (s *Server) sessionName(r *http.Request) string {
	token := s.sessionToken(r)
	if token == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(token))
	key := hex.EncodeToString(sum[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	se, ok := s.sessions[key]
	if !ok || !s.sessionLiveLocked(se) {
		return ""
	}
	return se.name
}
