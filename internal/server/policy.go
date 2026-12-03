// Policy integration: loading and versioning the
// policy, evaluating requests at submission, policy proposals with the same
// passkey verification as requests, atomic application with history, and the
// people/invite/catalog/me endpoints.

package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/passkey"
	"github.com/ajahq/aja/internal/policy"
)

// badNameMessage is the standard bad_name message the page shows for invite
// names (and is asserted by the tests).
const badNameMessage = "Use 1-32 lowercase letters, digits or '-', starting with a letter (for example: sam or sam-ops)."

// policyVersion is the policy proposal format version.
const policyVersion = "aja-poc/policy/2"

// policyProposalTTL is the approval window for a policy proposal (3.3:
// created + 1h).
const policyProposalTTL = 1 * time.Hour

// inviteTTL is how long an invite link stays valid when the inviter does
// not choose (3.4: 24 h).
const inviteTTL = 24 * time.Hour

// inviteTTLChoices are the lifetimes an inviter may choose, in hours: 1
// hour, 24 hours (the default), 3 days and 7 days.
var inviteTTLChoices = []int{1, 24, 72, 168}

// inviteMaxHours is the longest invite the server allows
// (invites.max_ttl_hours, default 168).
func (s *Server) inviteMaxHours() int {
	if h := s.cfg.Invites.MaxTTLHours; h > 0 {
		return h
	}
	return config.DefaultInviteMaxTTLHours
}

// inviteTTLFor checks a chosen lifetime (0 = not given = 24 hours, or the
// longest allowed choice when the configured cap is below 24 hours) against
// the allowed choices and the cap.
func (s *Server) inviteTTLFor(hours int) (time.Duration, bool) {
	if hours == 0 {
		hours = int(inviteTTL / time.Hour)
		for i := len(inviteTTLChoices) - 1; i >= 0 && hours > s.inviteMaxHours(); i-- {
			if inviteTTLChoices[i] < hours {
				hours = inviteTTLChoices[i]
			}
		}
	}
	for _, c := range inviteTTLChoices {
		if c == hours {
			return time.Duration(hours) * time.Hour, hours <= s.inviteMaxHours()
		}
	}
	return 0, false
}

// policyHistoryFile is the name of the metadata file inside
// policy_history_dir (it never matches NNNNNN.aja).
const policyHistoryFile = "history.json"

// ---------------------------------------------------------------------------
// Types.

// PolicyProposal is the document a policy approver signs. It is marshalled
// once and its SHA-256 digest is used as the WebAuthn challenge.
type PolicyProposal struct {
	Version string `json:"version"` // "aja-poc/policy/2"
	ID      string `json:"id"`      // "pol_" + 26 lowercase base32
	// TextName is the text the proposal changes: "people", "targets" or
	// "rules". The digest the passkey signs covers it, with the proposed
	// text and the model version.
	TextName    string `json:"text_name"`
	BaseVersion int    `json:"base_version"` // the model version the text was checked against
	BaseSHA256  string `json:"base_sha256"`  // hex of the current text of TextName
	TextSHA256  string `json:"text_sha256"`  // hex of the proposed canonical text
	Text        string `json:"text"`         // canonical (Format) text
	ProposedBy  string `json:"proposed_by"`  // person
	Summary     string `json:"summary"`      // one line from the proposer, ≤ 200 chars
	Created     int64  `json:"created_at"`
	Expires     int64  `json:"approval_expires_at"` // created + 1h
}

// proposalApproval is one recorded approval of a proposal.
type proposalApproval struct {
	Person  string `json:"person"`
	Passkey string `json:"passkey"`
	At      int64  `json:"at"`
}

// proposalState is the state of a policy proposal.
type proposalState string

const (
	proposalPending     proposalState = "pending"
	proposalDenied      proposalState = "denied"
	proposalExpired     proposalState = "expired"
	proposalSuperseded  proposalState = "superseded"
	proposalApplyFailed proposalState = "apply_failed"
	proposalApplied     proposalState = "applied"
)

// proposalKeepEnded is how long a proposal that left pending stays in memory
// (so a signer's page can still ask what became of it), and
// proposalKeepEndedMax caps how many ended records are kept.
const (
	proposalKeepEnded    = 24 * time.Hour
	proposalKeepEndedMax = 200
)

// proposalStateNow is the one place that decides the state of a stored
// proposal: the stored state if it has left pending, else expired once past
// its approval window, superseded once the policy in force is no longer its
// base version, else pending. Caller holds s.mu.
func (s *Server) proposalStateNow(rec *policyProposalRecord) proposalState {
	if rec.State != "" && rec.State != proposalPending {
		return rec.State
	}
	if s.Now().After(time.Unix(rec.Proposal.Expires, 0)) {
		return proposalExpired
	}
	if rec.Proposal.BaseVersion != s.ps.version {
		return proposalSuperseded
	}
	return proposalPending
}

// proposalStateOrApplied is the state of a record that is no longer stored
// under its id: the state it left with (applied when an apply removed it).
func (s *Server) proposalStateOrApplied(rec *policyProposalRecord) proposalState {
	if rec.State == "" || rec.State == proposalPending {
		return proposalApplied
	}
	return rec.State
}

// settleProposal stores the state proposalStateNow derives, and returns it.
// Caller holds s.mu.
func (s *Server) settleProposal(rec *policyProposalRecord) proposalState {
	st := s.proposalStateNow(rec)
	if st != proposalPending {
		s.endProposal(rec, st)
	}
	return st
}

// endProposal moves a pending proposal to a terminal state; a proposal that
// has already left pending keeps its state. Caller holds s.mu.
func (s *Server) endProposal(rec *policyProposalRecord, st proposalState) {
	if rec.State != "" && rec.State != proposalPending {
		return
	}
	rec.State = st
	rec.EndedAt = s.Now().Unix()
}

// pruneProposalsLocked drops ended proposals older than proposalKeepEnded
// and, beyond proposalKeepEndedMax, the oldest ended ones. Caller holds s.mu.
func (s *Server) pruneProposalsLocked() {
	type ended struct {
		id string
		at int64
	}
	var list []ended
	now := s.Now().Unix()
	for id, rec := range s.proposals {
		st := s.settleProposal(rec)
		if st == proposalPending {
			continue
		}
		if now-rec.EndedAt > int64(proposalKeepEnded/time.Second) {
			delete(s.proposals, id)
			continue
		}
		list = append(list, ended{id, rec.EndedAt})
	}
	if len(list) <= proposalKeepEndedMax {
		return
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].at != list[j].at {
			return list[i].at < list[j].at
		}
		return list[i].id < list[j].id
	})
	for _, e := range list[:len(list)-proposalKeepEndedMax] {
		delete(s.proposals, e.id)
	}
}

// policyProposalRecord is one stored proposal with its approvals.
type policyProposalRecord struct {
	Proposal  PolicyProposal     `json:"proposal"`
	Bytes     []byte             `json:"bytes"`
	Digest    []byte             `json:"digest"`
	Approvals []proposalApproval `json:"approvals"`
	// State is the stored state of the proposal; "" is pending. A pending
	// proposal past its expiry or its base version is reported by
	// proposalStateNow as expired or superseded; the stored state catches up
	// the next time a handler or an apply touches the record. An applied
	// proposal is removed from the map (the history holds it).
	State proposalState `json:"state,omitempty"`
	// EndedAt is when the proposal left pending (unix seconds); it dates
	// the pruning of ended records.
	EndedAt int64 `json:"ended_at,omitempty"`
	// DeniedBy is the person who denied the proposal; empty if nobody did.
	DeniedBy string `json:"denied_by,omitempty"`
	// Model is the compiled proposed policy, kept so that the approval
	// rules can compare it with the policy in force without compiling the
	// text again.
	Model *policy.Policy `json:"model,omitempty"`
	// Draft is the whole model the proposal makes: the three texts, the
	// proposed one in place of the one in force, compiled together. The
	// "makes access easier" check compares it with the model in force.
	Draft *policy.Model `json:"-"`
}

// textName is the text the proposal changes ("rules" when none is named).
func (r *policyProposalRecord) textName() string {
	if r.Proposal.TextName == "" {
		return policy.TextRules
	}
	return r.Proposal.TextName
}

// policyHistoryEntry is one applied policy version (kept in
// policy_history_dir/history.json).
type policyHistoryEntry struct {
	Version    int      `json:"version"`
	AppliedAt  int64    `json:"applied_at"`
	AppliedBy  []string `json:"applied_by"`
	ProposalID string   `json:"proposal_id"`
	Summary    string   `json:"summary"`
	// Text is the text this version changed ("rules" when empty: the
	// versions of 0.3 changed the one policy text).
	Text  string         `json:"text,omitempty"`
	Model *policy.Policy `json:"model,omitempty"`
	// OwnerSigned: an owner signed this version (or it is the bootstrap
	// proposal), so it moved the owner baseline. It is written before memory
	// changes, so a start that finds the state file behind still knows.
	OwnerSigned bool `json:"owner_signed,omitempty"`
}

// policyState is the in-memory policy state.
type policyState struct {
	version int
	text    string
	canon   string // canonical form (Format) of the current policy; diffs are computed against it, not the raw file text
	sha256  string // hex of the text
	model   *policy.Policy
	// texts are the three texts in force (the Rules text is text above, as
	// the file holds it); people and targets are the compiled People and
	// Targets texts, ceil the ceilings the Targets text gives.
	texts     policy.ModelTexts
	people    *policy.PeopleDoc
	targets   *policy.TargetsDoc
	ceil      policy.Ceilings
	appliedAt int64
	// recovered: loadPolicy appended a "recovered after restart" history
	// entry; New audits it, since no policy_applied event was
	// written for that version.
	recovered bool
	appliedBy []string // "" when the policy was loaded at startup
	history   []policyHistoryEntry
}

// inviteEntry is one outstanding invite (one-time, 24 h). The key of
// s.invites is the token.
type inviteEntry struct {
	person    string
	createdBy string
	created   int64
	expires   int64
}

// pendingInviteSummary is one entry of GET /api/invites.
type pendingInviteSummary struct {
	Name    string `json:"name"`
	Created int64  `json:"created_at"`
	Expires int64  `json:"expires_at"`
}

// proposalSummary is one entry of GET /api/policy/proposals.
type proposalSummary struct {
	ID                string   `json:"id"`
	TextName          string   `json:"text_name"`
	BaseVersion       int      `json:"base_version"`
	ProposedBy        string   `json:"proposed_by"`
	Summary           string   `json:"summary"`
	CreatedAt         int64    `json:"created_at"`
	ApprovalExpiresAt int64    `json:"approval_expires_at"`
	Approvals         []string `json:"approvals"` // person, in order
	Need              int      `json:"need"`
	CanApprove        bool     `json:"can_approve"`
	AlreadyApproved   bool     `json:"already_approved"`
	Diff              []diffOp `json:"diff"`
	// Meaning says what the patterns and the labels of the rules of the
	// proposal cover now, and what will make them cover more later.
	Meaning []string `json:"meaning"`
	// OwnerNeeded says that the proposal needs the signature of an owner;
	// Widenings say why, one sentence each, in plain words.
	OwnerNeeded bool     `json:"owner_needed"`
	Widenings   []string `json:"widenings"`
	// Reason says why the proposal is still pending, when there is
	// something to say ("owner_approval_required": it waits for the
	// signature of an owner).
	Reason string `json:"reason,omitempty"`
}

// diffOp is one line of the deterministic LCS line diff.
type diffOp struct {
	Op   string `json:"op"`   // "=", "+", "-"
	Text string `json:"text"` // the line content
}

// personInList reports whether person is one of the names.
func personInList(person string, names []string) bool {
	for _, n := range names {
		if n == person {
			return true
		}
	}
	return false
}

// policyCheckError is one entry of the check response error list.
type policyCheckError struct {
	// Text names the text the error is in ("people", "targets" or "rules").
	Text    string `json:"text,omitempty"`
	Line    int    `json:"line"`
	Col     int    `json:"col"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ---------------------------------------------------------------------------
// Helpers.

// policyCode extracts the error code from a policy evaluation error
// ("bad_request" for anything else).
func policyCode(err error) string {
	var e *policy.EvaluationError
	if ok := asError(err, &e); ok {
		return e.Code
	}
	return "bad_request"
}

// ---------------------------------------------------------------------------
// Evaluation at submission.

// requirementSummary is one requirement as shown to approvers.
type requirementSummary struct {
	Rule      string   `json:"rule"`
	Approvers []string `json:"approvers"`
	Approvals int      `json:"approvals"`
	Have      int      `json:"have"`
}

// requestApproval is one recorded approval of a request.
type requestApproval struct {
	Person  string `json:"person"`
	Passkey string `json:"passkey"`
	At      int64  `json:"at"`
	// ViaCharter is the ID of the charter whose supervisor granted this
	// approval through the charter path; empty otherwise.
	ViaCharter string `json:"via_charter,omitempty"`
	// AgentInst identifies the agent instance of an "agent:<name>" approval
	// (see agentApprovalInstLocked); empty for a person's approval and for
	// approvals stored before the field existed.
	AgentInst string `json:"agent_inst,omitempty"`
}

// requirementsFor returns the requirements (with have/need) for a request,
// read only from the requirements stored at submission (
// the request carries the policy_version and requirements it was evaluated
// under; they are never recomputed from the current policy, so a rule that
// no longer exists can silently neither be dropped nor satisfied).
// Team membership is still read from the current policy. A supervisor's
// charter approval (via_charter) counts for every requirement whose rule is
// in that charter, even if the supervisor is not in the rule's approver
// teams.
func (s *Server) requirementsFor(rec *request) []requirementSummary {
	out := make([]requirementSummary, 0, len(rec.requirements))
	for _, req := range rec.requirements {
		out = append(out, requirementSummary{
			Rule:      req.Rule,
			Approvers: req.Approvers,
			Approvals: req.Approvals,
		})
	}
	// Fill have: the number of distinct recorded approvers who are members
	// of at least one approver team of the requirement, plus the distinct
	// supervisors whose charter approval (via_charter) covers the rule.
	for i := range out {
		seen := map[string]bool{}
		n := 0
		for _, a := range rec.approvals {
			if !s.approvalCountsLocked(a) {
				// The approver has no authority any more (the agent is
				// suspended or gone): the approval does not count.
				continue
			}
			counted := false
			if a.Person != "" && s.personInGroups(a.Person, out[i].Approvers) {
				counted = true
			}
			if a.ViaCharter != "" && s.charterCoversRule(a.ViaCharter, out[i].Rule) {
				counted = true
			}
			if !seen[a.Person] && counted {
				n++
				seen[a.Person] = true
			}
		}
		out[i].Have = n
	}
	return out
}

// approvalCountsLocked reports whether an approval recorded by this person
// still counts towards a requirement: an approval recorded by an
// agent that is now suspended or no longer exists does not count — that
// agent has no authority any more. A person's approval is unaffected.
//
// An agent approval also has to come from the agent that is there now: it
// counts only when its instance matches the current agent of that name, so a
// removed agent's approval never counts for a new agent enrolled under the
// same name. An approval stored without an instance (before the field
// existed) counts for a config agent, and for an enrolled agent only when the
// agent was enrolled no later than the approval: a replacement enrolled after
// the approval cannot have made it. Caller holds s.mu.
func (s *Server) approvalCountsLocked(a requestApproval) bool {
	person := a.Person
	name, ok := strings.CutPrefix(person, "agent:")
	if !ok {
		return true
	}
	if name == "" {
		return false
	}
	if isWorkerName(name) {
		// A worker decides through its supervisor's charter; the charter
		// check decides whether the approval counts.
		return true
	}
	if !s.agentActiveLocked(name) {
		return false
	}
	if a.AgentInst != "" {
		return a.AgentInst == s.agentApprovalInstLocked(name)
	}
	if ea, ok := s.enrolledAgents[name]; ok {
		return ea.ApprovedAt <= a.At
	}
	return true
}

// charterCoversRule reports whether the stored charter with the given ID is
// still valid (state active and not expired) and has the named rule in its
// rules. A charter that is expired-but-unswept or revoked does not count, so
// its approval cannot complete a requirement. The caller holds s.mu.
func (s *Server) charterCoversRule(charterID, rule string) bool {
	ch, ok := s.charters[charterID]
	if !ok || !s.charterLive(ch, s.Now().Unix()) {
		return false
	}
	for _, r := range ch.Rules {
		if r == rule {
			return true
		}
	}
	return false
}

// memberSet returns the set of members of the named group: its people
// plus "agent:<name>" for each of its agents (an
// agent counts as one distinct approver named agent:<name>).
func (s *Server) memberSet(group string) map[string]bool {
	out := map[string]bool{}
	// A role entry of an approvers list (role:owner, role:admin) stands for
	// the people who hold the role in the People text in force.
	if role, ok := policy.ApproverRole(group); ok {
		set, _ := policy.ApproverSet(s.ps.model, []string{group})
		_ = role
		for m := range set {
			out[m] = true
		}
		return out
	}
	for _, g := range s.ps.model.Groups {
		if g.Name == group {
			for _, m := range g.Members {
				out[m] = true
			}
			for _, a := range g.Agents {
				out["agent:"+a] = true
			}
		}
	}
	return out
}

// personInGroups reports whether person is a member of at least one of the
// given groups.
func (s *Server) personInGroups(person string, groups []string) bool {
	for _, g := range groups {
		if s.memberSet(g)[person] {
			return true
		}
	}
	return false
}

// requirementGroupNames returns the approver teams of the request's
// requirements (deduplicated, in rule order), read only from the requirements
// stored at submission (never recomputed from the current
// policy).
func (s *Server) requirementGroupNames(rec *request) []string {
	seen := map[string]bool{}
	var out []string
	for _, req := range rec.requirements {
		for _, g := range req.Approvers {
			if !seen[g] {
				seen[g] = true
				out = append(out, g)
			}
		}
	}
	return out
}

// eligibleApprover reports whether person may approve or deny the request,
// from the policy the request was evaluated under (3.2: member of an
// approver team of at least one requirement). Fails closed: it is false when
// the request was evaluated under a policy version that is no longer current
// or when no requirements were stored on the request.
func (s *Server) eligibleApprover(rec *request, person string) bool {
	if rec.policyVersion != s.ps.version || len(rec.requirements) == 0 {
		return false
	}
	return s.personInGroups(person, s.requirementGroupNames(rec))
}

// eligibleApproverPersonsLocked returns the people (passkey persons or team
// members) for whom eligibleApprover(rec, person) is true. Agents are
// not people and are not included. Caller holds s.mu.
func (s *Server) eligibleApproverPersonsLocked(rec *request) []string {
	var out []string
	for _, p := range s.people() {
		if s.eligibleApprover(rec, p.Person) {
			out = append(out, p.Person)
		}
	}
	return out
}

// allRequirementsSatisfied reports whether every requirement of the request
// has its required number of distinct eligible approvals, counting supervisor
// charter approvals (via_charter) for the rules in their charter.
// Fails closed: it is false when no requirements were
// stored on the request or when the request's policy version is no longer
// current.
func (s *Server) allRequirementsSatisfied(rec *request) bool {
	if rec.policyVersion != s.ps.version || len(rec.requirements) == 0 {
		return false
	}
	for _, req := range s.requirementsFor(rec) {
		if req.Have < req.Approvals {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// People: a person exists if they have a passkey or appear in a team.

// peopleSummary is one entry of GET /api/people.
type peopleSummary struct {
	Person     string   `json:"person"`
	Teams      []string `json:"teams"`
	Passkeys   int      `json:"passkeys"`
	LastUsedAt int64    `json:"last_used_at"`
	// Role is "owner", "admin" or "member" under the policy in force.
	Role string `json:"role"`
	// PauseUsed is true for a member who has used their one pause; only an
	// owner or admin sees it (and can clear it).
	PauseUsed bool `json:"pause_used,omitempty"`
}

// people returns the people list (sorted by name). Caller holds s.mu.
func (s *Server) people() []peopleSummary {
	// Collect people: passkey persons and team members.
	passkeyPersons := map[string]bool{}
	counts := map[string]int{}
	lastUsed := map[string]int64{}
	for _, pk := range s.passkeys {
		if pk.Person == "" {
			continue
		}
		passkeyPersons[pk.Person] = true
		counts[pk.Person]++
		if pk.LastUsedAt > lastUsed[pk.Person] {
			lastUsed[pk.Person] = pk.LastUsedAt
		}
	}
	teamsOf := map[string][]string{}
	for _, g := range s.ps.model.Groups {
		for _, m := range g.Members {
			teamsOf[m] = append(teamsOf[m], g.Name)
			passkeyPersons[m] = true
		}
	}
	for p := range teamsOf {
		sort.Strings(teamsOf[p])
	}
	names := make([]string, 0, len(passkeyPersons))
	for p := range passkeyPersons {
		names = append(names, p)
	}
	sort.Strings(names)
	out := make([]peopleSummary, 0, len(names))
	for _, p := range names {
		out = append(out, peopleSummary{
			Person:     p,
			Teams:      teamsOf[p],
			Passkeys:   counts[p],
			LastUsedAt: lastUsed[p],
			Role:       s.roleOf(p),
		})
	}
	return out
}

// ---------------------------------------------------------------------------
// Policy approvers.

// policyApprover reports whether person may approve a change to the Rules
// text: a member of one of the rules_approvers teams of the model in force.
// Caller holds s.mu.
func (s *Server) policyApprover(person string) bool {
	return s.textApprover(policy.TextRules, person)
}

// governanceOf returns the teams that approve a change to the text, and the
// number of approvals it needs, under the model in force (the People text).
// The Rules text falls back to the settings block of the compiled policy.
// Caller holds s.mu.
func (s *Server) governanceOf(text string) ([]string, int) {
	m := s.currentPolicy()
	if g := m.Governance; g != nil {
		switch text {
		case policy.TextPeople:
			return g.PeopleApprovers, atLeastOne(g.PeopleApprovals)
		case policy.TextTargets:
			return g.TargetsApprovers, atLeastOne(g.TargetsApprovals)
		default:
			return g.RulesApprovers, atLeastOne(g.RulesApprovals)
		}
	}
	if text == policy.TextRules && m.Settings != nil {
		return m.Settings.PolicyApprovers, atLeastOne(m.Settings.PolicyApprovals)
	}
	return nil, 1
}

func atLeastOne(n int) int {
	if n < 1 {
		return 1
	}
	return n
}

// textApprover reports whether person is a member of a team that approves a
// change to the text, under the model in force. Caller holds s.mu. It reads
// the model under the lock so it never races with an apply.
func (s *Server) textApprover(text, person string) bool {
	teams, _ := s.governanceOf(text)
	for _, g := range teams {
		for _, grp := range s.currentPolicy().Groups {
			if grp.Name != g {
				continue
			}
			for _, m := range grp.Members {
				if m == person {
					return true
				}
			}
		}
	}
	return false
}

// anyTextApprover reports whether person approves a change to at least one of
// the three texts. Caller holds s.mu.
func (s *Server) anyTextApprover(person string) bool {
	for _, name := range modelTextNames {
		if s.textApprover(name, person) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Proposals.

// proposalBody is the body of POST /api/policy/proposals.
type proposalBody struct {
	// TextName is the text the proposal changes: "rules" (the default). The
	// other two texts are changed in a later version of change control.
	TextName    string `json:"text_name"`
	Text        string `json:"text"`
	Model       any    `json:"model"`
	BaseVersion *int   `json:"base_version"`
	Summary     string `json:"summary"`
}

// checkBody is the body of POST /api/policy/check.
type checkBody struct {
	TextName string `json:"text_name"`
	Text     string `json:"text"`
	Model    any    `json:"model"`
}

// proposalValidationErrors is a creation error carrying the 400 error list.
type proposalValidationErrors struct {
	errs []policyCheckError
}

func (e proposalValidationErrors) Error() string {
	return fmt.Sprintf("policy check failed: %d error(s)", len(e.errs))
}

// proposalForbiddenError is a creation error that answers 403 with a code.
type proposalForbiddenError struct {
	code string
}

func (e proposalForbiddenError) Error() string {
	return e.code
}

// forbiddenCode returns the code of a proposalForbiddenError, or "".
func forbiddenCode(err error) string {
	var fe proposalForbiddenError
	if ok := asError(err, &fe); ok {
		return fe.code
	}
	return ""
}

// errorsOf returns the error list of a proposalValidationErrors, or nil.
func errorsOf(err error) []policyCheckError {
	var ve proposalValidationErrors
	if ok := asError(err, &ve); ok {
		return ve.errs
	}
	return nil
}

// sameJSON reports whether two values have the same JSON.
func sameJSON(a, b any) bool {
	ja, err1 := json.Marshal(a)
	jb, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && string(ja) == string(jb)
}

// textCheckErrors turns the errors of the model compile into the error list
// of the check response.
func textCheckErrors(errs []policy.TextError) []policyCheckError {
	out := make([]policyCheckError, 0, len(errs))
	for _, e := range errs {
		out = append(out, policyCheckError{Text: e.Text, Line: e.Line, Col: e.Col, Code: e.Code, Message: e.Msg})
	}
	return out
}

// checkErrors turns the compiler's errors into the error list of the check
// response.
func checkErrors(errs []policy.Error) []policyCheckError {
	out := make([]policyCheckError, 0, len(errs))
	for _, e := range errs {
		out = append(out, policyCheckError{Line: e.Line, Col: e.Col, Code: e.Code, Message: e.Msg})
	}
	return out
}

// applyStepHook is a test hook of applyProposal: called before each write
// step with the step's name ("version_file", "policy_file", "history",
// "policy_file_restore" after a failed history write, "state"); nil outside
// tests. An error from the hook stands for a failed
// write of that step, a panic for a crash at that point.
var applyStepHook func(step string) error

// decisionGapHook is a test hook: called in the gap between the signature
// check and the re-lock of a proposal ("proposal") or charter ("charter")
// decision, where other requests can change what the decision rests on; nil
// outside tests.
var decisionGapHook func(kind string)

// applyStep runs one write step of applyProposal through applyStepHook.
func applyStep(step string, write func() error) error {
	if applyStepHook != nil {
		if err := applyStepHook(step); err != nil {
			return err
		}
	}
	return write()
}

// asError reports whether err (or a wrapped cause) is of the type pointed to
// by target (an *T).
func asError(err error, target any) bool {
	if err == nil || target == nil {
		return false
	}
	t := reflect.TypeOf(target).Elem()
	for e := err; e != nil; e = errors.Unwrap(e) {
		if v := reflect.ValueOf(e); v.Type() == t {
			reflect.ValueOf(target).Elem().Set(v)
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Endpoints.

// handleGetCatalog: GET /api/catalog (session auth). For the forms:
// agents, hosts, clusters and the TTL ceilings.
func (s *Server) handleGetCatalog(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}

	// The catalog reads the targets, which a Targets apply replaces: it
	// reads them under the lock.
	s.mu.Lock()
	defer s.mu.Unlock()

	agents := make([]string, 0, len(s.cfg.Agents))
	for name := range s.cfg.Agents {
		agents = append(agents, name)
	}
	// The agents the owners enrolled are named in the rules
	// exactly like the configured ones, so the forms offer them too.
	enrolled := s.enrolledAgentsLocked()
	labelIdx := map[string][]string{}
	if s.canSeeLabelsLocked(person) {
		labelIdx = s.labelIndexLocked()
	}
	for _, ea := range enrolled {
		agents = append(agents, ea.Name)
	}
	// The labels some agent carries now, with who carries each: the rule
	// form offers them, and says who a label covers.
	type labelEntry struct {
		Label  string   `json:"label"`
		Agents []string `json:"agents"`
	}
	labels := make([]labelEntry, 0, len(labelIdx))
	for l, as := range labelIdx {
		labels = append(labels, labelEntry{Label: l, Agents: as})
	}
	sort.Slice(labels, func(i, j int) bool { return labels[i].Label < labels[j].Label })
	sort.Strings(agents)
	agents = uniqueNames(agents)

	// The configured agents that have an approver_key, sorted (the team
	// form's "Agents" chip input offers exactly these as suggestions).
	approverAgents := make([]string, 0)
	for name, a := range s.cfg.Agents {
		if a.ApproverKey != "" {
			approverAgents = append(approverAgents, name)
		}
	}
	for _, ea := range enrolled {
		if ea.ApproverKey != "" {
			approverAgents = append(approverAgents, ea.Name)
		}
	}
	sort.Strings(approverAgents)
	approverAgents = uniqueNames(approverAgents)

	type hostEntry struct {
		Name   string   `json:"name"`
		Logins []string `json:"logins"`
	}
	// A member sees only the targets a rule they may approve names; an
	// owner or admin sees all of them.
	seeTarget := s.catalogTargetFilterLocked(person)
	hosts := make([]hostEntry, 0, len(s.tv().Hosts))
	for name, h := range s.tv().Hosts {
		if !seeTarget("ssh", name) {
			continue
		}
		logins := append([]string(nil), h.Logins...)
		sort.Strings(logins)
		hosts = append(hosts, hostEntry{Name: name, Logins: logins})
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].Name < hosts[j].Name })

	type clusterEntry struct {
		Name       string                         `json:"name"`
		Namespaces map[string]map[string][]string `json:"namespaces"`
	}
	clusters := make([]clusterEntry, 0, len(s.tv().Clusters))
	for name, cl := range s.tv().Clusters {
		if !seeTarget("k8s", name) {
			continue
		}
		ns := make(map[string]map[string][]string, len(cl.Namespaces))
		for n, res := range cl.Namespaces {
			m := make(map[string][]string, len(res))
			for rname, verbs := range res {
				v := append([]string(nil), verbs...)
				sort.Strings(v)
				m[rname] = v
			}
			ns[n] = m
		}
		clusters = append(clusters, clusterEntry{Name: name, Namespaces: ns})
	}
	sort.Slice(clusters, func(i, j int) bool { return clusters[i].Name < clusters[j].Name })

	type awsRoleEntry struct {
		Name             string   `json:"name"`
		AllowedActions   []string `json:"allowed_actions"`
		AllowedResources []string `json:"allowed_resources"`
		MaxTTLSeconds    int      `json:"max_ttl_seconds"`
	}
	type awsAccountEntry struct {
		Name  string         `json:"name"`
		Roles []awsRoleEntry `json:"roles"`
	}
	awsAccounts := make([]awsAccountEntry, 0)
	for _, a := range s.tv().AWS.PolicyCeilings() {
		if !seeTarget("aws", a.Name) {
			continue
		}
		e := awsAccountEntry{Name: a.Name, Roles: []awsRoleEntry{}}
		for _, r := range a.Roles {
			e.Roles = append(e.Roles, awsRoleEntry{Name: r.Name, AllowedActions: r.Actions, AllowedResources: r.Resources, MaxTTLSeconds: r.MaxTTL})
		}
		awsAccounts = append(awsAccounts, e)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"agents":          agents,
		"labels":          labels,
		"approver_agents": approverAgents,
		"hosts":           hosts,
		"clusters":        clusters,
		"aws":             awsAccounts,
		"ttl_ceilings": map[string]int{
			"ssh": s.tv().MaxTTLSeconds,
			"k8s": s.tv().K8sMaxTTLSeconds,
		},
	})
}

// canSeeModelTexts reports whether the person may read the People and Targets
// texts, their history and their proposals: owners, admins and members of a
// team that approves a change to any of the three texts. The texts name hosts,
// clusters, accounts, secret file names and sign-in subjects, which were
// config-only in 0.3. The Rules text is readable by everybody, as before.
// Caller holds s.mu.
func (s *Server) canSeeModelTexts(person string) bool {
	return s.isAdmin(person) || s.anyTextApprover(person)
}

// textReadable reports whether the person may read the named text. Caller
// holds s.mu.
func (s *Server) textReadable(person, name string) bool {
	return name == policy.TextRules || s.canSeeModelTexts(person)
}

// textNameParam reads the text a request is about: "rules" when none is named.
func textNameParam(v string) (string, bool) {
	if v == "" {
		return policy.TextRules, true
	}
	return v, policy.ValidText(v)
}

// textModelLocked is the compiled model of one text in force, for the JSON of
// the policy endpoints. Caller holds s.mu.
func (s *Server) textModelLocked(name string) any {
	switch name {
	case policy.TextPeople:
		return s.ps.people
	case policy.TextTargets:
		return s.ps.targets
	}
	return s.ps.model
}

// handleGetPolicy: GET /api/policy[?text=people|targets|rules] (session auth).
// It answers the text in force, its canonical form, the model version (one
// counter for the three texts) and, for the Rules text, what its patterns
// cover now.
func (s *Server) handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	name, valid := textNameParam(r.URL.Query().Get("text"))
	if !valid {
		writeError(w, http.StatusBadRequest, "bad_text_name")
		return
	}
	s.mu.Lock()
	if !s.textReadable(person, name) {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	model := s.textModelLocked(name)
	if pm, isPolicy := model.(*policy.Policy); isPolicy {
		model = s.redactedModelFor(person, pm)
	}
	out := map[string]any{
		"text_name":  name,
		"version":    s.ps.version,
		"text":       s.ps.texts.Get(name),
		"canonical":  s.ps.canonOf(name),
		"sha256":     s.ps.sha256Of(name),
		"model":      model,
		"summary":    []string{},
		"meaning":    []string{},
		"applied_at": s.ps.appliedAt,
		"applied_by": append([]string(nil), s.ps.appliedBy...),
		"warnings":   s.policyWarningsLocked(),
	}
	if name == policy.TextRules {
		out["summary"] = s.policySummaryLocked(s.ps.model, person)
		out["meaning"] = s.meaningLocked(s.currentModel(), person)
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, out)
}

// previewLocked is what a check or a proposal shows about a draft: the
// summary, the model, whether an owner must sign and why in plain words, and
// what the patterns of the rules cover. Caller holds s.mu.
func (s *Server) previewLocked(d *draft, person string) map[string]any {
	rec := &policyProposalRecord{Proposal: PolicyProposal{TextName: d.textName}, Draft: d.model, Model: d.model.Policy}
	reasons := s.ownerReasons(rec)
	if reasons == nil {
		reasons = []string{}
	}
	var model any = s.redactedModelFor(person, d.model.Policy)
	// The summary is the plain-words summary of the whole compiled policy
	// (teams, governance, rules), so a People change shows in it too.
	summary := s.policySummaryLocked(d.model.Policy, person)
	switch d.textName {
	case policy.TextPeople:
		model = d.model.People
	case policy.TextTargets:
		model = d.model.Targets
	}
	meaning := s.meaningLocked(d.model, person)
	meaning = append(meaning, s.starPoolNotesLocked(d.model.Policy.Rules)...)
	return map[string]any{
		"text_name":    d.textName,
		"text":         d.canon,
		"summary":      summary,
		"model":        model,
		"owner_needed": len(reasons) > 0,
		"widenings":    reasons,
		"meaning":      meaning,
		"diff":         lineDiff(s.ps.canonOf(d.textName), d.canon),
	}
}

// handlePolicyCheck: POST /api/policy/check (session + X-Aja).
// Body {text_name, text} or {model} (the Rules text) → {ok, errors, text,
// summary, model, owner_needed, widenings, meaning}. The text is compiled
// together with the other two texts in force, so a reference that would break
// is an error here, with the text, the line and the column.
func (s *Server) handlePolicyCheck(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}

	var cb checkBody
	if !readJSONBody(w, r, &cb) {
		return
	}
	name, valid := textNameParam(cb.TextName)
	if !valid {
		writeError(w, http.StatusBadRequest, "bad_text_name")
		return
	}
	if cb.Model == nil && cb.Text == "" && name == policy.TextRules {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}

	var d *draft
	var errs []policyCheckError
	s.mu.Lock()
	// A check compiles a draft against the secrets directory and the passkeys:
	// only a person who may change the text may run it.
	if name != policy.TextRules && !s.textApprover(name, person) && !s.isOwner(person) {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	switch {
	case cb.Model != nil && name != policy.TextRules:
		errs = []policyCheckError{{Text: name, Code: "bad_model", Message: "a model is only for the rules text"}}
	case cb.Model != nil:
		d, errs = s.compileDraftModel(cb.Model)
	default:
		d, errs = s.compileDraft(name, cb.Text)
	}
	if len(errs) == 0 {
		// The roles checks: they are
		// reported here in the same error list as the compiler's errors.
		errs, _ = s.draftChecks(person, d)
	}
	var out map[string]any
	if len(errs) == 0 {
		out = s.previewLocked(d, person)
	}
	warnings := s.policyWarningsLocked()
	s.mu.Unlock()

	if len(errs) > 0 {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":       false,
			"errors":   errs,
			"warnings": warnings,
			"text":     "",
			"summary":  []string{},
		})
		return
	}
	out["warnings"] = warnings
	out["ok"] = true
	out["errors"] = []policyCheckError{}
	writeJSON(w, http.StatusOK, out)
}

// handleCreateProposal: POST /api/policy/proposals (session + X-Aja).
// Body {text_name, text} or {model}, plus {base_version, summary} → 201 {id,
// diff, text_name}.
func (s *Server) handleCreateProposal(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}

	var pb proposalBody
	if !readJSONBody(w, r, &pb) {
		return
	}
	name, valid := textNameParam(pb.TextName)
	if !valid {
		writeError(w, http.StatusBadRequest, "bad_text_name")
		return
	}

	s.mu.Lock()
	// The proposer must approve changes to this text under the model in
	// force. The check and the store are one critical section: the model
	// may have changed while the body was read.
	if !s.mayProposeText(name, person) {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "not_a_policy_approver")
		return
	}
	rec, err := s.createProposal(person, pb)
	if err != nil {
		s.mu.Unlock()
		if errs := errorsOf(err); errs != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"ok":      false,
				"errors":  errs,
				"text":    "",
				"summary": []string{},
			})
			return
		}
		if code := forbiddenCode(err); code != "" {
			writeError(w, http.StatusForbidden, code)
			return
		}
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	// The diff is against the canonical form of the text in force, so a
	// hand-written file's comments do not show up as deletions.
	diff := lineDiff(s.ps.canonOf(name), rec.Proposal.Text)
	s.mu.Unlock()

	writeJSON(w, http.StatusCreated, map[string]any{
		"id":        rec.Proposal.ID,
		"text_name": name,
		"diff":      diff,
	})
}

// handleListProposals: GET /api/policy/proposals (session auth).
func (s *Server) handleListProposals(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}

	s.mu.Lock()
	s.pruneProposalsLocked()
	var out []proposalSummary
	for _, rec := range s.proposals {
		if s.proposalStateNow(rec) != proposalPending {
			continue
		}
		if !s.textReadable(person, rec.textName()) {
			continue
		}
		out = append(out, s.proposalSummaryLocked(rec, person))
	}
	// The order is total: the proposals are collected from a map,
	// so the proposal ID breaks a tie of creation times and the map
	// iteration never decides the order.
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt > out[j].CreatedAt
		}
		return out[i].ID < out[j].ID
	})
	s.mu.Unlock()

	if out == nil {
		out = []proposalSummary{}
	}
	writeJSON(w, http.StatusOK, out)
}

// proposalSummaryLocked is the entry of one pending proposal in the list.
// Caller holds s.mu.
func (s *Server) proposalSummaryLocked(rec *policyProposalRecord, person string) proposalSummary {
	name := rec.textName()
	people := make([]string, 0, len(rec.Approvals))
	for _, a := range rec.Approvals {
		people = append(people, a.Person)
	}
	reasons := s.ownerReasons(rec)
	if reasons == nil {
		reasons = []string{}
	}
	meaning := []string{}
	if rec.Draft != nil {
		meaning = s.meaningLocked(rec.Draft, person)
		if rec.Draft.Policy != nil {
			meaning = append(meaning, s.starPoolNotesLocked(rec.Draft.Policy.Rules)...)
		}
	}
	_, need := s.governanceOf(name)
	return proposalSummary{
		ID:                rec.Proposal.ID,
		TextName:          name,
		BaseVersion:       rec.Proposal.BaseVersion,
		ProposedBy:        rec.Proposal.ProposedBy,
		Summary:           rec.Proposal.Summary,
		CreatedAt:         rec.Proposal.Created,
		ApprovalExpiresAt: rec.Proposal.Expires,
		Approvals:         people,
		Need:              need,
		CanApprove:        s.textApprover(name, person) || (s.isOwner(person) && len(reasons) > 0),
		AlreadyApproved:   personInList(person, people),
		Diff:              lineDiff(s.ps.canonOf(name), rec.Proposal.Text),
		Meaning:           meaning,
		OwnerNeeded:       len(reasons) > 0,
		Widenings:         reasons,
		Reason:            s.pendingReason(rec),
	}
}

// handleProposalState: GET /api/policy/proposals/{id} (session auth). It
// answers the state of one proposal: pending, applied, denied, expired,
// superseded (the model changed after the proposal was checked: it is void) or
// apply_failed (and who denied it). The pending list holds only open
// proposals, so this is how a page tells the other states apart.
func (s *Server) handleProposalState(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireSession(w, r); !ok {
		return
	}
	id := r.PathValue("id")
	s.mu.Lock()
	rec, exists := s.proposals[id]
	state := ""
	deniedBy := ""
	message := ""
	switch {
	case exists && rec.DeniedBy != "":
		state, deniedBy = "denied", rec.DeniedBy
	default:
		for _, h := range s.ps.history {
			if h.ProposalID == id {
				state = "applied"
			}
		}
		switch {
		case state != "":
		case !exists:
		default:
			state = string(s.settleProposal(rec))
			if proposalState(state) == proposalSuperseded {
				message = s.proposalVoidMessage(rec)
			}
		}
	}
	s.mu.Unlock()
	if state == "" {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	out := map[string]any{"id": id, "state": state}
	if deniedBy != "" {
		out["denied_by"] = deniedBy
	}
	if message != "" {
		out["message"] = message
	}
	writeJSON(w, http.StatusOK, out)
}

// handleGetProposal: GET /api/policy/proposals/{id}/grant (session auth).
// Returns the stored proposal bytes (like the request grant endpoint).
func (s *Server) handleGetProposal(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	s.mu.Lock()
	rec, exists := s.proposals[id]
	readable := exists && s.textReadable(person, rec.textName())
	s.mu.Unlock()
	if exists && !readable {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	if !exists {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(rec.Bytes)
}

// handleProposalDecision: POST /api/policy/proposals/{id}/approve and /deny
// (session auth). Same passkey verification code path as requests.
func (s *Server) handleProposalDecision(w http.ResponseWriter, r *http.Request, decision string) {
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
	rec, exists := s.proposals[r.PathValue("id")]
	if !exists {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if s.settleProposal(rec) != proposalPending {
		// Denied, expired, superseded and failed proposals all answer
		// "stale"; the state endpoint says which.
		body := map[string]any{"error": "stale", "state": string(s.proposalStateNow(rec))}
		if s.proposalStateNow(rec) == proposalSuperseded {
			body["message"] = s.proposalVoidMessage(rec)
		}
		s.mu.Unlock()
		writeJSON(w, http.StatusConflict, body)
		return
	}
	pk := s.passkeys.CredentialID(ab.CredentialID)
	if pk != nil {
		c := *pk
		pk = &c
	}
	s.mu.Unlock()

	// Verify exactly as for requests: challenge is the SHA-256 of the
	// stored proposal bytes. Deny is verified against the deny
	// challenge instead, so a deny signature can never count as an
	// approval; approve keeps the plain digest.
	if pk == nil {
		writeError(w, http.StatusForbidden, "unknown_credential")
		return
	}
	challenge := rec.Digest
	if decision == "deny" {
		challenge = grant.DenyChallenge(rec.Digest)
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

	if decisionGapHook != nil {
		decisionGapHook("proposal")
	}
	s.mu.Lock()
	// Deferred first, so it runs after the unlock: revoked charters have
	// their cluster objects deleted outside s.mu.
	defer s.flushRevokeCleanup()
	defer s.mu.Unlock()

	// Re-check under the lock. The record must still be the one stored under
	// this id (an apply in flight removes it) and still pending. This is also
	// where the base version is checked: a proposal whose base is no longer
	// the policy in force is superseded, and records no approval. The
	// passkey must still be stored for the same person: it may have been
	// removed while the assertion was verified.
	if cur, ok := s.proposals[r.PathValue("id")]; !ok || cur != rec {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "stale", "state": string(s.proposalStateOrApplied(rec))})
		return
	}
	if st := s.settleProposal(rec); st != proposalPending {
		body := map[string]any{"error": "stale", "state": string(st)}
		if st == proposalSuperseded {
			body["message"] = s.proposalVoidMessage(rec)
		}
		writeJSON(w, http.StatusConflict, body)
		return
	}
	if cur := s.passkeys.CredentialID(ab.CredentialID); cur == nil || cur.Person != person || cur.PublicKeySPKI != pk.PublicKeySPKI {
		writeError(w, http.StatusForbidden, "unknown_credential")
		return
	}
	if !s.sessionValidLocked(r, person) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if code := s.acceptCounterLocked(pk.CredentialID, counter); code != "" {
		writeError(w, http.StatusForbidden, code)
		return
	}

	if decision == "deny" {
		// Any eligible approver of the text may deny.
		if !s.textApprover(rec.textName(), person) {
			writeError(w, http.StatusForbidden, "not_a_policy_approver")
			return
		}
		for _, a := range rec.Approvals {
			if a.Person == person {
				writeError(w, http.StatusConflict, "already_approved")
				return
			}
		}
		s.endProposal(rec, proposalDenied) // no longer applicable
		rec.DeniedBy = person
		_ = s.audit.Append(AuditEvent{
			Event:          "proposal_denied",
			ID:             rec.Proposal.ID,
			CredentialName: strPtr(person),
		})
		writeJSON(w, http.StatusOK, map[string]string{"state": "denied"})
		return
	}

	// Approve: eligible under the CURRENT policy's policy_approvers; the
	// proposer may approve their own proposal unless the two-person rule
	// is on.
	//
	// The bootstrap approval is the one
	// exception: for that single proposal the quorum, the owner signature
	// and the policy-approver check do not apply, so the bootstrap person
	// may apply it alone.
	bootstrap := s.isBootstrapApproval(rec, person)
	if !bootstrap {
		// The two-person rule: the person who created the proposal cannot
		// approve it. The approval is not recorded.
		if s.currentPolicy().TwoPerson() && rec.Proposal.ProposedBy == person {
			writeError(w, http.StatusForbidden, "own_proposal")
			return
		}
		// The policy-approver check. An owner may approve a proposal that
		// needs an owner's signature even when they are not a policy
		// approver: their signature is added on top
		// of the ordinary quorum.
		if !s.textApprover(rec.textName(), person) && !s.ownerMayApprove(rec, person) {
			writeError(w, http.StatusForbidden, "not_a_policy_approver")
			return
		}
	}
	for _, a := range rec.Approvals {
		if a.Person == person {
			writeError(w, http.StatusConflict, "already_approved")
			return
		}
	}
	now := s.Now()
	rec.Approvals = append(rec.Approvals, proposalApproval{
		Person:  person,
		Passkey: pk.CredentialID,
		At:      now.Unix(),
	})
	_ = s.audit.Append(AuditEvent{
		Event:          "proposal_approval_recorded",
		ID:             rec.Proposal.ID,
		CredentialName: strPtr(person),
	})

	// The owner's signature: until an owner of the policy in force has signed, the proposal
	// stays pending. The approval itself is recorded as usual.
	if !bootstrap && s.ownerSignatureNeeded(rec) && !s.hasOwnerApproval(rec) {
		writeJSON(w, http.StatusOK, s.pendingProposalResponse(rec))
		return
	}

	// The quorum: the bootstrap proposal is applied on that single
	// approval, so the ordinary quorum does not apply to it. Otherwise it is
	// the ordinary quorum: the approvals of the policy approvers under the
	// policy in force. The signature of an owner who is not a policy
	// approver is extra: it satisfies the owner rule, not the quorum.
	_, need := s.governanceOf(rec.textName())
	signatures := s.approverSignatures(rec)
	if bootstrap {
		need = 1
		signatures = len(rec.Approvals)
	}
	if signatures < need {
		writeJSON(w, http.StatusOK, s.pendingProposalResponse(rec))
		return
	}

	// Final approval: the base version was checked above, under this same
	// lock, before the approval was recorded.
	approvers := make([]string, 0, len(rec.Approvals))
	for _, a := range rec.Approvals {
		approvers = append(approvers, a.Person)
	}
	sort.Strings(approvers)
	if err := s.applyProposal(rec, approvers); err != nil {
		if errors.Is(err, errProposalVoid) {
			s.endProposal(rec, proposalSuperseded)
			writeJSON(w, http.StatusConflict, map[string]any{"error": "stale", "state": string(proposalSuperseded), "message": s.proposalVoidMessage(rec)})
			return
		}
		s.endProposal(rec, proposalApplyFailed) // the proposal cannot be retried half-way
		s.logger().Error("policy apply failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"state":   "applied",
		"version": s.ps.version,
	})
}

// pendingProposalResponse is the response of an approval that did not yet
// satisfy policy_approvals. It carries the reason the proposal is still
// pending, when there is one ("owner_approval_required": it waits for the
// signature of an owner). Caller holds s.mu.
func (s *Server) pendingProposalResponse(rec *policyProposalRecord) map[string]any {
	people := make([]string, 0, len(rec.Approvals))
	for _, a := range rec.Approvals {
		people = append(people, a.Person)
	}
	_, need := s.governanceOf(rec.textName())
	out := map[string]any{
		"state":     "pending",
		"approvals": people,
		"need":      need,
	}
	if reason := s.pendingReason(rec); reason != "" {
		out["reason"] = reason
	}
	return out
}

// handlePolicyHistory: GET /api/policy/history (session auth). Every entry is
// one version of the model: the text it changed, who applied it, and the
// proposal. ?text=people|targets|rules keeps the versions that changed that
// text; ?proposal=<id> keeps the version of one proposal.
func (s *Server) handlePolicyHistory(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	id := r.URL.Query().Get("proposal")
	only := r.URL.Query().Get("text")
	if only != "" && !policy.ValidText(only) {
		writeError(w, http.StatusBadRequest, "bad_text_name")
		return
	}
	s.mu.Lock()
	if only != "" && !s.textReadable(person, only) {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	out := make([]map[string]any, 0, len(s.ps.history))
	for _, h := range s.ps.history {
		if id != "" && h.ProposalID != id {
			continue
		}
		name := h.Text
		if name == "" {
			name = policy.TextRules
		}
		if only != "" && name != only {
			continue
		}
		if !s.textReadable(person, name) {
			continue
		}
		out = append(out, map[string]any{
			"version":     h.Version,
			"text_name":   name,
			"applied_at":  h.AppliedAt,
			"applied_by":  h.AppliedBy,
			"proposal_id": h.ProposalID,
			"summary":     h.Summary,
			"model":       historyModelFor(s, person, h.Model),
		})
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, out)
}

// handlePolicyHistoryVersion: GET /api/policy/history/{n}[?text=...] (session
// auth) → {version, text_name, text}. Every version of the model keeps a copy
// of each of the three texts.
func (s *Server) handlePolicyHistoryVersion(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	n, err := strconv.Atoi(r.PathValue("n"))
	if err != nil || n < 1 {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	name, valid := textNameParam(r.URL.Query().Get("text"))
	if !valid {
		writeError(w, http.StatusBadRequest, "bad_text_name")
		return
	}
	s.mu.Lock()
	readable := s.textReadable(person, name)
	s.mu.Unlock()
	if !readable {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	text, err := os.ReadFile(policyVersionFilePath(s.cfg.ModelHistoryDir(name), n))
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":   n,
		"text_name": name,
		"text":      string(text),
	})
}

// handlePeople: GET /api/people (session auth).
func (s *Server) handlePeople(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	s.mu.Lock()
	out := s.people()
	if s.canManageEnrollmentsLocked(person) {
		// Owners and admins also see who has used their pause.
		for i := range out {
			_, out[i].PauseUsed = s.pauseUsed[out[i].Person]
		}
	}
	if !s.mayListEveryoneLocked(person) {
		// A member sees only themselves: who else holds which role and how
		// active they are is not theirs to read. (Who may read the People
		// text, the approvers of a text, can read the list too.)
		own := []peopleSummary{}
		for _, p := range out {
			if p.Person == person {
				own = append(own, p)
			}
		}
		out = own
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, out)
}

// inviteBody is the body of POST /api/invites.
type inviteBody struct {
	Person string `json:"person"`
	// TTLHours is how long the link works: 1, 24 (default), 72 or 168.
	TTLHours int `json:"ttl_hours"`
}

// notAdminMessage is what the server answers with when a person who is
// not an admin tries to send or cancel an invite: the error
// code stays machine-readable ("not_an_admin") and the message says it in
// words, so the page can show it.
const notAdminMessage = "Only admins can send or cancel invites."

// handleCreateInvite: POST /api/invites (session + X-Aja + sign-in within
// 5 min; caller must be an admin, else 403 not_an_admin with the message
// "Only admins can send or cancel invites.") → {url,
// expires_at}: a one-time link valid 24 h. The name is validated with
// the policy's member-name rule (bad_name → 400 with the standard message)
// and compared case-insensitively against existing people and pending invites
// so "Gracie" and "gracie" collide. A second invite for the same name
// replaces the first: the old link stops working. A name that carries
// authority in the policy (an owner, an admin, a member of an approver
// group, the recovery owner) may only be invited by an owner: else 409
// needs_owner_invite with the message "Only an owner can invite <name>: that
// name already has approval rights in the policy.".
func (s *Server) handleCreateInvite(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	if !s.requireRecentSignin(w, r) {
		return
	}

	// The body is read and parsed before s.mu is taken: a slow client must
	// not hold the broker.
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	s.mu.Lock()
	allowed := s.canManageInvites(person)
	s.mu.Unlock()
	if !allowed {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "not_an_admin", "message": notAdminMessage})
		return
	}
	var ib inviteBody
	if err := json.Unmarshal(body, &ib); err != nil || strings.TrimSpace(ib.Person) == "" || !policy.ValidName(ib.Person) {
		// Same rule the policy uses for member names. The message is the one
		// the page shows.
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_name", "message": badNameMessage})
		return
	}
	ttl, ttlOK := s.inviteTTLFor(ib.TTLHours)
	if !ttlOK {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_ttl", "message": "Choose 1 hour, 24 hours, 3 days or 7 days. This server allows at most " + strconv.Itoa(s.inviteMaxHours()) + " hours."})
		return
	}

	s.mu.Lock()
	// The lock was released since the first check: the inviter's authority
	// is checked again under the lock that stores the invite.
	if !s.canManageInvites(person) {
		s.mu.Unlock()
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "not_an_admin", "message": notAdminMessage})
		return
	}
	// Collision with an existing person (case-insensitive, so "Gracie"
	// and "gracie" collide): registering under an existing person's name
	// would let the inviter take over that person's identity (defeating
	// approvals = 2). Adding a passkey to an existing person stays on the
	// Passkeys page, which requires that person's own recent sign-in.
	hasPasskey := false
	for _, pk := range s.passkeys {
		if strings.EqualFold(pk.Person, ib.Person) {
			hasPasskey = true
			break
		}
	}
	if s.retiredNameLocked(ib.Person) {
		s.mu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]string{"error": "name_retired", "message": retiredNameMessage})
		return
	}
	if hasPasskey {
		s.mu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]string{"error": "person_has_passkeys", "message": "Someone called " + ib.Person + " already has access. Pick a different name."})
		return
	}
	// A name that carries authority in the policy (an owner, an admin, a
	// member of an approver group, the recovery owner) gets its first
	// passkey only through an invite an owner created: an invite
	// link is a bearer token, so whoever creates one can redeem it -- an
	// admin would become that person and hold that person's role and
	// approval rights. The bootstrap person counts as an owner while the
	// policy has no roles block (as enrollmentOwnerLocked does).
	if s.carriesAuthorityLocked(ib.Person) && !s.enrollmentOwnerLocked(person) {
		s.mu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]string{
			"error":   "needs_owner_invite",
			"message": "Only an owner can invite " + ib.Person + ": that name already has approval rights in the policy.",
		})
		return
	}
	// A second invite for the same name replaces the first; the old link
	// stops working. Names are compared case-insensitively against
	// existing people and pending invites.
	for tok, inv := range s.invites {
		if strings.EqualFold(inv.person, ib.Person) {
			delete(s.invites, tok)
			break
		}
	}

	token := randomToken()
	now := s.Now()
	expires := now.Add(ttl).Unix()

	s.invites[token] = inviteEntry{
		person:    ib.Person,
		createdBy: person,
		created:   now.Unix(),
		expires:   expires,
	}
	// Audit the invite with the invited person (Person) and the inviter
	// (credential_name), before the lock is released, so the log order is
	// the order of the changes.
	_ = s.audit.Append(AuditEvent{
		Event:          "invite_created",
		Person:         strPtr(ib.Person),
		CredentialName: strPtr(person),
	})
	s.mu.Unlock()

	s.notifyPerson("invite_created", ib.Person, "aja: invite created", fmt.Sprintf("%s made an invite for %s (from %s)", person, ib.Person, s.clientIP(r)))
	writeJSON(w, http.StatusOK, map[string]any{
		"url":        s.cfg.PublicURL + "/invite?token=" + token,
		"expires_at": expires,
	})
}

// handleListInvites: GET /api/invites (session auth). Lists the pending
// invites (name, created, expires), newest first.
//
// The X-Aja-Can-Invite header says whether the person may send or cancel
// invites: it is the same check the invite endpoints use (canManageInvites:
// an admin, and the bootstrap person while the policy has no roles block).
// The People tab shows the invite section to exactly those people and the
// sentence "Only admins can send or cancel invites." to everybody else.
// The list itself stays open to every session, as it was.
func (s *Server) handleListInvites(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	s.mu.Lock()
	canInvite := s.canManageInvites(person)
	var out []pendingInviteSummary
	for tok, inv := range s.invites {
		if s.Now().After(time.Unix(inv.expires, 0)) {
			// An expired invite is not pending: it is dropped here (a
			// redeem would drop it too).
			delete(s.invites, tok)
			continue
		}
		out = append(out, pendingInviteSummary{
			Name:    inv.person,
			Created: inv.created,
			Expires: inv.expires,
		})
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Created != out[j].Created {
			return out[i].Created > out[j].Created
		}
		return out[i].Name < out[j].Name
	})
	if out == nil {
		out = []pendingInviteSummary{}
	}
	w.Header().Set("X-Aja-Invite-Max-Hours", strconv.Itoa(s.inviteMaxHours()))
	if canInvite {
		w.Header().Set("X-Aja-Can-Invite", "1")
	} else {
		w.Header().Set("X-Aja-Can-Invite", "0")
	}
	writeJSON(w, http.StatusOK, out)
}

// handleDeleteInvite: DELETE /api/invites/{name} (session + X-Aja; caller
// must be an admin, the same check as creating an invite; the refusal
// carries the message "Only admins can send or cancel invites."). Cancels
// the pending invite for that name (case-insensitive); the link stops
// working. 404 not_found when there is no pending invite for the name.
func (s *Server) handleDeleteInvite(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")

	s.mu.Lock()
	if !s.canManageInvites(person) {
		s.mu.Unlock()
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "not_an_admin", "message": notAdminMessage})
		return
	}
	var found string
	var cancelledPerson string
	for tok, inv := range s.invites {
		if strings.EqualFold(inv.person, name) {
			found = tok
			cancelledPerson = inv.person
			break
		}
	}
	if found == "" {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	delete(s.invites, found)
	// Audit the cancelled invite (before the unlock, in change order): the
	// invited person is the cancelled invite's person (inv.person), the
	// inviter is credential_name.
	_ = s.audit.Append(AuditEvent{
		Event:          "invite_cancelled",
		Person:         strPtr(cancelledPerson),
		CredentialName: strPtr(person),
	})
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{"state": "cancelled"})
}

// inviteRedeemBody is the body of POST /api/invites/redeem.
type inviteRedeemBody struct {
	Token string `json:"token"`
	Name  string `json:"name"`
	passkey.Registration
}

// handleRedeemInvite: POST /api/invites/redeem (no auth). Registers a
// passkey bound to the invite's person. One-time; valid until the expiry stored with the invite.
func (s *Server) handleRedeemInvite(w http.ResponseWriter, r *http.Request) {
	// Per-IP rate limit first, as enrollment does; invite pages and
	// redeems share one budget, separate from enrollment's.
	if !s.allowInviteRequest(s.clientIP(r)) {
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	var ib inviteRedeemBody
	if !readJSONBody(w, r, &ib) {
		return
	}

	s.mu.Lock()
	inv, ok := s.invites[ib.Token]
	// One-time: the invite is consumed only when it is over (expired, or
	// the person already has a passkey) or when the passkey is stored, all
	// under this one lock so two concurrent redeems cannot both succeed.
	// A registration that fails validation (bad name, bad key, duplicate
	// credential) leaves the invite usable. An invite that was replaced by a
	// second invite for the same name is gone (bad_invite), as is an
	// expired one.
	if !ok || s.Now().After(time.Unix(inv.expires, 0)) {
		delete(s.invites, ib.Token)
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "bad_invite")
		return
	}
	// If the person has gained a passkey since the invite was created, the
	// person's identity already exists: refuse (same code as a create-time
	// collision) so the invite cannot take it over.
	hasPasskey := false
	for _, pk := range s.passkeys {
		if strings.EqualFold(pk.Person, inv.person) {
			hasPasskey = true
			break
		}
	}
	if s.retiredNameLocked(inv.person) {
		delete(s.invites, ib.Token)
		s.mu.Unlock()
		writeErrorMsg(w, http.StatusConflict, "name_retired", retiredNameMessage)
		return
	}
	if hasPasskey {
		delete(s.invites, ib.Token)
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "person_has_passkeys")
		return
	}
	// A name that carries authority in the policy is refused at redeem
	// time too: the policy may have changed since the invite was created,
	// and only an invite an owner created may still be redeemed.
	// The creator's authority is judged now, not as it was at creation: the
	// policy -- and thus the roles -- may have changed since, and an invite
	// from someone who is no longer an owner must not give the name its
	// first passkey. The two-person rule stays in force: this never lets
	// one human count as two approvals.
	if s.carriesAuthorityLocked(inv.person) && !s.enrollmentOwnerLocked(inv.createdBy) {
		delete(s.invites, ib.Token)
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "needs_owner_invite")
		return
	}
	// A blank name is fine: default to "Passkey <date>" rather than
	// blocking the invitee.
	if strings.TrimSpace(ib.Name) == "" {
		ib.Name = s.uniquePasskeyNameLocked(inv.person, defaultPasskeyName(s.Now()))
	}
	if err := validatePasskeyName(ib.Name); err != nil {
		s.mu.Unlock()
		writeError(w, http.StatusBadRequest, "bad_name")
		return
	}
	// The registration must prove the authenticator holds the key. The
	// challenge is spent here, so a refused registration needs a new begin
	// call; the invite itself stays usable. The id and key come from the
	// attestation only.
	cred, status, code := s.verifyRegistrationLocked(&ib.Registration, regScopeInvite(ib.Token))
	if cred == nil {
		s.mu.Unlock()
		writeError(w, status, code)
		return
	}
	for i := range s.passkeys {
		if s.passkeys[i].CredentialID == cred.CredentialID {
			s.mu.Unlock()
			writeError(w, http.StatusConflict, "duplicate_credential")
			return
		}
		if passkeyNameTaken(s.passkeys[i], inv.person, ib.Name) {
			s.mu.Unlock()
			writeError(w, http.StatusConflict, "duplicate_name")
			return
		}
	}
	newPk := make(passkey.PasskeyFile, 0, len(s.passkeys)+1)
	newPk = append(newPk, s.passkeys...)
	newPk = append(newPk, passkey.Passkey{
		Person:        inv.person,
		Name:          ib.Name,
		CredentialID:  cred.CredentialID,
		PublicKeySPKI: cred.PublicKeySPKI,
		Alg:           cred.Alg,
		CreatedAt:     s.Now().Unix(),
		SignCount:     cred.SignCount,
	})
	if err := s.writePasskeysLocked(newPk); err != nil {
		s.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	delete(s.invites, ib.Token)
	_, wasRekey := s.rekey[inv.person]
	if wasRekey {
		delete(s.rekey, inv.person)
		if err := s.writeState(); err != nil {
			s.stateDirty = true
		}
	}

	// Audit the redeemed invite: the registered passkey (security event;
	// the ID is the credential ID) and the invite itself (ID = a short SHA-256 of the token, never the token). Neither carries tokens, nonces or assertions.
	evt := AuditEvent{
		Event:          "passkey_registered",
		ID:             cred.CredentialID,
		Person:         strPtr(inv.person),
		CredentialName: strPtr(ib.Name),
	}
	// Both events are appended before the unlock, in change order.
	_ = s.audit.Append(evt)
	_ = s.audit.Append(AuditEvent{
		Event:          "invite_redeemed",
		ID:             inviteAuditID(ib.Token),
		Person:         strPtr(inv.person),
		CredentialName: strPtr(ib.Name),
	})
	s.mu.Unlock()

	if wasRekey {
		s.notifyPerson("rekey_redeemed", inv.person, "aja: re-key invite used", fmt.Sprintf("A new passkey was registered for %s with the re-key invite (from %s)", inv.person, s.clientIP(r)))
	}

	// Sign in on success: create the session for the new passkey exactly as
	// sign-in does (startSessionLocked) and set the cookie, so the invitee
	// is already in.
	s.mu.Lock()
	token := s.startSessionLocked(inv.person, cred.CredentialID)
	s.mu.Unlock()
	if token == "" {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	setSessionCookie(w, token)
	_ = s.audit.Append(AuditEvent{
		Event:          "signed_in",
		ID:             cred.CredentialID,
		Person:         strPtr(inv.person),
		CredentialName: strPtr(ib.Name),
	})

	writeJSON(w, http.StatusOK, map[string]string{"state": "registered", "next": "/"})
}

// inviteAuditID is the non-secret identifier of an invite in the audit log:
// the first 8 hex digits of the SHA-256 of its token.
func inviteAuditID(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:4])
}

// historyModelFor redacts the model of a history entry for a reader who may
// not list people (the model of a People or Targets entry is not a Policy
// and is readable only by those who may).
func historyModelFor(s *Server, person string, m any) any {
	if pm, ok := m.(*policy.Policy); ok {
		return s.redactedModelFor(person, pm)
	}
	return m
}
