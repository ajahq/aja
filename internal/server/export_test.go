package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/connector"
	awsconn "github.com/ajahq/aja/internal/connector/aws"
	"github.com/ajahq/aja/internal/passkey"
	"github.com/ajahq/aja/internal/policy"
	"github.com/ajahq/aja/internal/sshca"
	"io"
	"log/slog"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// ApplyProposalForTest applies a proposal with the given text (bypassing
// the proposal-creation validation); it exists only for the all-or-nothing
// test. Caller holds s.mu; tests must lock s.mu themselves via a normal
// request, or call with the server idle.
func (s *Server) ApplyProposalForTest(id, text string, approvers []string) error {
	return s.applyProposal(&policyProposalRecord{
		Proposal: PolicyProposal{ID: id, TextName: policy.TextRules, BaseVersion: s.ps.version, Text: RulesTextForTest(text), Summary: "test"},
	}, approvers)
}

// SetDecisionGapHookForTest installs the hook called between the signature
// check and the re-lock of proposal and charter decisions.
func SetDecisionGapHookForTest(t interface{ Cleanup(func()) }, hook func(kind string)) {
	decisionGapHook = hook
	t.Cleanup(func() { decisionGapHook = nil })
}

// ApplyStoredProposalForTest applies the stored proposal as a concurrent
// final approval would (the caller is a hook that runs while no handler
// holds s.mu).
func (s *Server) ApplyStoredProposalForTest(id string, approvers []string) error {
	return s.applyProposal(s.proposals[id], approvers)
}

// SweepChartersForTest runs one pass of the charter sweep synchronously.
func (s *Server) SweepChartersForTest() {
	s.sweepExpiredCharters()
}

// StateDirtyForTest reports whether a state write that failed after its
// change took effect is still waiting for the sweep to write it again.
func (s *Server) StateDirtyForTest() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stateDirty
}

// ProposalCountForTest returns how many proposal records are in memory.
func (s *Server) ProposalCountForTest() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.proposals)
}

// InviteCountForTest returns how many invites are in memory.
func (s *Server) InviteCountForTest() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.invites)
}

// RequestForTest returns the stored record for id, or nil. It exists only
// for tests that need to inspect the in-memory request state.
func (s *Server) RequestForTest(id string) *request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests[id]
}

// SweepOperatorGrantsForTest runs one pass of sweepOperatorGrants
// synchronously (the test needs a fixed number of sweeps without a
// ticker goroutine).
func (s *Server) SweepOperatorGrantsForTest() {
	s.sweepOperatorGrants()
}

// StateForTest returns the stored state of the record (not the effective
// state: the grant expiry is not applied). It exists only for the
// supervisor-narrowing test.
func (rec *request) StateForTest() string {
	return string(rec.state)
}

// CertificateForTest returns the certificate stored on the record (the
// Whenever the state is approved, the record must carry its
// certificate). It exists only for tests.
func (rec *request) CertificateForTest() string {
	return rec.certificate
}

// K8sStateForTest returns the stored state and cancel reason of the record
// together (the test: a charter revoke while the operator is still
// issuing must leave the request failed with reason charter_revoked). It
// exists only for tests.
func (rec *request) K8sStateForTest() (string, string) {
	reason := ""
	if rec.cancelReason != nil {
		reason = *rec.cancelReason
	}
	return string(rec.state), reason
}

// CancelReasonForTest returns the stored cancel reason of the record
// (test: suspend must cancel the pending requests with the cancel
// reason agent_suspended).
func (rec *request) CancelReasonForTest() *string {
	return rec.cancelReason
}

// SealedTokenForTest returns the stored sealed token of a request (for
// the test: the sweep must store it exactly once). It exists only for tests.
func (rec *request) SealedTokenForTest() string {
	return rec.k8sSealedToken
}

// FailErrorForTest returns the stored failure error of a failed request
// (test: the summary must carry fail_error). It exists only for tests.
func (rec *request) FailErrorForTest() *string {
	return rec.failError
}

// ApprovalPersonsForTest returns the person names of the approvals stored
// on the record (the tests check that a refused agent decision
// records no "agent:<name>" approval). It exists only for tests.
func (rec *request) ApprovalPersonsForTest() []string {
	out := make([]string, 0, len(rec.approvals))
	for _, a := range rec.approvals {
		out = append(out, a.Person)
	}
	return out
}

// SummaryForTest returns the request summary (what /api/inbox and the
// request page read) for the given record (the tests of the new
// summary fields need the same struct the API returns). It exists only
// for tests.
func (s *Server) SummaryForTest(rec *request) any {
	return s.summary(rec, "")
}

// CharterStateForTest sets the state of a stored charter. It exists only for
// the supervisor-narrowing test, which needs a charter ended without the
// worker's request being cancelled.
func (s *Server) CharterStateForTest(id, st string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ch, ok := s.charters[id]; ok {
		ch.State = charterState(st)
	}
}

// SetPolicyStateForTest replaces the in-memory policy state (the test writes
// the policy file first); it exists only for the supervisor-narrowing test.
// Caller holds s.mu.
func (s *Server) SetPolicyStateForTest(ps *policyState) { s.ps = ps }

// GrantDecisionForTest returns the decision field of the in-memory grant
// document of the record.
func (rec *request) GrantDecisionForTest() string {
	var hdr struct {
		Decision string `json:"decision"`
	}
	_ = json.Unmarshal(rec.grantJSON, &hdr)
	return hdr.Decision
}

// AllowRuleForTest returns the allow_rule field of the in-memory grant
// document of the record.
func (rec *request) AllowRuleForTest() *string {
	var hdr struct {
		AllowRule *string `json:"allow_rule"`
	}
	_ = json.Unmarshal(rec.grantJSON, &hdr)
	return hdr.AllowRule
}

// CharterExpiresAtForTest returns the stored ExpiresAt of a charter. It
// exists only for the supervisor-narrowing test.
func (s *Server) CharterExpiresAtForTest(id string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ch, ok := s.charters[id]; ok {
		return ch.ExpiresAt
	}
	return 0
}

// ApprovalWindowSecondsForTest returns the configured approval window
// (seconds). It exists only for the supervisor-narrowing test.
func (s *Server) ApprovalWindowSecondsForTest() int { return s.cfg.Policy.ApprovalWindowSeconds }

// SetApprovalWindowSecondsForTest replaces the configured approval window
// (seconds). It exists only for the supervisor-narrowing test.
func (s *Server) SetApprovalWindowSecondsForTest(n int) { s.cfg.Policy.ApprovalWindowSeconds = n }

// RemoveConfigAgentForTest removes a config agent from the server's agent
// set (the test: an agent decision whose signature is verified after
// the agent was removed must be refused). It takes and releases the lock
// itself; the hook that calls it runs without s.mu (the test seam of
// handleAgentDecision). It exists only for tests.
func (s *Server) RemoveConfigAgentForTest(name string) {
	s.mu.Lock()
	if a, ok := s.cfg.Agents[name]; ok {
		delete(s.cfg.Agents, name)
		if m, ok := s.agentTOK[a.TokenSHA256]; ok {
			delete(m, name)
		}
	}
	// The agents of the 0.3 config are enrolled agents now.
	delete(s.enrolledAgents, name)
	s.mu.Unlock()
}

// SuspendAgentForTest suspends an agent (enrolled or config) with the given
// reason and person (the test: an agent decision whose signature is
// verified after the agent was suspended must be refused). The hook that
// calls it runs without s.mu (the test seam of handleAgentDecision), so
// this helper takes and releases the lock itself. It exists only for tests.
func (s *Server) SuspendAgentForTest(name, reason, person string) {
	s.mu.Lock()
	if _, ok := s.enrolledAgents[name]; !ok {
		if _, ok := s.cfg.Agents[name]; !ok {
			s.mu.Unlock()
			return
		}
	}
	s.suspendAgentLocked(name, reason, person)
	s.mu.Unlock()
	s.flushRevokeCleanup()
}

// SetNTFYAllowedHostsForTest replaces the ntfy allowed hosts (test:
// a personal channel whose host was removed from allowed_hosts gets
// nothing). It exists only for tests.
func (s *Server) SetNTFYAllowedHostsForTest(hosts []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg.NTFY == nil {
		s.cfg.NTFY = &config.NTFY{}
	}
	s.cfg.NTFY.AllowedHosts = hosts
}

// SetNotifyPrefForTest sets a person's personal ntfy channel directly (for
// the tests: the pref API only accepts https:// servers, which an in-process
// httptest ntfy endpoint cannot be). It exists only for tests.
func (s *Server) SetNotifyPrefForTest(person, server, topic, token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.notify[person] = &notifyPref{Server: server, Topic: topic, Token: token}
}

// ClearNotifyPrefForTest removes a person's personal ntfy channel (for
// the test: the 409 no_channel case of the test-send endpoint). It exists only
// for tests.
func (s *Server) ClearNotifyPrefForTest(person string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.notify, person)
}

// ClearTestSentForTest removes the test-send rate-limit entry for a person
// (test: the 502 case runs after the 429 case in the same process). It
// exists only for tests.
func (s *Server) ClearTestSentForTest(person string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.notifyTestSent, person)
}

// LoadPolicyForTest loads a policy state from the config (for tests).
func LoadPolicyForTest(c *config.Config) (*policyState, error) {
	texts, present, err := readModelTexts(c)
	if err != nil || present != 3 {
		return nil, fmt.Errorf("model texts: %d of 3 present: %v", present, err)
	}
	// The agents are the enrolled agents of the state file.
	stored, serr := loadStateDoc(c.StateFile)
	if serr != nil {
		return nil, serr
	}
	_, enrolled := loadEnrollments(stored.Enrollments, stored.EnrolledAgents, fallbackLogger)
	return loadPolicy(c, enrolledAgentsSorted(enrolled), texts, fallbackLogger)
}

// PolicyStateForTest returns the in-memory policy state (a copy of the
// struct; the compiled model is shared, which is all the test needs: it
// swaps the whole struct and restores the original afterwards). It exists
// only for the supervisor-narrowing test.
func (s *Server) PolicyStateForTest() *policyState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ps
}

// SetPolicyTextForTest replaces the policy in force with the given text
// (test: dropping a removed agent from a named rule). It locks the
// server, calls setPolicyTextLocked and returns its error.
func (s *Server) SetPolicyTextForTest(text string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.setPolicyTextLocked(text)
}

// RoleOfForTest returns the role of a person under the policy in force
// ("owner", "admin" or "member"); the recovery owner is an owner too. It
// exists only for the roles tests.
func (s *Server) RoleOfForTest(person string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.roleOf(person)
}

// OwnerBaselineVersionForTest returns the version of the owner baseline
// is the last policy an owner signed, or the policy in force
// when there is none yet. It exists only for the baseline tests.
func (s *Server) OwnerBaselineVersionForTest() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ownerBaselineVersion
}

// PolicyVersionForTest returns the version of the policy in force. It
// exists only for the baseline tests.
func (s *Server) PolicyVersionForTest() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ps == nil {
		return 0
	}
	return s.ps.version
}

// WriteStateForTest writes the state file (the owner baseline version is
// part of it). It exists only for the baseline tests.
func (s *Server) WriteStateForTest() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writeState()
}

// SetAgentDecisionTestHookForTest installs the test hook that runs in
// handleAgentDecision between the first locked check block and the
// signature verification (the tests); the hook must not take s.mu.
func (s *Server) SetAgentDecisionTestHookForTest(h func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.agentDecisionTestHook = h
}

// InstallSessionForTest installs a session for the given person (the
// race tests drive session-only endpoints such as the deny endpoint
// without going through the sign-in flow). The session token is returned
// for use as the value of the aja_session cookie.
func (s *Server) InstallSessionForTest(person string) string {
	token := "test-session-" + person
	sum := sha256.Sum256([]byte(token))
	s.mu.Lock()
	defer s.mu.Unlock()
	exp := s.Now().Add(time.Hour)
	s.sessions[hex.EncodeToString(sum[:])] = session{person: person, expires: exp, signedInAt: s.Now(), lastSeen: s.Now()}
	return token
}

// RequestSnapshotForTest is one stored request as RequestsSnapshotForTest
// copied it under the server's lock. It exists only for tests.
type RequestSnapshotForTest struct {
	State       string
	Certificate string
	K8s         bool
}

// RequestsSnapshotForTest copies the state, certificate and kind of every
// stored request under the server's own lock, so the caller never reads a
// record the server may be writing (the tests: a record must never be
// approved without its certificate). It exists only for tests.
func (s *Server) RequestsSnapshotForTest() []RequestSnapshotForTest {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]RequestSnapshotForTest, 0, len(s.requests))
	for _, rec := range s.requests {
		out = append(out, RequestSnapshotForTest{State: string(rec.state), Certificate: rec.certificate, K8s: rec.k8sGrant != nil})
	}
	return out
}

// K8sCleanedForTest reports whether the record's cluster objects are gone
// (the tests: a record whose AccessGrant delete failed must not be
// marked cleaned until a later sweep succeeds). It exists only for tests.
func (rec *request) K8sCleanedForTest() bool { return rec.k8sCleaned }

// PeriodicK8sCleanupForTest runs one pass of periodicK8sCleanup
// synchronously (the tests: the cleanup sweep retries the AccessGrant
// delete of a revoked operator-mode request). It exists only for tests.
func (s *Server) PeriodicK8sCleanupForTest() { s.periodicK8sCleanup() }

// CharterSnapshotForTest is one charter and the state of every request of
// its workers, copied in one acquisition of the server's lock. It exists
// only for tests.
type CharterSnapshotForTest struct {
	State    string
	Requests map[string]string // request ID -> stored state
}

// CharterSnapshotForTest copies the charter's state and the stored state of
// its workers' requests under a single acquisition of s.mu (the test:
// no locked reader may see a revoked charter while a worker's request is
// still approved, because endCharterLocked never releases the lock). It
// exists only for tests.
func (s *Server) CharterSnapshotForTest(charterID string) CharterSnapshotForTest {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := CharterSnapshotForTest{Requests: map[string]string{}}
	ch, ok := s.charters[charterID]
	if !ok {
		return out
	}
	out.State = string(ch.State)
	for id, rec := range s.requests {
		if sup, _, ok := workerOf(rec.agentName); ok && sup == ch.Supervisor {
			out.Requests[id] = string(rec.state)
		}
	}
	return out
}

// SetApplyStepHookForTest installs the applyProposal step hook (for
// the tests): it is called before each write step of an apply with the step's
// name ("version_file", "policy_file", "history", "state"); an error from
// it stands for a failed write of that step, a panic for a crash at that
// point. The hook is removed when the test ends.
func SetApplyStepHookForTest(t interface{ Cleanup(func()) }, hook func(step string) error) {
	applyStepHook = hook
	t.Cleanup(func() { applyStepHook = nil })
}

// SetConnectorForTest replaces the connector of the given kind (tests swap
// in an AWS connector whose STS client trusts a fake server's certificate).
func (s *Server) SetConnectorForTest(k connector.Kind, c connector.Connector) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.connectors[k] = c
}

// SealedAWSForTest returns the sealed AWS credentials of the request.
func (rec *request) SealedAWSForTest() string { return rec.awsSealed }

// RenameRequestAgentForTest changes the stored requesting agent of a request
// (a worker cannot create an AWS request, so tests rename one).
func (s *Server) RenameRequestAgentForTest(id, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests[id].agentName = name
	s.requests[id].agentInst = ""
}

// SetCASignerForTest replaces the SSH CA signer (a signer that
// fails). It exists only for tests; call it with the server idle.
func (s *Server) SetCASignerForTest(signer ssh.Signer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.caKey = signer
}

// SetAuditObserverForTest calls f with the event name after each audit
// entry is written (what the state file says at that moment).
// It exists only for tests; call it with the server idle.
func (s *Server) SetAuditObserverForTest(f func(event string)) {
	s.audit.SetPublisher(func(ev AuditEvent) { f(ev.Event) })
}

// AddApprovalForTest records an approval by person on a pending request
// without deciding it (the state a crash leaves). It exists
// only for tests.
func (s *Server) AddApprovalForTest(id, person string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.requests[id]
	rec.approvals = append(rec.approvals, requestApproval{Person: person, At: s.Now().Unix()})
}

// LogSink collects log output safely for concurrent writers (tests).
type LogSink struct {
	mu sync.Mutex
	b  bytes.Buffer
}

// Write implements io.Writer.
func (l *LogSink) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

// String returns everything written so far.
func (l *LogSink) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// Lines returns the log lines written so far.
func (l *LogSink) Lines() []string {
	out := strings.TrimSuffix(l.String(), "\n")
	if out == "" {
		return nil
	}
	return strings.Split(out, "\n")
}

// NewLogSink returns a JSON logger that writes to the returned sink.
func NewLogSink() (*slog.Logger, *LogSink) {
	sink := &LogSink{}
	return NewLogger(sink, "json"), sink
}

// SetStateWriteObserverForTest calls f after every state file write. It
// exists only for tests; call it with the server idle.
func (s *Server) SetStateWriteObserverForTest(f func()) { s.stateWritten = f }

// RecompilePolicyForTest recompiles the policy model in place (no version
// bump), as the agent-remove path does.
func (s *Server) RecompilePolicyForTest() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recompilePolicyTextLocked(s.ps.text)
}

// PolicyMovedForTest reports what the create paths' re-check says.
func (s *Server) PolicyMovedForTest(rec *request) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.policyMovedLocked(rec)
}

// SweepFailedOperatorGrantsForTest runs one pass of the failed-operator-
// grant cleanup synchronously.
func (s *Server) SweepFailedOperatorGrantsForTest() {
	s.sweepFailedOperatorGrants()
}

// SetCharterPolicyVersionForTest sets the policy version a charter was made
// for.
func (s *Server) SetCharterPolicyVersionForTest(id string, v int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.charters[id].PolicyVersion = v
}

// WorkerCharterForTest is workerCharterLocked under the lock.
func (s *Server) WorkerCharterForTest(name string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.workerCharterLocked(name)
}

// FailOperatorGrantForTest calls failOperatorGrant for one request, as the
// operator sweep does (without s.mu).
func (s *Server) FailOperatorGrantForTest(id, code string) {
	s.mu.Lock()
	rec := s.requests[id]
	s.mu.Unlock()
	if rec != nil {
		s.failOperatorGrant(rec, code)
	}
}

// SetSiteLookupForTest replaces the resolver of the web UI webhooks (the
// dial-time lookup). Call it before the server handles traffic.
func (s *Server) SetSiteLookupForTest(f func(ctx context.Context, host string) ([]netip.Addr, error)) {
	s.site.lookup = f
}

// SiteAttentionForTest returns siteAttentionLocked(person) under s.mu.
func (s *Server) SiteAttentionForTest(person string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.siteAttentionLocked(person)
}

// PublishForTest publishes ev to the webhook dispatcher as an audit event
// would be.
func (s *Server) PublishForTest(ev AuditEvent) {
	s.hooks.publish(ev)
	s.slack.publish(ev)
}

// SetSlackBaseForTest points the Slack client at a fake API and shortens the
// Retry-After unit. The production host is a constant; only a test calls this.
func (s *Server) SetSlackBaseForTest(base string, retryUnit time.Duration) {
	s.slack.mu.Lock()
	s.slack.base = base
	s.slack.retryUnit = retryUnit
	s.slack.mu.Unlock()
}

// SlackPostPlainForTest queues a plain Slack message of a group.
func (s *Server) SlackPostPlainForTest(group, title, click, body string) {
	s.slack.postPlain(group, title, click, body)
}

// NTFYTargetsForTest returns the persons and whether each is sent to ntfy and
// to Slack, as the ntfy sender would.
func (s *Server) NTFYTargetsForTest(persons ...string) map[string][2]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string][2]bool{}
	for _, t := range s.ntfyTargets(persons) {
		out[t.Person] = [2]bool{t.URL != "", t.Slack}
	}
	return out
}

// SlackDMForTest queues a direct message the way the ntfy sender does.
func (s *Server) SlackDMForTest(person, title, click, body string) {
	s.ntfyPost([]ntfyTarget{{Person: person, Slack: true}}, title, click, "default", body)
}

// FastWebhookBackoffs shortens the pauses between webhook delivery attempts
// (1 s, 2 s, 4 s, 8 s in production) to 1 ms for the rest of the test. It
// changes a package variable, so a test that calls it must not be parallel.
func FastWebhookBackoffs(t interface {
	Helper()
	Cleanup(func())
}) {
	t.Helper()
	old := webhookBackoffs
	webhookBackoffs = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond, time.Millisecond}
	t.Cleanup(func() { webhookBackoffs = old })
}

// AllowRateForTest spends one token of the shared per-IP limiter of ip.
func (s *Server) AllowRateForTest(ip string) bool { return s.allowRate(ip, 1000) }

// SweepInactiveAgentsForTest runs one pass of the inactivity sweep
// synchronously (the tests need a fixed number of sweeps without
// waiting for the sweeper's ticker). It exists only for the tests.
func (s *Server) SweepInactiveAgentsForTest() {
	s.sweepInactiveAgents()
}

// SweepPoolAgentsForTest runs one pass of the pool lifetime sweep.
func (s *Server) SweepPoolAgentsForTest() { s.sweepPoolAgents() }

// OIDCAttemptKeysForTest returns the keys the outstanding login attempts
// are stored under. The key of an attempt is the SHA-256 of its state, so
// the state (the browser's bearer token) is never kept in the server's
// memory. It exists only for the tests.
func (s *Server) OIDCAttemptKeysForTest() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.oidc.attempts))
	for k := range s.oidc.attempts {
		out = append(out, k)
	}
	return out
}

// SessionViaForTest reports how the session of the given cookie value was
// created: "oidc" for an OIDC sign-in, "passkey" for a passkey sign-in. It
// returns "" when there is no such session. It exists only for the tests.
func (s *Server) SessionViaForTest(token string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	se, ok := s.sessions[s.sessionKey(token)]
	if !ok {
		return ""
	}
	if se.via == "" {
		return "passkey"
	}
	return se.via
}

// SafeNextForTest returns the page safeNext keeps ("" when the value is
// not a page of this server). It exists only for the tests.
func SafeNextForTest(n string) string { return safeNext(n) }

// LoadConfigForTest loads a config file (test-only entry point for the
// passkey-scope tests, which build their own minimal config on a temp dir).
func LoadConfigForTest(path string) (*config.Config, error) {
	return config.Load(path)
}

// BootstrapApprovalForTest reports, under the same rules the approval
// handler uses, whether person's approval is the bootstrap approval of the
// proposal. Test-only entry point so the
// tests can exercise the bootstrap exception without a full approval round
// trip.
func (s *Server) BootstrapApprovalForTest(id, person string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.proposals[id]
	if !ok {
		return false
	}
	return s.isBootstrapApproval(rec, person)
}

// PolicyTextForTest returns the current policy text (the tests of the agent
// lifecycle rewrite it to drop a removed agent from a named rule).
func (s *Server) PolicyTextForTest() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ps == nil {
		return ""
	}
	return s.ps.text
}

// RetireNameForTest puts a name on the permanent retired list.
func (s *Server) RetireNameForTest(name, kind string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.retireNameLocked(name, kind, "test")
}

// ReleaseNameForTest takes a name off the retired list. Production code has
// no such call: only tests of incarnations, which bring a name back, use it.
func (s *Server) ReleaseNameForTest(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := s.retiredNames[:0:0]
	for _, r := range s.retiredNames {
		if !strings.EqualFold(r.Name, name) {
			kept = append(kept, r)
		}
	}
	s.retiredNames = kept
}

// PoolNameInUseForTest reports whether a pool may not generate the name.
func (s *Server) PoolNameInUseForTest(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.nameInUseForPoolLocked(name)
}

// RetiredNamesForTest lists the retired names.
func (s *Server) RetiredNamesForTest() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, r := range s.retiredNames {
		out = append(out, r.Name)
	}
	return out
}

// SetSyncDirHookForTest installs a hook told every directory fsynced after a
// rename.
func SetSyncDirHookForTest(f func(dir string)) { syncDirHook.Store(&f) }

// WriteFileAtomicForTest and WriteBytesAtomicForTest expose the atomic
// writers.
func WriteFileAtomicForTest(path string, v any) error { return writeFileAtomic(path, v) }
func WriteBytesAtomicForTest(path string, b []byte) error {
	return writeBytesAtomic(path, b)
}

// AcquireStateLockForTest takes the state lock on dir (waiting every retry
// while it is held elsewhere), logging through logf; it returns the release.
func AcquireStateLockForTest(dir string, retry time.Duration, logf func(string, ...any)) (func(), error) {
	l, err := acquireStateLock(dir, logf, nil, retry)
	if err != nil {
		return nil, err
	}
	return l.release, nil
}

// SetReadyProbeForTest sets the limit and the hook of the /readyz probe.
func (s *Server) SetReadyProbeForTest(limit time.Duration, hook func()) {
	s.readyMu.Lock()
	defer s.readyMu.Unlock()
	s.readyProbeLimit, s.readyProbeHook = limit, hook
}

// SetExitFuncForTest replaces the process exit of a fatal state write.
func (s *Server) SetExitFuncForTest(f func(int)) { s.exitFn = f }

// MustWriteStateForTest and MustWritePasskeysForTest run the fatal writers.
func (s *Server) MustWriteStateForTest() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mustWriteState("test write")
}
func (s *Server) MustWritePasskeysForTest() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mustWritePasskeysLocked("test write")
}

// PersistNotifyPrefForTest sets a person's ntfy channel and saves the state.
func (s *Server) PersistNotifyPrefForTest(person, server, topic, token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.notify[person] = &notifyPref{Server: server, Topic: topic, Token: token}
	return s.writeState()
}

// NtfyPostForTest sends one push to person through the queued path.
func (s *Server) NtfyPostForTest(person, title, body string) {
	s.mu.Lock()
	targets := s.ntfyTargets([]string{person})
	s.mu.Unlock()
	s.ntfyPost(targets, title, "", "default", body)
}

// The tests break the state file on purpose in many places; a fatal write
// must not end the test binary. A test of the exit sets the server's exitFn.
func init() { defaultExit = func(int) {} }

// AcquireFencedLockForTest takes the state lock on dir and returns the fence
// check and a function that drops the lock without clearing the token (a lost
// lease: the process lives on, the lock is gone).
func AcquireFencedLockForTest(dir string, logf func(string, ...any)) (check func() error, drop func(), err error) {
	l, err := acquireStateLock(dir, logf, nil, 200*time.Millisecond)
	if err != nil {
		return nil, nil, err
	}
	return l.check, func() { l.f.Close() }, nil
}

// AcquireStateLockStopForTest waits for the state lock until stop closes. It
// returns the error of the wait, and releases the lock when it got it.
func AcquireStateLockStopForTest(dir string, retry time.Duration, stop <-chan struct{}) error {
	l, err := acquireStateLock(dir, func(string, ...any) {}, stop, retry)
	if err == nil {
		l.release()
	}
	return err
}

// RulesTextForTest turns a policy text of the 0.3 single-file form (teams,
// roles and approver settings with the rules) into the Rules text of its
// rules. It is a plain function a test calls where it writes a Rules
// proposal in the old form: the call is visible in the test, and a test
// that is about teams, roles or governance proposes the People text instead.
// A text that is already a Rules text is returned as it is.
func RulesTextForTest(text string) string {
	f, perr := policy.Parse([]byte(text))
	if perr != nil {
		return text
	}
	legacy := false
	for _, b := range f.Blocks {
		if b.Name == "group" || b.Name == "roles" {
			legacy = true
		}
		if b.Name == "settings" {
			for _, a := range b.Attrs {
				if a.Name == "policy_approvers" {
					legacy = true
				}
			}
		}
	}
	if !legacy {
		return text
	}
	return string(policy.FormatRules(policy.PolicyFromAST(f)))
}

// SetAWSDriftForTest changes the server's view of one AWS account the way an
// edit of the Targets text would (the account's SAML provider ARN, and the
// ARN of one role when roleARN is not empty), so a test can check what the
// server does when the account differs from the one a request was approved
// for.
func (s *Server) SetAWSDriftForTest(account, samlProviderARN, role, roleARN string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	aws := *s.tv().AWS
	accounts := map[string]awsconn.Account{}
	for k, v := range aws.Accounts {
		accounts[k] = v
	}
	acct := accounts[account]
	if samlProviderARN != "" {
		acct.SAMLProviderARN = samlProviderARN
	}
	if roleARN != "" {
		roles := map[string]awsconn.Role{}
		for k, v := range acct.Roles {
			roles[k] = v
		}
		r := roles[role]
		r.ARN = roleARN
		roles[role] = r
		acct.Roles = roles
	}
	accounts[account] = acct
	aws.Accounts = accounts
	v := *s.tv()
	v.AWS = &aws
	s.tvp.Store(&v)
}

// FlushRefusalWindowsForTest writes the summaries of the refusal windows that
// are over, as the sweep does.
func (s *Server) FlushRefusalWindowsForTest() { s.flushRefusalWindows() }

// CharterPushesForTest is how many charter pushes passed the coalescing.
func (s *Server) CharterPushesForTest() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.charterPushes
}

// ChartersForTest is the number of charters the state holds.
func (s *Server) ChartersForTest() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.charters)
}

// AuditRefusalForTest runs one refusal through the coalescer.
func (s *Server) AuditRefusalForTest(ev AuditEvent, code string) { s.auditRefusal(ev, code) }

// SetRefusalCapForTest lowers the cap of live coalescer keys.
func (s *Server) SetRefusalCapForTest(n int) {
	s.mu.Lock()
	s.refusalCapTest = n
	s.mu.Unlock()
}

// ApplyPasskeyAdditionsForTest puts every pending passkey addition in force
// at once, as if an owner had approved each (the tests that add a second
// passkey and then sign in with it).
func (s *Server) ApplyPasskeyAdditionsForTest() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, a := range s.passkeyAdds {
		if s.applyPasskeyAdditionLocked(a, "test") {
			n++
		}
	}
	return n
}

// SetSessionIdleForTest changes how long a session may be idle (the tests
// that move the clock by hours or days keep their sessions alive with it).
func (s *Server) SetSessionIdleForTest(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessionIdle = d
}

// SweepPasskeyAdditionsForTest runs one pass of the passkey addition sweep.
func (s *Server) SweepPasskeyAdditionsForTest() { s.sweepPasskeyAdditions() }

// SlackPruneForTest runs the removal of the messages of requests that are
// gone, once.
func (s *Server) SlackPruneForTest() { s.slack.prune() }

// ConnectorTablesForTest returns the identity of the connector table and of
// the Kubernetes cluster table, so a test can see that a Targets apply
// replaced them as wholes.
func (s *Server) ConnectorTablesForTest() (table, clusters uintptr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	table = reflect.ValueOf(s.connectors).Pointer()
	clusters = reflect.ValueOf(s.k8sClusters).Pointer()
	return
}

// HostNamesForTest lists the hosts the server reads its ssh targets from.
func (s *Server) HostNamesForTest() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for n := range s.tv().Hosts {
		out = append(out, n)
	}
	return out
}

// ProposalOwnerNeededForTest says whether the stored proposal needs the
// signature of an owner.
func (s *Server) ProposalOwnerNeededForTest(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.proposals[id]
	return ok && s.ownerSignatureNeeded(rec)
}

// ExpireProposalForTest moves the clock of one proposal: it was created that
// many seconds ago.
func (s *Server) ExpireProposalForTest(id string, secondsAgo int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec, ok := s.proposals[id]; ok {
		rec.Proposal.Created -= secondsAgo
		rec.Proposal.Expires -= secondsAgo
	}
}

// ProposalPeopleDraftForTest returns the compiled People text of a stored
// proposal (nil when the proposal is not stored or has no draft). The
// bootstrap tests read it to see that checking the bootstrap exception does
// not change the stored draft.
func (s *Server) ProposalPeopleDraftForTest(id string) *policy.PeopleDoc {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.proposals[id]
	if !ok || rec.Draft == nil {
		return nil
	}
	return rec.Draft.People
}

// ApplyTextForTest makes the given text of the model the text in force, as an
// apply of a proposal would, without the approvals (a test that is about what
// happens after a change of the People or the Targets text). The text must
// compile with the other two. It bumps the model version.
func (s *Server) ApplyTextForTest(name, text string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.applyProposal(&policyProposalRecord{
		Proposal: PolicyProposal{ID: "test_" + name, TextName: name, BaseVersion: s.ps.version, Text: text, Summary: "test"},
	}, []string{})
}

var _ = policy.TextRules

// SetSubmitTestHook installs a hook that runs, without s.mu, between the
// policy snapshot and the locked insertion of the request submission
// handlers.
func (s *Server) SetSubmitTestHook(h func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.submitTestHook = h
}

// SetPolicyTextHookForTest replaces the function that compiles a policy text
// in setPolicyTextLocked and recompilePolicyTextLocked (nil restores the
// real one).
func (s *Server) SetPolicyTextHookForTest(h func(text string) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.policyTextLocked = h
}

// PasskeyCountForTest returns the number of stored passkeys.
func (s *Server) PasskeyCountForTest() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.passkeys)
}

// SetSessionTestHook installs the hook that runs at the end of requireSession.
func (s *Server) SetSessionTestHook(h func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessionTestHook = h
}

// SetVerifyTestHook installs the hook that runs after a passkey assertion is
// verified and before the lock that applies it.
func (s *Server) SetVerifyTestHook(h func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.verifyTestHook = h
}

// DropSessionsForTest ends every session.
func (s *Server) DropSessionsForTest() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions = make(map[string]session)
}

// RemovePasskeyForTest removes a passkey from memory.
func (s *Server) RemovePasskeyForTest(credID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var kept []passkey.Passkey
	for _, pk := range s.passkeys {
		if pk.CredentialID != credID {
			kept = append(kept, pk)
		}
	}
	s.passkeys = kept
}

// ReplacePasskeyKeyForTest swaps the public key of a stored passkey.
func (s *Server) ReplacePasskeyKeyForTest(credID, spki string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.passkeys {
		if s.passkeys[i].CredentialID == credID {
			s.passkeys[i].PublicKeySPKI = spki
		}
	}
}

// PauseForTest pauses new requests the way a person's pause does, without the
// passkey: for tests that need the paused state but not the pause flow.
func (s *Server) PauseForTest(by, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pause = &statePause{By: by, Since: s.Now().Unix(), Reason: reason}
	s.pauseRev++
	_ = s.writeState()
}

// ResumeForTest lifts the pause without the passkey.
func (s *Server) ResumeForTest() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pause = nil
	s.pauseRev++
	_ = s.writeState()
}

// SweepCARotationForTest runs the background step that completes a switched
// rotation once the retiring key's certificates have expired.
func (s *Server) SweepCARotationForTest() { s.sweepCARotation() }

// CertSignerFingerprintForTest signs a certificate with the key that signs now
// (the same sshca.Build call the issue paths make) and returns the
// fingerprint of the CA key that signed it.
func (s *Server) CertSignerFingerprintForTest() (string, error) {
	s.mu.Lock()
	key := s.caKey
	s.mu.Unlock()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", err
	}
	res, err := sshca.Build(key, sp, &sshca.Grant{
		ID: "carot", Principal: "deploy@web1", Address: "192.0.2.10:22", TTL: 60,
		KeyFP: ssh.FingerprintSHA256(sp), Digest: make([]byte, 32),
	}, s.Now(), nil)
	if err != nil {
		return "", err
	}
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(res.Certificate))
	if err != nil {
		return "", err
	}
	cert, ok := parsed.(*ssh.Certificate)
	if !ok {
		return "", errors.New("not a certificate")
	}
	return ssh.FingerprintSHA256(cert.SignatureKey), nil
}

// NoteCertExpiryForTest records the expiry of a certificate as the issue paths
// do.
func (s *Server) NoteCertExpiryForTest(t time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.noteCertExpiryLocked(t)
}

// StageAndSwitchForTest (review proof only): the real caStageLocked and
// caSwitchLocked under s.mu, with a fresh next signer (as a configured
// ca_next_key_file would give), as the handlers do after the passkey.
func (s *Server) StageAndSwitchForTest(owner string) error {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	sg, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := &caStep{current: ssh.FingerprintSHA256(s.caKey.PublicKey()), next: ssh.FingerprintSHA256(sg.PublicKey()), nextSigner: sg}
	if _, _, _, e := s.caStageLocked(owner, st); e != nil {
		return errors.New(e.message)
	}
	if _, _, _, e := s.caSwitchLocked(owner); e != nil {
		return errors.New(e.message)
	}
	return nil
}

// AgentLabelsForTest returns the labels the named agent carries now.
func (s *Server) AgentLabelsForTest(name string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.agentLabelsLocked(name)
}

// LabelsForTest returns the labels the agent had when it made the request.
func (rec *request) LabelsForTest() []string { return rec.labels }

// SetEnrollmentLabelsForTest replaces the stored labels of a pending
// enrollment (not its signed document), to test the refusal of a mismatch.
func (s *Server) SetEnrollmentLabelsForTest(id string, labels []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enrollments[id].Labels = labels
}

// LabelsOfEnrollmentDocForTest exposes labelsOfEnrollmentDoc.
func LabelsOfEnrollmentDocForTest(doc []byte) ([]string, bool) { return labelsOfEnrollmentDoc(doc) }

// SweepWeeklyReportForTest runs one weekly-report check (test hook).
func (s *Server) SweepWeeklyReportForTest() { s.sweepWeeklyReport() }

// SetReportPushForTest replaces the sender of the weekly push (test hook).
func (s *Server) SetReportPushForTest(f func(persons []string, title, click, body string)) {
	s.mu.Lock()
	s.reportPush = f
	s.mu.Unlock()
}

// ReportLastWeekForTest returns the week the weekly push last recorded.
func (s *Server) ReportLastWeekForTest() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reportLastWeek
}

// PoolInstCountForTest is the size of the incarnation to pool map.
func (s *Server) PoolInstCountForTest() int {
	s.poolRT.instMu.RLock()
	defer s.poolRT.instMu.RUnlock()
	return len(s.poolRT.inst)
}

// TombstoneCountForTest is the number of kept tombstones.
func (s *Server) TombstoneCountForTest() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.removedAgents)
}

// SetPoolNonceMaxForTest lowers the cap of unspent join nonces and returns the
// function that restores it.
func SetPoolNonceMaxForTest(n int) (restore func()) {
	old := poolNonceMax
	poolNonceMax = n
	return func() { poolNonceMax = old }
}

// PoolNonceLiveForTest reports whether the join nonce is still unspent.
func (s *Server) PoolNonceLiveForTest(nonce string) bool {
	s.poolRT.mu.Lock()
	defer s.poolRT.mu.Unlock()
	_, ok := s.poolRT.nonces[nonce]
	return ok
}

// setPolicyTextLocked compiles the policy text against the current agents
// (enrolled ones included) and replaces the policy in force (version + 1, rules file
// and history updated). The text is a Rules text, or a policy text of the 0.3
// single-file form, of which the rules are taken. Test-only: no production
// path moves the version this way. Called through s.policyTextLocked, which a
// test may replace (agents_test.go). Caller holds s.mu.
func (s *Server) setPolicyTextLocked(text string) error {
	if s.policyTextLocked != nil {
		return s.policyTextLocked(text)
	}
	// A text of the 0.3 form (teams, roles, approver settings with the
	// rules) sets the People text too, the way the migration reads it: the
	// fixture says what the whole model is, and nothing is dropped.
	texts := s.ps.texts
	if f, perr := policy.Parse([]byte(text)); perr == nil {
		legacy := false
		for _, b := range f.Blocks {
			if b.Name == "group" || b.Name == "roles" {
				legacy = true
			}
		}
		if legacy {
			var sso []policy.SSOEntry
			if s.ps.people != nil {
				sso = s.ps.people.SSO
			}
			split := policy.SplitLegacy(policy.PolicyFromAST(f), sso, s.ps.targets)
			texts = texts.With(policy.TextPeople, split.People)
			text = split.Rules
		}
	}
	text = RulesTextForTest(text)
	texts = texts.With(policy.TextRules, text)
	m, errs := policy.CompileModel(texts, modelOptions(s.cfg, s.enrolledAgentsLocked()))
	if len(errs) > 0 {
		return fmt.Errorf("policy compile: %d error(s): %w", len(errs), errs[0])
	}
	p := m.Policy
	newVersion := s.ps.version + 1
	for _, n := range modelTextNames {
		if err := writeBytesAtomic(policyVersionFilePath(s.cfg.ModelHistoryDir(n), newVersion), []byte(texts.Get(n))); err != nil {
			return err
		}
	}
	entry := policyHistoryEntry{
		Version:    newVersion,
		AppliedAt:  s.Now().Unix(),
		AppliedBy:  []string{},
		ProposalID: "agent_remove",
	}
	newHistory := append(append([]policyHistoryEntry(nil), s.ps.history...), entry)
	if err := s.writePolicyHistory(newHistory); err != nil {
		return err
	}
	for _, n := range []string{policy.TextPeople, policy.TextRules} {
		if err := writeBytesAtomic(s.cfg.ModelFile(n), []byte(texts.Get(n))); err != nil {
			_ = s.writePolicyHistory(s.ps.history)
			return err
		}
	}
	_ = p
	s.ps.version = newVersion
	s.ps.install(texts, m)
	s.modelGen++
	s.ps.appliedAt = entry.AppliedAt
	s.ps.appliedBy = entry.AppliedBy
	s.ps.history = newHistory
	// The owner baseline does not move here: only a proposal
	// that an owner signed moves it, so that no path outside the proposal
	// flow can move the checkpoint.
	return nil
}

// discardLogger returns a logger that drops every record.
func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// testLogWriter writes log output to the test log.
type testLogWriter struct{ t *testing.T }

func (w testLogWriter) Write(p []byte) (int, error) {
	w.t.Logf("%s", p)
	return len(p), nil
}
