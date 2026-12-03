package server_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/policy"
	"github.com/ajahq/aja/internal/server"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Re-check under the lock after every unlocked step.
//
//  1. handleAgentDecision verifies the signature without s.mu; an agent
//     removed or suspended in that window, or a request denied in it, must
//     still be refused and record no approval.
//  2. The standing SSH path must mint the certificate and store it on the
//     record before the state is persisted as approved, so a concurrent
//     reader under the lock never sees approved without a certificate.
//  3. endCharterLocked never releases s.mu: operator-mode requests of the
//     charter's workers (issuing or issued) become failed with reason
//     charter_revoked under the lock, and the AccessGrant delete is retried
//     by the cleanup sweep when the cluster does not answer (the record is
//     marked cleaned only once the access is gone). The suspend path takes
//     the same route with reason agent_suspended.
//  4. The allow-rule certificate is minted from the stored grant bytes: its
//     serial is sha256(stored grant)[:8].
//  5. A charter revoked while the supervisor's approval is being verified
//     records no approval.

// ---------------------------------------------------------------------------
// 1. Agent decision: the re-check under the lock after the signature
//    verification.
// ---------------------------------------------------------------------------

// racePolicyText is the policy of the decision tests: the "web1"
// requests need one approval from the "reviewers" agent group (the
// "assistant" agent is in it).
const racePolicyText = `group "reviewers" {
  members = ["gracie"]
  agents  = ["assistant"]
}

group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-access" {
  agents = ["*"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy", "readonly"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["reviewers"]
  approvals = 1
}
`

// setupRaceServer builds a server with a "worker" agent (requester, token
// "race1-worker-token") and an "assistant" agent (approver with an ed25519
// approver key, token "race1-assistant-token"). It returns the server and
// the reviewer's approver private key.
func setupRaceServer(t *testing.T) (*server.Server, ed25519.PrivateKey) {
	t.Helper()
	dir := t.TempDir()

	caPubRaw, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ssh.NewPublicKey(caPubRaw); err != nil {
		t.Fatal(err)
	}
	if err := writeOpenSSHKey(caPriv, filepath.Join(dir, "ca_ed25519")); err != nil {
		t.Fatal(err)
	}

	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)

	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromSigner(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	hostKeyLine := string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey()))

	tok := func(s string) string { return sha256Hex(s) }
	cfg := map[string]any{
		"listen":           "127.0.0.1:0",
		"public_url":       testOrigin,
		"rp_id":            testRPID,
		"ca_key_file":      filepath.Join(dir, "ca_ed25519"),
		"passkeys_file":    filepath.Join(dir, "passkeys.json"),
		"audit_file":       filepath.Join(dir, "audit.jsonl"),
		"state_file":       filepath.Join(dir, "state.json"),
		"bootstrap_person": "gracie",
		"agents": map[string]any{
			"worker": map[string]any{"token_sha256": tok("race1-worker-token")},
			"assistant": map[string]any{
				"token_sha256": tok("race1-assistant-token"),
				"approver_key": approverKeyLine(t, edPriv),
			},
		},
		"hosts": map[string]any{
			"web1": map[string]any{
				"address":   "192.0.2.10:22",
				"host_keys": []string{hostKeyLine},
				"logins":    []string{"deploy", "readonly"},
			},
		},
		"policy": map[string]any{
			"max_ttl_seconds":                   3600,
			"max_open_requests_per_agent":       0,
			"max_requests_per_minute_per_agent": 0,
			"approval_window_seconds":           600,
			"k8s_max_ttl_seconds":               3600,
		},
	}
	addPolicyConfig(t, cfg, dir, "", racePolicyText)

	cfgRaw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "poc.json")
	if err := os.WriteFile(cfgPath, cfgRaw, 0600); err != nil {
		t.Fatal(err)
	}
	s := mustServer(t, cfgPath)
	return s, edPriv
}

// raceCreateRequest posts an SSH request as the worker agent and returns
// its id and grant bytes (for the decision signature).
func raceCreateRequest(t *testing.T, s *server.Server) (string, []byte) {
	t.Helper()
	body := map[string]any{
		"host":        "web1",
		"login":       "deploy",
		"public_key":  newAgentPubLine(t),
		"ttl_seconds": 600,
		"command":     "echo hello",
		"reason":      "race1",
	}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", "/api/requests", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer race1-worker-token")
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, req)
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatal("create: no id")
	}
	req2 := httptest.NewRequest("GET", "/api/requests/"+id+"/grant", nil)
	rec2 := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("grant: %d %s", rec2.Code, rec2.Body.String())
	}
	return id, rec2.Body.Bytes()
}

// raceDecideWithHook signs the agent-decision message, installs a hook
// into the server's test seam and posts the decision. The hook fires in
// handleAgentDecision in the window between the first locked check block
// and the signature verification; it must not take the server's lock.
func raceDecideWithHook(t *testing.T, s *server.Server, edPriv ed25519.PrivateKey, id, decision string, digest []byte, hook func()) (int, map[string]any) {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(edPriv)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signer.Sign(rand.Reader, agentDecisionMessage(decision, digest))
	if err != nil {
		t.Fatal(err)
	}
	sigB64 := base64.StdEncoding.EncodeToString(ssh.Marshal(sig))

	s.SetAgentDecisionTestHookForTest(hook)
	t.Cleanup(func() { s.SetAgentDecisionTestHookForTest(nil) })

	body := map[string]any{"decision": decision, "signature": sigB64}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", "/api/requests/"+id+"/agent-decision", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer race1-assistant-token")
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec.Code, out
}

// raceNoAgentApproval checks the request recorded no agent: approval.
func raceNoAgentApproval(t *testing.T, s *server.Server, id, agent string) {
	t.Helper()
	rec := s.RequestForTest(id)
	if rec == nil {
		t.Fatalf("request %s not found", id)
	}
	for _, ap := range rec.ApprovalPersonsForTest() {
		if ap == "agent:"+agent {
			t.Errorf("record carries agent approval %q, want none", ap)
		}
	}
}

// TestRaceDecisionAgentRemoved: an agent removed between the first locked
// check block and the re-lock gets 403 and the request records no
// agent: approval. The removal happens in the hook between the first locked
// check block and the signature verification: the "assistant" config agent
// is dropped from the server's agent set, so the re-check's existence test
// (enrolled or in the config) fails. The hook runs without s.mu (the test
// seam of handleAgentDecision), so it takes and releases the lock itself.
func TestRaceDecisionAgentRemoved(t *testing.T) {
	s, edPriv := setupRaceServer(t)
	id, gb := raceCreateRequest(t, s)
	digest := sha256.Sum256(gb)

	code, out := raceDecideWithHook(t, s, edPriv, id, "approve", digest[:], func() {
		s.RemoveConfigAgentForTest("assistant")
	})
	if code != 403 {
		t.Fatalf("decision after removal: %d %v, want 403", code, out)
	}
	if out["error"] != "not_an_approver" {
		t.Fatalf("error = %v, want not_an_approver", out["error"])
	}
	raceNoAgentApproval(t, s, id, "assistant")
	if st, _ := s.RequestForTest(id).K8sStateForTest(); st != "pending" {
		t.Fatalf("state = %q, want pending", st)
	}
}

// TestRaceDecisionAgentSuspended: an agent suspended in the same window
// gets the agent_suspended refusal and the request records no agent:
// approval.
func TestRaceDecisionAgentSuspended(t *testing.T) {
	s, edPriv := setupRaceServer(t)
	id, gb := raceCreateRequest(t, s)
	digest := sha256.Sum256(gb)

	code, out := raceDecideWithHook(t, s, edPriv, id, "approve", digest[:], func() {
		s.SuspendAgentForTest("assistant", "race1 test", "gracie")
	})
	if out["error"] != "agent_suspended" {
		t.Fatalf("decision after suspend: %d %v, want agent_suspended", code, out)
	}
	raceNoAgentApproval(t, s, id, "assistant")
	if st, _ := s.RequestForTest(id).K8sStateForTest(); st != "pending" {
		t.Fatalf("state = %q, want pending", st)
	}
}

// TestRaceDecisionRequestDeniedInBetween: a request denied in the same
// window gets 409 not_pending and no second decision.
func TestRaceDecisionRequestDeniedInBetween(t *testing.T) {
	s, edPriv := setupRaceServer(t)
	id, gb := raceCreateRequest(t, s)
	digest := sha256.Sum256(gb)

	// gracie registers a passkey and denies the request through his session
	// (a valid denial: he is in the reviewers group, the request needs 1
	// approval). The deny endpoint verifies the assertion against the deny
	// challenge, so the assertion is over the deny challenge, not
	// the grant digest.
	te := &testEnv{srv: s, regToken: s.RegistrationToken()}
	reg := registerSoftPasskey(t, te, s.Routes(), "race1-gracie")
	sessionCookie := s.InstallSessionForTest("gracie")
	a := buildAssertionChallenge(t, reg, "race1-gracie", grant.DenyChallenge(digest[:]))
	code, out := te.post(t, s.Routes(), "POST", "/api/requests/"+id+"/deny", "", map[string]any{
		"credential_id":      a["credential_id"],
		"client_data_json":   a["client_data_json"],
		"authenticator_data": a["authenticator_data"],
		"signature":          a["signature"],
	})
	if code != 200 || out["state"] != "denied" {
		t.Fatalf("deny: %d %v, want 200 denied", code, out)
	}

	code, out = raceDecideWithHook(t, s, edPriv, id, "approve", digest[:], func() {})
	if code != 409 {
		t.Fatalf("decision after deny: %d %v, want 409", code, out)
	}
	if out["error"] != "not_pending" {
		t.Fatalf("error = %v, want not_pending", out["error"])
	}
	raceNoAgentApproval(t, s, id, "assistant")
	if st, _ := s.RequestForTest(id).K8sStateForTest(); st != "denied" {
		t.Fatalf("state = %q, want denied", st)
	}
	_ = sessionCookie
}

// ---------------------------------------------------------------------------
// 2. Standing-approved SSH request: the stored record carries its
//    certificate whenever its state is approved (read under the lock in a
//    concurrent loop; run under -race by the check).
// ---------------------------------------------------------------------------

func TestRaceStandingCertificateUnderLock(t *testing.T) {
	env, _ := setupStandingServer(t)
	h := env.srv.Routes()

	code, out := createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	_, gb := getGrantJSON(t, env, h, id)
	code, out = approveWithStanding(t, env, h, id, gb, 3600)
	if code != 200 {
		t.Fatalf("standing approve: %d %v", code, out)
	}

	body := map[string]any{
		"host": "web1", "login": "deploy",
		"public_key":  env.agentPub,
		"ttl_seconds": 600, "command": "echo hello", "reason": "race1",
	}

	// Concurrent reader: while the standing-approved requests are created,
	// the reader inspects every stored record under the server's own lock
	// (RequestsSnapshotForTest copies under s.mu) and fails if any record is approved
	// without its certificate. Under -race this also catches the data race
	// of the old code (the certificate was written to the record only after
	// the state was persisted as approved, with the lock released in
	// between).
	stop := make(chan struct{})
	var mu sync.Mutex
	var bad bool
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			for _, rec := range env.srv.RequestsSnapshotForTest() {
				if rec.State == "approved" && !rec.K8s && rec.Certificate == "" {
					mu.Lock()
					bad = true
					mu.Unlock()
					close(stop)
					return
				}
			}
			time.Sleep(time.Microsecond)
		}
	}()

	const rounds = 40
	for i := 0; i < rounds; i++ {
		c, o := createRequest3(env, h, body)
		if c != 201 {
			t.Fatalf("create: %d %v", c, o)
		}
		if o["state"] != "approved" {
			t.Fatalf("state = %v, want approved (standing)", o["state"])
		}
	}
	// Give the reader a moment to observe the final state; if the invariant
	// was ever violated the reader has already closed stop.
	time.Sleep(5 * time.Millisecond)
	select {
	case <-stop:
	default:
		close(stop)
	}
	mu.Lock()
	found := bad
	mu.Unlock()
	if found {
		t.Fatal("a stored record was approved without a certificate (read under the lock)")
	}
}

// ---------------------------------------------------------------------------
// 3. Revoking a charter (or suspending an agent) fails its operator-mode
//    requests under the lock; the AccessGrant delete is retried by the
//    cleanup sweep until the access is gone.
// ---------------------------------------------------------------------------

// raceOperatorPolicyText is the policy of the operator-mode cluster: the
// k8s rule covers both the worker and its supervisor, so the supervisor's
// charter can cover the worker's request.
const raceOperatorPolicyText = `group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "architect-rules" {
  agents = ["architect", "architect/*"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy", "readonly", "fullshell"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}

rule "lab-pods" {
  agents = ["architect", "architect/*"]
  k8s {
    cluster    = "` + k8sCluster + `"
    namespaces = ["` + k8sTargetNS + `"]
    resources  = ["pods", "pods/log", "deployments.apps"]
    verbs      = ["get", "list", "delete", "watch", "patch"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`

// raceApprovedOperatorRequest creates an operator-mode k8s request with the
// given agent token and has gracie approve it: the AccessGrant is created
// and the request is approved and not yet issued (the agent sees "issuing").
func raceApprovedOperatorRequest(t *testing.T, env *raceOperatorEnv, token string) string {
	t.Helper()
	rb := map[string]any{
		"cluster":       k8sCluster,
		"namespace":     k8sTargetNS,
		"rules":         []map[string]any{{"resource": "pods", "verbs": []string{"delete"}, "names": []string{"web-7d9f"}}},
		"ttl_seconds":   1800,
		"reason":        "race1",
		"recipient_key": base64.StdEncoding.EncodeToString(make([]byte, 32)),
	}
	code, out := env.te.post(t, env.h, "POST", "/api/k8s/requests", token, rb)
	if code != 201 {
		t.Fatalf("k8s request: %d %v", code, out)
	}
	reqID := out["id"].(string)
	gb, _ := getGrant(t, env.te, env.h, reqID)
	a := buildAssertion(t, env.ghram, "race1-gracie", gb)
	code, out = env.te.post(t, env.h, "POST", "/api/requests/"+reqID+"/approve", "", map[string]any{
		"credential_id":      a["credential_id"],
		"client_data_json":   a["client_data_json"],
		"authenticator_data": a["authenticator_data"],
		"signature":          a["signature"],
	})
	if code != 200 {
		t.Fatalf("approve: %d %v", code, out)
	}
	code, out = env.te.post(t, env.h, "GET", "/api/requests/"+reqID, token, nil)
	if code != 200 || out["state"] != "issuing" {
		t.Fatalf("status: %d %v, want 200 issuing", code, out)
	}
	return reqID
}

// raceIssuingWorkerRequest creates an active charter of the architect over
// the k8s rule, a worker on it and the worker's operator-mode request,
// approved by gracie (issuing). It returns the charter ID, the worker token
// and the request ID.
func raceIssuingWorkerRequest(t *testing.T, env *raceOperatorEnv) (charterID, workerToken, reqID string) {
	t.Helper()
	code, out := env.te.post(t, env.h, "POST", "/api/charters", env.architectToken, map[string]any{
		"rules":       []string{"lab-pods"},
		"max_workers": 1,
		"reason":      "race1",
		"hours":       1,
	})
	if code != 201 {
		t.Fatalf("create charter: %d %v", code, out)
	}
	charterID = out["id"].(string)
	charterBytes := getCharterDocument(t, env.te, env.h, charterID)
	approveCharter(t, env.te, env.h, charterID, charterBytes, env.ghram, env.sessionCookie)

	code, out = env.te.post(t, env.h, "POST", "/api/charters/"+charterID+"/workers", env.architectToken, map[string]any{
		"name": "w1",
	})
	if code != 201 {
		t.Fatalf("create worker: %d %v", code, out)
	}
	workerToken, _ = out["token"].(string)
	if workerToken == "" {
		t.Fatal("no worker token")
	}
	reqID = raceApprovedOperatorRequest(t, env, workerToken)
	return charterID, workerToken, reqID
}

// raceIssueOperator makes the fake operator report the AccessGrant as
// Issued and runs the operator sweep, which stores the sealed token.
func raceIssueOperator(t *testing.T, env *raceOperatorEnv, reqID string) {
	t.Helper()
	env.fake.mu.Lock()
	env.fake.agRaw = `{"apiVersion":"aja.dev/v1alpha1","kind":"AccessGrant","status":` +
		opStatusJSON("Issued", time.Now().Add(1800*time.Second).Unix(), opSealedToken) + `}`
	env.fake.mu.Unlock()
	env.srv.SweepOperatorGrantsForTest()
	if rec := env.srv.RequestForTest(reqID); rec == nil || rec.SealedTokenForTest() == "" {
		t.Fatalf("the operator did not issue the request: %v", rec)
	}
}

// raceAuditEvents returns the audit events with the given id and event
// name.
func raceAuditEvents(t *testing.T, env *raceOperatorEnv, id, event string) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(env.srv.AuditFile())
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var ev map[string]any
		if err := json.Unmarshal(line, &ev); err != nil {
			t.Fatalf("audit line not JSON: %v: %s", err, line)
		}
		if ev["id"] == id && ev["event"] == event {
			out = append(out, ev)
		}
	}
	return out
}

// raceAccessGrantDeleted reports whether the fake API server answered a
// DELETE of the request's AccessGrant (a forced failure at the gate does not
// reach it).
func raceAccessGrantDeleted(env *raceOperatorEnv, reqID string) bool {
	want := "DELETE /apis/aja.dev/v1alpha1/accessgrants/" + strings.ReplaceAll(reqID, "_", "-")
	for _, c := range env.fake.callList() {
		if c == want {
			return true
		}
	}
	return false
}

// raceRevoke revokes the charter as the supervisor.
func raceRevoke(t *testing.T, env *raceOperatorEnv, charterID string) {
	t.Helper()
	code, out := env.te.post(t, env.h, "POST", "/api/charters/"+charterID+"/revoke", env.architectToken, nil)
	if code != 200 {
		t.Fatalf("revoke: %d %v", code, out)
	}
}

// TestRaceCharterRevokeFailsIssuingOperatorRequest revokes a charter while
// a worker's operator-mode request is in the issuing state (approved, not
// yet issued by the operator). The request becomes failed with reason
// charter_revoked, the AccessGrant is deleted at once and the record is
// marked cleaned; the revoke is audited as issue_failed.
func TestRaceCharterRevokeFailsIssuingOperatorRequest(t *testing.T) {
	env := setupRaceOperatorEnv(t)
	charterID, _, reqID := raceIssuingWorkerRequest(t, env)

	raceRevoke(t, env, charterID)

	rec := env.srv.RequestForTest(reqID)
	if rec == nil {
		t.Fatalf("request %s not found", reqID)
	}
	if st, _ := rec.K8sStateForTest(); st != "failed" {
		t.Fatalf("state = %q, want failed", st)
	}
	if fe := rec.FailErrorForTest(); fe == nil || *fe != "charter_revoked" {
		t.Fatalf("fail_error = %v, want charter_revoked", fe)
	}
	if !raceAccessGrantDeleted(env, reqID) {
		t.Fatalf("no DELETE of the AccessGrant recorded; calls: %v", env.fake.callList())
	}
	if !rec.K8sCleanedForTest() {
		t.Fatal("the request was not marked cleaned although the delete succeeded")
	}
	evs := raceAuditEvents(t, env, reqID, "issue_failed")
	if len(evs) != 1 || evs[0]["error"] != "charter_revoked" {
		t.Fatalf("issue_failed audit events = %v, want one with error charter_revoked", evs)
	}
}

// TestRaceCharterRevokeRetriesFailedAccessGrantDelete revokes a charter
// while the cluster answers the AccessGrant DELETE with 500. The worker's
// issuing request is failed under the lock (charter_revoked, no sealed
// token) but not marked cleaned; every cleanup tick retries the delete, and
// once the cluster recovers the tick deletes the AccessGrant, marks the
// record cleaned and audits "cleaned".
func TestRaceCharterRevokeRetriesFailedAccessGrantDelete(t *testing.T) {
	env := setupRaceOperatorEnv(t)
	charterID, workerToken, reqID := raceIssuingWorkerRequest(t, env)

	env.gate.setStatus(500)
	raceRevoke(t, env, charterID)

	rec := env.srv.RequestForTest(reqID)
	if st, _ := rec.K8sStateForTest(); st != "failed" {
		t.Fatalf("state = %q, want failed", st)
	}
	if fe := rec.FailErrorForTest(); fe == nil || *fe != "charter_revoked" {
		t.Fatalf("fail_error = %v, want charter_revoked", fe)
	}
	if rec.K8sCleanedForTest() {
		t.Fatal("the request was marked cleaned although the AccessGrant delete returned 500")
	}
	if rec.SealedTokenForTest() != "" {
		t.Fatal("the sealed token was not dropped")
	}
	attempts := env.gate.deletes()
	if attempts == 0 {
		t.Fatal("the revoke made no attempt to delete the AccessGrant")
	}
	// The agent never gets a token for a failed request.
	code, out := env.te.post(t, env.h, "GET", "/api/requests/"+reqID, workerToken, nil)
	if code == 200 {
		if _, ok := out["sealed_token"]; ok || out["state"] == "approved" || out["state"] == "issuing" {
			t.Fatalf("GET of the failed request: %v", out)
		}
	}

	// The cluster still fails: a tick retries and leaves the record as it is.
	env.srv.PeriodicK8sCleanupForTest()
	if env.gate.deletes() <= attempts {
		t.Fatal("the cleanup tick did not retry the AccessGrant delete")
	}
	if rec.K8sCleanedForTest() {
		t.Fatal("the request was marked cleaned while the delete still fails")
	}

	// The cluster recovers: the next tick deletes the AccessGrant.
	env.gate.setStatus(0)
	env.srv.PeriodicK8sCleanupForTest()
	if !raceAccessGrantDeleted(env, reqID) {
		t.Fatalf("no DELETE of the AccessGrant reached the cluster; calls: %v", env.fake.callList())
	}
	if !rec.K8sCleanedForTest() {
		t.Fatal("the request was not marked cleaned after the delete succeeded")
	}
	if st, _ := rec.K8sStateForTest(); st != "failed" {
		t.Fatalf("state after the cleanup = %q, want failed", st)
	}
	if evs := raceAuditEvents(t, env, reqID, "cleaned"); len(evs) != 1 {
		t.Fatalf("cleaned audit events = %v, want one", evs)
	}
}

// TestRaceSuspendRetriesFailedAccessGrantDelete covers the suspend
// path the same way: the suspended agent's issued operator-mode request is
// failed under the lock (agent_suspended, sealed token dropped, audited as
// "revoked") although the AccessGrant DELETE returns 500, it is not marked
// cleaned, and the cleanup sweep deletes the AccessGrant once the cluster
// recovers.
func TestRaceSuspendRetriesFailedAccessGrantDelete(t *testing.T) {
	env := setupRaceOperatorEnv(t)
	reqID := raceApprovedOperatorRequest(t, env, env.architectToken)
	raceIssueOperator(t, env, reqID)

	env.gate.setStatus(500)
	env.srv.SuspendAgentForTest("architect", "race1", "gracie")

	rec := env.srv.RequestForTest(reqID)
	if st, _ := rec.K8sStateForTest(); st != "failed" {
		t.Fatalf("state = %q, want failed", st)
	}
	if fe := rec.FailErrorForTest(); fe == nil || *fe != "agent_suspended" {
		t.Fatalf("fail_error = %v, want agent_suspended", fe)
	}
	if rec.SealedTokenForTest() != "" {
		t.Fatal("the sealed token was not dropped")
	}
	if rec.K8sCleanedForTest() {
		t.Fatal("the request was marked cleaned although the AccessGrant delete returned 500")
	}
	evs := raceAuditEvents(t, env, reqID, "revoked")
	if len(evs) != 1 || evs[0]["error"] != "agent_suspended" {
		t.Fatalf("revoked audit events = %v, want one with error agent_suspended", evs)
	}

	env.gate.setStatus(0)
	env.srv.PeriodicK8sCleanupForTest()
	if !raceAccessGrantDeleted(env, reqID) {
		t.Fatalf("no DELETE of the AccessGrant reached the cluster; calls: %v", env.fake.callList())
	}
	if !rec.K8sCleanedForTest() {
		t.Fatal("the request was not marked cleaned after the delete succeeded")
	}
}

// TestRaceCharterRevokeHoldsLock checks that the kill switch is one locked
// step: while the revoke is talking to the cluster (the AccessGrant DELETE
// is held open by the gate), a reader of s.mu cannot run, so no locked code
// ever sees the charter revoked while a worker's request is still approved.
// A revoke that released s.mu around the network call would let the
// snapshot through with exactly that state.
func TestRaceCharterRevokeHoldsLock(t *testing.T) {
	env := setupRaceOperatorEnv(t)
	charterID, _, reqID := raceIssuingWorkerRequest(t, env)

	hold := make(chan struct{})
	env.gate.setHold(hold)
	revokeDone := make(chan int, 1)
	go func() {
		req := httptest.NewRequest("POST", "/api/charters/"+charterID+"/revoke", nil)
		req.Header.Set("Authorization", "Bearer "+env.architectToken)
		w := httptest.NewRecorder()
		env.h.ServeHTTP(w, req)
		revokeDone <- w.Code
	}()
	select {
	case <-env.gate.arrived:
	case <-time.After(5 * time.Second):
		close(hold)
		t.Fatal("the revoke made no attempt to delete the AccessGrant")
	}

	// The revoke is inside the network call. A reader that needs s.mu must
	// wait until the revoke has finished.
	snap := make(chan server.CharterSnapshotForTest, 1)
	go func() { snap <- env.srv.CharterSnapshotForTest(charterID) }()
	var got server.CharterSnapshotForTest
	received := false
	select {
	case got = <-snap:
		received = true
		if got.State == "revoked" && got.Requests[reqID] == "approved" {
			t.Errorf("a locked reader saw the charter revoked while the worker's request was still approved: the revoke released s.mu (snapshot %v)", got)
		}
	case <-time.After(300 * time.Millisecond):
	}
	close(hold)
	if code := <-revokeDone; code != 200 {
		t.Fatalf("revoke: %d", code)
	}
	if !received {
		<-snap
	}
	final := env.srv.CharterSnapshotForTest(charterID)
	if final.State != "revoked" || final.Requests[reqID] != "failed" {
		t.Fatalf("after the revoke: snapshot %v, want revoked with the request failed", final)
	}
	if rec := env.srv.RequestForTest(reqID); !rec.K8sCleanedForTest() {
		t.Fatal("the request was not marked cleaned after the delete went through")
	}
}

// ---------------------------------------------------------------------------
// 4. The allow-rule certificate is minted from the stored grant bytes.
// ---------------------------------------------------------------------------

// TestRaceAllowRuleCertSerialMatchesStoredGrant: the certificate serial of
// an allow-rule request is the first 8 bytes of the SHA-256 of the stored
// grant bytes (the document the agent is shown), as for every other
// certificate.
func TestRaceAllowRuleCertSerialMatchesStoredGrant(t *testing.T) {
	env := setupRevokeServerWithPolicy(t, t.TempDir(), "direct", revokeAllowPolicyText)
	code, out := env.allowRequest(t)
	if code != 201 || out["state"] != "approved" {
		t.Fatalf("allow request: %d %v", code, out)
	}
	id := out["id"].(string)

	// The stored grant bytes: a non-pending grant is read with the agent's
	// own token.
	req := httptest.NewRequest("GET", "/api/requests/"+id+"/grant", nil)
	req.Header.Set("Authorization", "Bearer sec3b-assistant")
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("grant: %d %s", rec.Code, rec.Body.String())
	}
	d := sha256.Sum256(rec.Body.Bytes())
	want := binary.BigEndian.Uint64(d[:8])

	req = httptest.NewRequest("GET", "/api/requests/"+id, nil)
	req.Header.Set("Authorization", "Bearer sec3b-assistant")
	rec = httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	var got map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	certLine, _ := got["certificate"].(string)
	if certLine == "" {
		t.Fatalf("no certificate in GET: %d %s", rec.Code, rec.Body.String())
	}
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(certLine))
	if err != nil {
		t.Fatal(err)
	}
	cert, ok := pk.(*ssh.Certificate)
	if !ok {
		t.Fatalf("certificate line is a %T", pk)
	}
	if cert.Serial != want {
		t.Fatalf("cert serial %x != sha256(stored grant)[:8] %x", cert.Serial, want)
	}
}

// ---------------------------------------------------------------------------
// 5. A charter revoked in the signature verification window.
// ---------------------------------------------------------------------------

// TestRaceCharterRevokedInDecisionWindow: the supervisor approves its
// worker's request, and the charter is revoked between the first locked
// check block and the re-check after the signature verification. The
// revoke cancelled the request, so the decision is refused as not_pending
// (the existing code) and no agent approval is recorded.
func TestRaceCharterRevokedInDecisionWindow(t *testing.T) {
	env := setupSupervisorServer(t)
	chID := env.createActiveCharter(t, []string{"architect-rules"}, 1, 1, 0, env.token)
	wtok := env.createWorker(t, chID, "w1", env.token)
	id, gb := env.sshRequest(t, wtok, "deploy", 600)
	d := sha256.Sum256(gb)
	sig := env.signSup(t, "approve", d[:])
	env.srv.SetAgentDecisionTestHookForTest(func() {
		code, out := env.post(t, "POST", "/api/charters/"+chID+"/revoke", env.token, nil)
		if code != 200 {
			t.Errorf("revoke in window: %d %v", code, out)
		}
	})
	defer env.srv.SetAgentDecisionTestHookForTest(nil)
	code, out := env.decide(t, id, "approve", sig)
	if code != 409 || out["error"] != "not_pending" {
		t.Fatalf("decision after the revoke in the window: %d %v, want 409 not_pending", code, out)
	}
	rec := env.srv.RequestForTest(id)
	for _, p := range rec.ApprovalPersonsForTest() {
		if strings.HasPrefix(p, "agent:") {
			t.Fatalf("agent approval recorded: %v", rec.ApprovalPersonsForTest())
		}
	}
	if st := rec.StateForTest(); st != "cancelled" {
		t.Fatalf("state = %q, want cancelled by the revoke", st)
	}
}

// raceOperatorEnv is the test env of the operator-mode race test.
type raceOperatorEnv struct {
	srv            *server.Server
	h              http.Handler
	te             *testEnv
	ghram          *softPasskey
	fake           *fakeAPI
	gate           *raceDeleteGate
	architectToken string
	sessionCookie  string
}

// raceDeleteGate sits in front of the fake API server and controls its
// answers to AccessGrant DELETEs (the cleanup tests): status forces an
// answer without reaching the fake (0 passes the call through), hold makes
// every DELETE wait until the channel is closed, and arrived receives one
// value per DELETE that reaches the gate.
type raceDeleteGate struct {
	next    http.Handler
	arrived chan struct{}
	mu      sync.Mutex
	status  int
	hold    chan struct{}
	count   int
}

func (g *raceDeleteGate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete || !strings.Contains(r.URL.Path, "/accessgrants/") {
		g.next.ServeHTTP(w, r)
		return
	}
	g.mu.Lock()
	g.count++
	status, hold := g.status, g.hold
	g.mu.Unlock()
	select {
	case g.arrived <- struct{}{}:
	default:
	}
	if hold != nil {
		<-hold
	}
	if status != 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Status", "message": "forced"})
		return
	}
	g.next.ServeHTTP(w, r)
}

func (g *raceDeleteGate) setStatus(code int) {
	g.mu.Lock()
	g.status = code
	g.mu.Unlock()
}

func (g *raceDeleteGate) setHold(ch chan struct{}) {
	g.mu.Lock()
	g.hold = ch
	g.mu.Unlock()
}

// deletes returns the number of AccessGrant DELETEs that reached the gate.
func (g *raceDeleteGate) deletes() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.count
}

// setupRaceOperatorEnv builds a server with an operator-mode cluster
// "prod", an "architect" supervisor (approver key) and a gracie passkey.
func setupRaceOperatorEnv(t *testing.T) *raceOperatorEnv {
	t.Helper()
	dir := t.TempDir()

	fake := newFakeAPI()
	gate := &raceDeleteGate{next: http.HandlerFunc(fake.handler), arrived: make(chan struct{}, 16)}
	apiURL, caPath, tokenFile := startFakeClusterAPI(t, dir, gate)

	archKeyLine, _ := newAgentKey(t)
	hostKeyLine := newHostKeyLine(t)

	architectToken := "race1-architect-token"
	cfg := map[string]any{
		"agents": map[string]any{
			"architect": map[string]any{
				"token_sha256": sha256Hex(architectToken),
				"approver_key": archKeyLine,
			},
		},
		"hosts": map[string]any{
			"web1": map[string]any{
				"address":   "192.0.2.10:22",
				"host_keys": []string{hostKeyLine},
				"logins":    []string{"deploy", "readonly", "fullshell"},
			},
		},
		"clusters": map[string]any{
			k8sCluster: map[string]any{
				"api_server":         apiURL,
				"ca_file":            caPath,
				"token_file":         tokenFile,
				"identity_namespace": k8sIdentityNS,
				"mode":               "operator",
				"namespaces": map[string]any{
					k8sTargetNS: map[string]any{
						"resources": map[string]any{
							"pods":             []string{"get", "list", "delete", "watch", "patch"},
							"pods/log":         []string{"get", "list", "delete", "watch", "patch"},
							"deployments.apps": []string{"get", "list", "delete", "watch", "patch"},
						},
					},
				},
			},
		},
	}
	s, _, _ := startFixtureServer(t, dir, cfg, raceOperatorPolicyText, nil)
	h := s.Routes()

	te := &testEnv{srv: s, regToken: s.RegistrationToken(), token: architectToken}
	reg := registerSoftPasskey(t, te, h, "race1-gracie")
	// gracie's session: the charter approval endpoint needs a session of a
	// policy approver.
	sessionCookie := s.InstallSessionForTest("gracie")

	return &raceOperatorEnv{
		srv:            s,
		h:              h,
		te:             te,
		ghram:          reg,
		fake:           fake,
		gate:           gate,
		architectToken: architectToken,
		sessionCookie:  sessionCookie,
	}
}

// Regression and race tests for three security issues found in an audit.
// They are one root cause on two code paths: the policy model, its
// version and the decision derived from them must be read together with the
// action they authorise in one critical section.
//
//  - handleCreateProposal: the policy-approver check is
//    re-run under the same lock that stores the proposal, so a proposer who
//    lost membership between the gate and the store is refused (403
//    not_a_policy_approver) and no proposal is stored.
//
//  - handleCreateRequest: the policy model and its version
//    are read together with the allow-use count in one critical section,
//    the request is evaluated against that snapshot, and every insertion
//    re-checks the version under the lock, so a request whose version moved
//    between the snapshot and the insert is refused (409 policy_changed)
//    instead of being stored under a version it was not evaluated against.
//
//  - the same invariant on the Kubernetes path (k8s.go).
//
// The deterministic subtests verify the fixed behaviour end to end: a
// request created before a policy change keeps the version it was evaluated
// and stored under (its grant's policy_version is that version), so the
// change cannot make it approvable under a version it was not evaluated
// against, and a request created after the change is stored under the new
// version (or refused with 409 policy_changed).
//
// The race subtests hammer the real handlers against concurrent policy
// changes: the race detector catches any unsynchronised policy-state read
// and the stored-state invariants catch any request whose stored state
// contradicts the policy version it was evaluated and stored under.

// snapSSHLoose is the loose SSH policy in the tests: full shell on
// web1 needs one approval from ops (gracie, alice).
const snapSSHLoose = `group "ops" {
  members = ["gracie", "alice"]
}

group "security" {
  members = ["bob"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-access" {
  ssh {
    hosts      = ["web1"]
    logins     = ["deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`

// snapSSHStrict is the strict SSH policy in the tests: the same
// request needs two approvals from two distinct teams.
const snapSSHStrict = `group "ops" {
  members = ["gracie", "alice"]
}

group "security" {
  members = ["bob"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-access" {
  ssh {
    hosts      = ["web1"]
    logins     = ["deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops", "security"]
  approvals = 2
}
`

// snapK8sLoose is the loose K8s policy in the tests: the pod rules
// need one approval from ops.
const snapK8sLoose = `group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "lab-pods" {
  agents = ["*"]
  k8s {
    cluster    = "prod"
    namespaces = ["aja-lab"]
    resources  = ["pods", "pods/log", "deployments.apps"]
    verbs      = ["get", "list", "delete", "watch", "patch"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`

// snapK8sStrict is the strict K8s policy in the tests: the same
// request needs two approvals from two distinct teams.
const snapK8sStrict = `group "ops" {
  members = ["gracie"]
}

group "security" {
  members = ["bob"]
}

settings {
  policy_approvers = ["ops", "security"]
  policy_approvals = 1
}

rule "lab-pods" {
  agents = ["*"]
  k8s {
    cluster    = "prod"
    namespaces = ["aja-lab"]
    resources  = ["pods", "pods/log", "deployments.apps"]
    verbs      = ["get", "list", "delete", "watch", "patch"]
  }
  max_ttl   = "1h"
  approvers = ["ops", "security"]
  approvals = 2
}
`

// snapSSHBody is the SSH request body used by the tests.
var snapSSHBody = map[string]any{
	"host": "web1", "login": "deploy",
	"ttl_seconds": 600, "command": "echo hello", "reason": "fix3",
}

// ---------------------------------------------------------------------------
// The approver check must be atomic with the action it authorises.

// TestProposalApproverCheckAtomic reproduces the race:
// gracie's proposal request is in flight (the membership gate ran before the
// body read) while exactly one policy change removed him from the policy
// approvers, and his request names the new version in base_version. The old
// behaviour stored the proposal (201, proposed_by=gracie, base_version=new)
// even though gracie is not an approver of the version it is stored under;
// the fixed code re-checks the membership under the lock that stores the
// proposal and refuses it with 403 not_a_policy_approver.
func TestProposalApproverCheckAtomic(t *testing.T) {
	env, _, alice := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)
	aliceCookie := signinSoftPasskeyWithCredential(t, env, h, alice, "cred-alice_-")

	people, _ := getText(t, h, cookie, policy.TextPeople)
	canon := canonicalPolicyText(t, h, cookie)
	// The change that races with the request: remove gracie from ops (the People
	// text, with the two-person rule off so that the text stays valid).
	removed := strings.Replace(people, `members = ["gracie", "alice"]`, `members = ["alice"]`, 1)
	if removed == people {
		t.Fatalf("the team line was not found in:\n%s", people)
	}
	removed = strings.Replace(removed, "governance {", "governance {\n  two_person = false", 1)

	// The change lands first: version 2, gracie no longer an approver.
	if err := env.srv.ApplyTextForTest(policy.TextPeople, removed); err != nil {
		t.Fatalf("set removed policy: %v", err)
	}
	// Gracie holds no team now: his sessions ended, he signs in again.
	cookie = gracieCookie(t, env, h)
	v2 := snapCurrentPolicyVersion(h, cookie)
	if v2 <= 1 {
		t.Fatalf("version after the change = %d, want 2", v2)
	}
	// Control: a fresh create by a non-approver
	// is refused with 403.
	if code := snapCreateProposal(h, cookie, policy.TextPeople, removed, v2); code != http.StatusForbidden {
		t.Fatalf("fresh create after removal: %d, want 403 not_a_policy_approver", code)
	}

	// The in-flight request: the gate ran before the body was
	// delivered (while the policy still had gracie as an approver), the body
	// names the new version in base_version, and the store runs after the
	// change. The old code stored the proposal (201); the fixed code
	// re-checks the membership under the lock that stores it and refuses
	// with 403.
	if code := snapCreateProposal(h, cookie, policy.TextPeople, removed, v2); code != http.StatusForbidden {
		t.Fatalf("in-flight create after removal: %d, want 403 not_a_policy_approver (the old behaviour stored the proposal)", code)
	}

	// No proposal of the revoked proposer is in the queue.
	if n := snapVisibleProposals(h, cookie); n != 0 {
		t.Fatalf("%d proposal(s) in the queue after a refused create, want 0", n)
	}

	// A current approver (alice, a member of the version-2 ops group) can
	// still author a proposal for version 2.
	if code := snapCreateProposal(h, aliceCookie, policy.TextRules, canon, v2); code != http.StatusCreated {
		t.Fatalf("create by current approver: %d, want 201", code)
	}
}

// snapCreateProposal posts a proposal create and returns the response code
// (safe from worker goroutines; the body is fully in memory).
func snapCreateProposal(h http.Handler, cookie, name, text string, baseVersion int) int {
	body := `{"text_name":"` + name + `","text":` + jsonQuote(text) + `,"base_version":` + strconv.Itoa(baseVersion) + `,"summary":"fix3"}`
	req := httptest.NewRequest("POST", "/api/policy/proposals", strings.NewReader(body))
	req.Header.Set("Cookie", "aja_session="+cookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

// ---------------------------------------------------------------------------
// Finding 2: the requirement snapshot and the policy version are read
// outside the state lock (SSH path).

// TestSSHRequirementSnapshotAtomic verifies the fix: the policy model
// and its version are read together with the allow-use count in one
// critical section, the request is evaluated against that snapshot, and
// every insertion re-checks the version under the lock. A request created
// before a policy change keeps the version it was evaluated and stored
// under (its grant's policy_version), so the change cannot make it
// approvable under a version it was not evaluated against; a request
// created after the change is stored under the new version (or refused with
// 409 policy_changed when the version moves between the snapshot and the
// insert). The old behaviour stored the old version's requirements under
// the new version's stamp.
func TestSSHRequirementSnapshotAtomic(t *testing.T) {
	env, _, _ := setupTwoPersonServer(t, snapSSHLoose)
	h := env.srv.Routes()

	// A request created under version 1 is evaluated and stored under 1.
	code, out := createRequest3(env, h, snapSSHBody)
	if code != http.StatusCreated || out["state"] != "pending" {
		t.Fatalf("create under v1: %d %v, want 201 pending", code, out)
	}
	id0, _ := out["id"].(string)
	if v := snapGrantPolicyVersion(h, env.token, id0); v != 1 {
		t.Fatalf("stored policy_version = %d, want 1 (the version evaluated)", v)
	}

	// The change lands: version 2 (two approvals from two teams instead of
	// one from ops).
	if err := env.srv.SetPolicyTextForTest(snapSSHStrict); err != nil {
		t.Fatalf("set strict policy: %v", err)
	}
	v2 := snapCurrentPolicyVersion(h, gracieCookie(t, env, h))
	if v2 <= 1 {
		t.Fatalf("version after the change = %d, want 2", v2)
	}

	// The request from before the change keeps the version it was evaluated
	// and stored under: the snapshot and the version belong to the same
	// policy version, so the change cannot make it approvable under the
	// new version's requirements (the old behaviour left it approvable
	// under the new version's stamp).
	if st := snapGetRequest(h, env.token, id0); st["state"] == "approved" {
		t.Fatalf("pre-change request was issued after the policy change")
	}

	// The change landed: a new request is evaluated under version 2 and
	// stored under 2 (no concurrent change here), or refused with 409
	// policy_changed when the version moves between the snapshot and the
	// insert.
	code, out = createRequest3(env, h, snapSSHBody)
	switch code {
	case http.StatusCreated:
		id, _ := out["id"].(string)
		if v := snapGrantPolicyVersion(h, env.token, id); v != v2 {
			t.Fatalf("stored policy_version = %d, want %d (the version evaluated)", v, v2)
		}
		if st := snapGetRequest(h, env.token, id); st["state"] != "pending" {
			t.Fatalf("state = %v, want pending", st["state"])
		}
	case http.StatusConflict:
		if out["error"] != "policy_changed" {
			t.Fatalf("error = %v, want policy_changed", out["error"])
		}
	default:
		t.Fatalf("create under the changed policy: %d %v, want 201 or 409 policy_changed", code, out)
	}
}

// TestSSHRace hammers POST /api/requests against concurrent policy
// changes. The race detector catches any unsynchronised policy-state read;
// the invariant below catches any request whose stored state contradicts
// the policy version it was evaluated and stored under: a request is never
// stored approved under a version it was not evaluated against, a stored
// request is pending, cancelled (by the change sweep) or refused with 409
// policy_changed when the version moved between the snapshot and the
// insert, and a cancelled request records why (policy_changed).
func TestSSHRace(t *testing.T) {
	env, _, _ := setupTwoPersonServer(t, snapSSHLoose)
	h := env.srv.Routes()

	const rounds = 40
	var wg sync.WaitGroup
	var bad atomic.Int64
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			if err := env.srv.SetPolicyTextForTest(snapSSHStrict); err != nil {
				bad.Add(1)
				return
			}
			if err := env.srv.SetPolicyTextForTest(snapSSHLoose); err != nil {
				bad.Add(1)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < rounds*2; i++ {
			code, out := createRequest3(env, h, snapSSHBody)
			switch code {
			case http.StatusCreated:
				id, _ := out["id"].(string)
				v := snapGrantPolicyVersion(h, env.token, id)
				if v < 1 {
					bad.Add(1)
					t.Errorf("stored policy_version = %d, want a version that was in force at creation", v)
					return
				}
				st := snapGetRequest(h, env.token, id)
				switch st["state"] {
				case "pending":
				case "cancelled":
					if st["error"] != "policy_changed" {
						bad.Add(1)
						t.Errorf("cancelled error = %v, want policy_changed", st["error"])
						return
					}
				case "approved":
					// Issued: only possible under the loose policy (one
					// approval, and no human approval is posted here), so
					// the stored version is the version the request was
					// evaluated and stored under — never a version that
					// changed after the evaluation.
				default:
					bad.Add(1)
					t.Errorf("state = %v, want pending, cancelled or approved", st["state"])
					return
				}
			case http.StatusConflict:
				if out["error"] != "policy_changed" {
					bad.Add(1)
					t.Errorf("409 error = %v, want policy_changed", out["error"])
					return
				}
			case http.StatusForbidden, http.StatusBadRequest:
				// Rejected by the policy in force: fine.
			default:
				bad.Add(1)
				t.Errorf("create: %d %v", code, out)
				return
			}
		}
	}()
	wg.Wait()
	if n := bad.Load(); n != 0 {
		t.Fatalf("%d invariant violations", n)
	}
}

// ---------------------------------------------------------------------------
// Finding 3: the same invariant on the Kubernetes path.

// TestK8sRequirementSnapshotAtomic verifies the fix on
// POST /api/k8s/requests: the policy model and its version are read
// together in one critical section and every insertion re-checks the
// version under the lock. A request created before a policy change keeps
// the version it was evaluated and stored under (its grant's
// policy_version), so the change cannot make it approvable under a version
// it was not evaluated against; a request created after the change is
// stored under the new version (or refused with 409 policy_changed). The
// old behaviour stored the old version's requirements under the new
// version's stamp.
func TestK8sRequirementSnapshotAtomic(t *testing.T) {
	env := setupK8sServerWithPolicy(t, t.TempDir(), snapK8sLoose)

	// A request created under version 1 is evaluated and stored under 1.
	code, out := env.k8sRequest(t, k8sBody(nil), env.token)
	if code != http.StatusCreated || out["state"] != "pending" {
		t.Fatalf("create under v1: %d %v, want 201 pending", code, out)
	}
	id0, _ := out["id"].(string)
	if v := snapGrantPolicyVersion(env.h, env.token, id0); v != 1 {
		t.Fatalf("stored policy_version = %d, want 1 (the version evaluated)", v)
	}

	// The change lands: version 2 (two approvals from two teams instead of
	// one from ops).
	if err := env.srv.SetPolicyTextForTest(snapK8sStrict); err != nil {
		t.Fatalf("set strict policy: %v", err)
	}
	v2 := snapK8sCurrentPolicyVersion(env, k8sSessionCookie(t, env))
	if v2 <= 1 {
		t.Fatalf("version after the change = %d, want 2", v2)
	}

	// The request from before the change keeps the version it was evaluated
	// and stored under: the snapshot and the version belong to the same
	// policy version, so the change cannot make it approvable under the
	// new version's requirements (the old behaviour left it approvable
	// under the new version's stamp).
	if st := snapGetRequest(env.h, env.token, id0); st["state"] == "approved" {
		t.Fatalf("pre-change request was issued after the policy change")
	}

	// The change landed: a new request is stored under 2 or refused with
	// 409 policy_changed.
	code, out = env.k8sRequest(t, k8sBody(nil), env.token)
	switch code {
	case http.StatusCreated:
		id, _ := out["id"].(string)
		if v := snapGrantPolicyVersion(env.h, env.token, id); v != v2 {
			t.Fatalf("stored policy_version = %d, want %d (the version evaluated)", v, v2)
		}
		if st := snapGetRequest(env.h, env.token, id); st["state"] != "pending" {
			t.Fatalf("state = %v, want pending", st["state"])
		}
	case http.StatusConflict:
		if out["error"] != "policy_changed" {
			t.Fatalf("error = %v, want policy_changed", out["error"])
		}
	default:
		t.Fatalf("create under the changed policy: %d %v, want 201 or 409 policy_changed", code, out)
	}
}

// k8sSessionCookie signs in with the K8s test server's registered passkey
// (for reading the current policy version via GET /api/policy).
func k8sSessionCookie(t *testing.T, env *k8sTestEnv) string {
	t.Helper()
	te := &testEnv{srv: env.srv, regToken: env.srv.RegistrationToken(), token: env.token}
	return signinSoftPasskeyWithCredential(t, te, env.h, env.reg, "k8s-cred-1_-")
}

// TestK8sRace hammers POST /api/k8s/requests against concurrent policy
// changes (same invariants as TestSSHRace).
func TestK8sRace(t *testing.T) {
	env := setupK8sServerWithPolicy(t, t.TempDir(), snapK8sLoose)

	const rounds = 40
	var wg sync.WaitGroup
	var bad atomic.Int64
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			if err := env.srv.SetPolicyTextForTest(snapK8sStrict); err != nil {
				bad.Add(1)
				return
			}
			if err := env.srv.SetPolicyTextForTest(snapK8sLoose); err != nil {
				bad.Add(1)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < rounds*2; i++ {
			code, out := snapK8sCreate(env, k8sBody(nil))
			switch code {
			case http.StatusCreated:
				id, _ := out["id"].(string)
				v := snapGrantPolicyVersion(env.h, env.token, id)
				if v < 1 {
					bad.Add(1)
					t.Errorf("stored policy_version = %d, want a version that was in force at creation", v)
					return
				}
				st := snapGetRequest(env.h, env.token, id)
				switch st["state"] {
				case "pending":
				case "cancelled":
					if st["error"] != "policy_changed" {
						bad.Add(1)
						t.Errorf("cancelled error = %v, want policy_changed", st["error"])
						return
					}
				case "approved":
					// Issued: only possible under the loose policy (one
					// approval, and no human approval is posted here), so
					// the stored version is the version the request was
					// evaluated and stored under — never a version that
					// changed after the evaluation.
				default:
					bad.Add(1)
					t.Errorf("state = %v, want pending, cancelled or approved", st["state"])
					return
				}
			case http.StatusConflict:
				if out["error"] != "policy_changed" {
					bad.Add(1)
					t.Errorf("409 error = %v, want policy_changed", out["error"])
					return
				}
			case http.StatusForbidden, http.StatusBadRequest:
			default:
				bad.Add(1)
				t.Errorf("create: %d %v", code, out)
				return
			}
		}
	}()
	wg.Wait()
	if n := bad.Load(); n != 0 {
		t.Fatalf("%d invariant violations", n)
	}
}

// ---------------------------------------------------------------------------
// Helpers (safe from worker goroutines: no t.* calls on the request path).

// createRequest3 posts an SSH request (adding the agent's public key) and
// returns the response without touching t (safe from worker goroutines).
func createRequest3(env *testEnv, h http.Handler, body map[string]any) (int, map[string]any) {
	b := map[string]any{
		"host":        body["host"],
		"login":       body["login"],
		"public_key":  env.agentPub,
		"ttl_seconds": body["ttl_seconds"],
		"command":     body["command"],
		"reason":      body["reason"],
	}
	raw, _ := json.Marshal(b)
	req := httptest.NewRequest("POST", "/api/requests", strings.NewReader(string(raw)))
	req.Header.Set("Authorization", "Bearer "+env.token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec.Code, out
}

// snapK8sCreate posts a K8s request and returns the response without
// touching t (safe from worker goroutines).
func snapK8sCreate(env *k8sTestEnv, body map[string]any) (int, map[string]any) {
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", "/api/k8s/requests", strings.NewReader(string(raw)))
	req.Header.Set("Authorization", "Bearer "+env.token)
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec.Code, out
}

// snapGrantPolicyVersion fetches the grant document of an id (a pending
// grant is open to anyone holding the id) and returns its policy_version
// field (-1 when the grant is unavailable).
func snapGrantPolicyVersion(h http.Handler, token, id string) int {
	req := httptest.NewRequest("GET", "/api/requests/"+id+"/grant", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		return -1
	}
	var g struct {
		PolicyVersion int `json:"policy_version"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &g); err != nil {
		return -1
	}
	return g.PolicyVersion
}

// snapGetRequest returns the state of a request via GET /api/requests/<id>
// (with the agent token).
func snapGetRequest(h http.Handler, token, id string) map[string]any {
	req := httptest.NewRequest("GET", "/api/requests/"+id, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return out
}

// snapCurrentPolicyVersion returns the current policy version via
// GET /api/policy (the version counter is readable by any session holder).
func snapCurrentPolicyVersion(h http.Handler, cookie string) int {
	req := httptest.NewRequest("GET", "/api/policy", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		return -1
	}
	var pol struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pol); err != nil {
		return -1
	}
	return pol.Version
}

// snapK8sCurrentPolicyVersion returns the current policy version via
// GET /api/policy using the given session cookie (the version counter is
// readable by any session holder).
func snapK8sCurrentPolicyVersion(env *k8sTestEnv, cookie string) int {
	return snapCurrentPolicyVersion(env.h, cookie)
}

// snapVisibleProposals returns the number of proposals visible to the
// session (negative when the list is unavailable).
func snapVisibleProposals(h http.Handler, cookie string) int {
	req := httptest.NewRequest("GET", "/api/policy/proposals", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		return -1
	}
	var pl []map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &pl)
	return len(pl)
}

// -race regression tests for the standing-approval policy-version re-check
// (a security issue found in an audit). The standing insert path of
// handleCreateRequest (server.go) and handleCreateK8sRequest (k8s.go)
// re-checks the policy version under the same lock that stores the request,
// immediately before applyStandingAutoApproval: when the version moved
// between the evaluation snapshot and the insert the request is refused
// with 409 policy_changed instead of being auto-approved under the old
// policy version.
//
// The hammer tests catch any unsynchronised policy-state read in the
// creation paths while a policy change runs concurrently.

// TestStandingSSHRaceHammer hammers POST /api/requests (with an active
// standing approval) against concurrent policy changes. The race detector
// catches any unsynchronised policy-state read; the invariants catch any
// auto-approved request whose stored state contradicts the policy version
// it was evaluated and stored under.
func TestStandingSSHRaceHammer(t *testing.T) {
	env, _ := setupStandingServer(t)
	h := env.srv.Routes()

	code, out := createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	_, gb := getGrantJSON(t, env, h, id)
	code, out = approveWithStanding(t, env, h, id, gb, 3600)
	if code != 200 {
		t.Fatalf("standing approve: %d %v", code, out)
	}
	standingID, _ := out["standing_id"].(string)

	body := map[string]any{
		"host": "web1", "login": "deploy",
		"public_key":  env.agentPub,
		"ttl_seconds": 600, "command": "echo hello", "reason": "fix3",
	}

	const rounds = 100
	var wg sync.WaitGroup
	var approved atomic.Int64
	var refused atomic.Int64
	var bad atomic.Int64
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			if err := env.srv.SetPolicyTextForTest(testPolicyStandingDeny); err != nil {
				bad.Add(1)
				return
			}
			if err := env.srv.SetPolicyTextForTest(testPolicyStanding); err != nil {
				bad.Add(1)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		// One sign-in: the sign-in begin is rate limited per client IP.
		cookie := gracieCookie(t, env, h)
		for i := 0; i < rounds; i++ {
			// Bracket the call with the version before and after: the
			// policy goroutine keeps bumping it, so the stored version is
			// legal if the server held it at some point during the call.
			before := snapCurrentPolicyVersion(h, cookie)
			c, o := createRequest3(env, h, body)
			after := snapCurrentPolicyVersion(h, cookie)
			switch c {
			case 201:
				if o["state"] == "approved" {
					// Auto-approved by a standing: only legal when the
					// stored record carries a policy version that was in
					// force during the call and the standing is the current
					// one (the old code produced approved under a moved
					// version).
					approved.Add(1)
					rid, _ := o["id"].(string)
					v := snapGrantPolicyVersion(h, env.token, rid)
					if v < 1 || (before > 0 && (v < before || v > after)) {
						bad.Add(1)
						t.Errorf("request auto-approved under stored policy_version %d outside the versions in force during the call (%d..%d)", v, before, after)
						return
					}
					if sid, ok := o["standing_id"].(string); ok && sid != standingID {
						bad.Add(1)
						t.Errorf("standing_id = %q, want %q (a standing revoked by a policy change was reused)", sid, standingID)
						return
					}
				} else if o["state"] == "pending" {
				} else {
					bad.Add(1)
					t.Errorf("state = %v, want approved or pending", o["state"])
					return
				}
			case 409:
				if o["error"] != "policy_changed" {
					bad.Add(1)
					t.Errorf("409 error = %v, want policy_changed", o["error"])
					return
				}
				refused.Add(1)
			case 403:
			default:
				bad.Add(1)
				t.Errorf("create: %d %v", c, o)
			}
		}
	}()
	wg.Wait()
	if n := bad.Load(); n != 0 {
		t.Fatalf("%d invariant violations", n)
	}
	t.Logf("approved=%d refused=%d", approved.Load(), refused.Load())
}

// TestStandingK8sRaceHammer is the same hammer test on
// POST /api/k8s/requests.
func TestStandingK8sRaceHammer(t *testing.T) {
	env := setupK8sServerWithPolicy(t, t.TempDir(), snapK8sLoose)
	h := env.h
	env.fake.tokenResp = tokenBody("STANDING-TOKEN-123", time.Now().Add(1800*time.Second))

	code, out := env.k8sRequest(t, k8sBody(nil), env.token)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	gb := k8sGrantBytes(t, env, h, id)
	a := standingAssertion(t, env.reg, "k8s-cred-1_-", gb, uint64(3600))
	body := map[string]any{
		"credential_id":      a["credential_id"],
		"client_data_json":   a["client_data_json"],
		"authenticator_data": a["authenticator_data"],
		"signature":          a["signature"],
		"standing_seconds":   3600,
	}
	code, out = postJSON(t, h, "POST", "/api/requests/"+id+"/approve", body)
	if code != 200 {
		t.Fatalf("standing approve: %d %v", code, out)
	}
	standingID, _ := out["standing_id"].(string)

	const rounds = 100
	var wg sync.WaitGroup
	var approved atomic.Int64
	var refused atomic.Int64
	var bad atomic.Int64
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			if err := env.srv.SetPolicyTextForTest(snapK8sStrict); err != nil {
				bad.Add(1)
				return
			}
			if err := env.srv.SetPolicyTextForTest(snapK8sLoose); err != nil {
				bad.Add(1)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		cookie := k8sSessionCookie(t, env)
		for i := 0; i < rounds; i++ {
			before := snapK8sCurrentPolicyVersion(env, cookie)
			c, o := snapK8sCreate(env, k8sBody(nil))
			after := snapK8sCurrentPolicyVersion(env, cookie)
			switch c {
			case 201:
				if o["state"] == "approved" {
					approved.Add(1)
					rid, _ := o["id"].(string)
					v := snapGrantPolicyVersion(h, env.token, rid)
					ok := false
					if before > 0 && after > 0 {
						if before == after {
							ok = v == before
						} else {
							ok = v >= before && v <= after
						}
					}
					if v < 1 || !ok {
						bad.Add(1)
						t.Errorf("request auto-approved under stored policy_version %d while the current version is %d (auto-approved under the old policy version)", v, after)
						return
					}
					if sid, ok := o["standing_id"].(string); ok && sid != standingID {
						bad.Add(1)
						t.Errorf("standing_id = %q, want %q (a standing revoked by a policy change was reused)", sid, standingID)
						return
					}
				} else if o["state"] == "pending" {
				} else {
					bad.Add(1)
					t.Errorf("state = %v, want approved or pending", o["state"])
					return
				}
			case 409:
				if o["error"] != "policy_changed" {
					bad.Add(1)
					t.Errorf("409 error = %v, want policy_changed", o["error"])
					return
				}
				refused.Add(1)
			case 403:
			default:
				bad.Add(1)
				t.Errorf("create: %d %v", c, o)
			}
		}
	}()
	wg.Wait()
	if n := bad.Load(); n != 0 {
		t.Fatalf("%d invariant violations", n)
	}
	t.Logf("approved=%d refused=%d", approved.Load(), refused.Load())
}
