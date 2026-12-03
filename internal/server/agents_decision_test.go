package server_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"github.com/ajahq/aja/internal/server"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Tests for the agent-decision endpoints:
// GET /api/agent/pending and POST /api/requests/{id}/agent-decision.

// approverKeyLine marshals a raw ed25519 or ECDSA private key into an
// authorized-key line.
func approverKeyLine(t *testing.T, priv any) string {
	t.Helper()
	var pub ssh.PublicKey
	var err error
	switch k := priv.(type) {
	case ed25519.PrivateKey:
		pub, err = ssh.NewPublicKey(ed25519.PublicKey(k.Public().(ed25519.PublicKey)))
	case *ecdsa.PrivateKey:
		pub, err = ssh.NewPublicKey(k.Public())
	default:
		t.Fatalf("unknown key type %T", priv)
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(ssh.MarshalAuthorizedKey(pub))
}

// agentDecisionMessage is the byte-for-byte message an agent's approver key
// signs.
func agentDecisionMessage(decision string, digest []byte) []byte {
	d := []byte(decision)
	return append(append(append([]byte("aja-poc agent-decision v1"), 0x00),
		append(d, 0x00)...), digest...)
}

// agentPolicyText is the policy of agentDecisionServer: a rule needing a
// single approval from the "reviewers" agent group and a rule needing two
// (for the partial-approval test).
func agentPolicyText() string {
	return `group "reviewers" {
  description = "Agents that may approve the test requests"
  members     = ["gracie"]
  agents      = ["reviewer", "ecdsa"]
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

rule "web2" {
  agents = ["*"]
  ssh {
    hosts  = ["web1"]
    logins = ["readonly"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["reviewers"]
  approvals = 2
}
`
}

// agentDecisionServer builds a server with the test agents:
//
//	assistant - requester, no approver key
//	reviewer  - approver, ed25519 approver key
//	ecdsa     - approver, ECDSA P-256 approver key
//	ghost     - in the policy group but no approver key
//	stranger  - no approver key, in no group
//
// ntfyURL, when non-empty, configures ntfy. It returns the server and the
// private approver keys.
func agentDecisionServer(t *testing.T, ntfyURL string) (*server.Server, ed25519.PrivateKey, *ecdsa.PrivateKey) {
	t.Helper()
	dir := t.TempDir()

	// CA key.
	if err := writeOpenSSHKeyToDir(t, dir); err != nil {
		t.Fatal(err)
	}

	// Requester agent public key.
	agentPubRaw, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agentPubKey, err := ssh.NewPublicKey(agentPubRaw)
	if err != nil {
		t.Fatal(err)
	}
	_ = agentPubKey

	// Approver keys.
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Host key.
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromSigner(hostPriv)
	if err != nil {
		t.Fatal(err)
	}

	tok := func(s string) string { return sha256Hex(s) }
	cfg := podCfg(dir, map[string]any{
		"assistant": map[string]any{"token_sha256": tok("assistant-token")},
		"reviewer": map[string]any{
			"token_sha256": tok("reviewer-token"),
			"approver_key": approverKeyLine(t, edPriv),
		},
		"ecdsa": map[string]any{
			"token_sha256": tok("ecdsa-token"),
			"approver_key": approverKeyLine(t, ecPriv),
		},
		"ghost":    map[string]any{"token_sha256": tok("ghost-token")},
		"stranger": map[string]any{"token_sha256": tok("stranger-token")},
	}, []string{string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey()))}, []string{"deploy", "readonly"})
	if ntfyURL != "" {
		cfg["ntfy"] = map[string]any{"allowed_hosts": []string{ntfyHostOf(t, ntfyURL)}} // in-process httptest ntfy endpoint
	}
	// Write the policy file ourselves so we control the exact text.
	histDir := filepath.Join(dir, "policy-history")
	if err := os.MkdirAll(histDir, 0700); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(dir, "policy.aja")
	if err := os.WriteFile(policyPath, []byte(agentPolicyText()), 0600); err != nil {
		t.Fatal(err)
	}
	cfg["policy_file"] = policyPath
	cfg["policy_history_dir"] = histDir
	cfg["bootstrap_person"] = "gracie"

	cfgRaw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "agent-decision.json")
	if err := os.WriteFile(cfgPath, cfgRaw, 0600); err != nil {
		t.Fatal(err)
	}
	s := mustServer(t, cfgPath)
	if ntfyURL != "" {
		s.SetNotifyPrefForTest("gracie", ntfyURL, "gracie-topic", "")
	}
	return s, edPriv, ecPriv
}

// agentDecisionEnv carries the server and the material a test needs to
// create requests and sign decisions.
type agentDecisionEnv struct {
	srv      *server.Server
	regToken string
	agentPub string
	edPriv   ed25519.PrivateKey
	ecPriv   *ecdsa.PrivateKey
	audit    *testEnv
	reg      *softPasskey
}

// newAgentDecisionEnv builds the agent-decision test environment.
func newAgentDecisionEnv(t *testing.T, ntfyURL string) *agentDecisionEnv {
	t.Helper()
	s, edPriv, ecPriv := agentDecisionServer(t, ntfyURL)
	h := s.Routes()
	reg := registerSoftPasskey(t, &testEnv{srv: s, regToken: s.RegistrationToken()}, h, "cred-ad-")
	agentPub := newAgentPubLine(t)
	return &agentDecisionEnv{
		srv:      s,
		regToken: s.RegistrationToken(),
		agentPub: agentPub,
		edPriv:   edPriv,
		ecPriv:   ecPriv,
		audit:    &testEnv{srv: s, regToken: s.RegistrationToken()},
		reg:      reg,
	}
}

// createRequest posts a request as agent (assistant) for the login.
func (e *agentDecisionEnv) createRequest(t *testing.T, token, login string) (string, []byte) {
	t.Helper()
	body := map[string]any{
		"host":        "web1",
		"login":       login,
		"public_key":  e.agentPub,
		"ttl_seconds": 600,
		"command":     "echo hello",
		"reason":      "testing",
	}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", "/api/requests", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	e.srv.Routes().ServeHTTP(rec, req)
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
	grantBytes, _ := getGrant(t, e.audit, e.srv.Routes(), id)
	return id, grantBytes
}

// postDecision posts an agent-decision and returns the status code and the
// decoded body.
func (e *agentDecisionEnv) postDecision(t *testing.T, token, id, decision, sigB64 string) (int, map[string]any) {
	t.Helper()
	body := map[string]any{"decision": decision, "signature": sigB64}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", "/api/requests/"+id+"/agent-decision", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	e.srv.Routes().ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec.Code, out
}

// signDecision signs the agent-decision message with the given SSH private
// key (ed25519.PrivateKey or *ecdsa.PrivateKey) and returns the base64 of
// the ssh.Marshal-ed signature.
func signDecision(t *testing.T, key any, decision string, digest []byte) string {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signer.Sign(rand.Reader, agentDecisionMessage(decision, digest))
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(ssh.Marshal(sig))
}

// auditEvents returns the decoded audit events of the audit file.
func (e *agentDecisionEnv) auditEvents(t *testing.T) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(e.srv.AuditFile())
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
		out = append(out, ev)
	}
	return out
}

// TestAgentApproveIssues: an agent in an approver group approves → the
// request is issued, and the audit shows person "agent:reviewer" (once with
// the ed25519 agent, once with the ECDSA agent).
func TestAgentApproveIssues(t *testing.T) {
	env := newAgentDecisionEnv(t, "")

	t.Run("ed25519", func(t *testing.T) {
		id, grantBytes := env.createRequest(t, "assistant-token", "deploy")
		digest := sha256.Sum256(grantBytes)
		sig := signDecision(t, env.edPriv, "approve", digest[:])
		code, out := env.postDecision(t, "reviewer-token", id, "approve", sig)
		if code != 200 {
			t.Fatalf("approve: %d %v", code, out)
		}
		if out["state"] != "approved" {
			t.Fatalf("state = %v", out["state"])
		}
		var approved map[string]any
		for _, ev := range env.auditEvents(t) {
			if ev["event"] == "approved" {
				approved = ev
			}
		}
		if approved == nil {
			t.Fatalf("no approved audit event: %v", env.auditEvents(t))
		}
		if approved["person"] != "agent:reviewer" {
			t.Fatalf("person = %v", approved["person"])
		}
	})

	t.Run("ecdsa", func(t *testing.T) {
		id, grantBytes := env.createRequest(t, "assistant-token", "deploy")
		digest := sha256.Sum256(grantBytes)
		sig := signDecision(t, env.ecPriv, "approve", digest[:])
		code, out := env.postDecision(t, "ecdsa-token", id, "approve", sig)
		if code != 200 {
			t.Fatalf("approve: %d %v", code, out)
		}
		if out["state"] != "approved" {
			t.Fatalf("state = %v", out["state"])
		}
		var approved map[string]any
		for _, ev := range env.auditEvents(t) {
			if ev["event"] == "approved" {
				approved = ev
			}
		}
		if approved == nil {
			t.Fatalf("no approved audit event: %v", env.auditEvents(t))
		}
		if approved["person"] != "agent:ecdsa" {
			t.Fatalf("person = %v", approved["person"])
		}
	})
}

// TestAgentDecisionErrorCodes: each failure of the agent-decision checks
// fails with its code.
func TestAgentDecisionErrorCodes(t *testing.T) {
	env := newAgentDecisionEnv(t, "")

	t.Run("self_approval", func(t *testing.T) {
		id, grantBytes := env.createRequest(t, "assistant-token", "deploy")
		digest := sha256.Sum256(grantBytes)
		// The requester signs a valid message but posts with its own token.
		sig := signDecision(t, env.edPriv, "approve", digest[:])
		code, out := env.postDecision(t, "assistant-token", id, "approve", sig)
		if code != 403 || out["error"] != "self_approval" {
			t.Fatalf("%d %v, want 403 self_approval", code, out)
		}
	})

	t.Run("not_an_approver", func(t *testing.T) {
		id, grantBytes := env.createRequest(t, "assistant-token", "deploy")
		digest := sha256.Sum256(grantBytes)
		// "stranger" is in no approver group.
		sig := signDecision(t, env.edPriv, "approve", digest[:])
		code, out := env.postDecision(t, "stranger-token", id, "approve", sig)
		if code != 403 || out["error"] != "not_an_approver" {
			t.Fatalf("%d %v, want 403 not_an_approver", code, out)
		}
	})

	t.Run("bad_signature_wrong_decision", func(t *testing.T) {
		id, grantBytes := env.createRequest(t, "assistant-token", "deploy")
		digest := sha256.Sum256(grantBytes)
		// Sign the deny message but post an approve.
		sig := signDecision(t, env.edPriv, "deny", digest[:])
		code, out := env.postDecision(t, "reviewer-token", id, "approve", sig)
		if code != 403 || out["error"] != "bad_signature" {
			t.Fatalf("%d %v, want 403 bad_signature", code, out)
		}
	})

	t.Run("bad_signature_other_digest", func(t *testing.T) {
		id, _ := env.createRequest(t, "assistant-token", "deploy")
		otherID, otherGrant := env.createRequest(t, "assistant-token", "deploy")
		otherDigest := sha256.Sum256(otherGrant)
		// Sign the digest of another request.
		sig := signDecision(t, env.edPriv, "approve", otherDigest[:])
		code, out := env.postDecision(t, "reviewer-token", id, "approve", sig)
		if code != 403 || out["error"] != "bad_signature" {
			t.Fatalf("%d %v, want 403 bad_signature", code, out)
		}
		_ = otherID
	})

	t.Run("already_approved", func(t *testing.T) {
		id, grantBytes := env.createRequest(t, "assistant-token", "readonly")
		digest := sha256.Sum256(grantBytes)
		sig := signDecision(t, env.edPriv, "approve", digest[:])
		// First approval: pending (the rule needs 2).
		if code, out := env.postDecision(t, "reviewer-token", id, "approve", sig); code != 200 {
			t.Fatalf("first approve: %d %v", code, out)
		}
		// Second approval by the same agent: already_approved.
		code, out := env.postDecision(t, "reviewer-token", id, "approve", sig)
		if code != 409 || out["error"] != "already_approved" {
			t.Fatalf("%d %v, want 409 already_approved", code, out)
		}
	})

	t.Run("not_pending", func(t *testing.T) {
		id, grantBytes := env.createRequest(t, "assistant-token", "deploy")
		digest := sha256.Sum256(grantBytes)
		sig := signDecision(t, env.edPriv, "approve", digest[:])
		// Approve first (issues the request).
		if code, out := env.postDecision(t, "reviewer-token", id, "approve", sig); code != 200 {
			t.Fatalf("approve: %d %v", code, out)
		}
		// Now decided: a further decision is not_pending.
		code, out := env.postDecision(t, "reviewer-token", id, "approve", sig)
		if code != 409 || out["error"] != "not_pending" {
			t.Fatalf("%d %v, want 409 not_pending", code, out)
		}
	})
}

// TestAgentTwoApprovals: a rule needing 2 approvals: the agent approval
// leaves it pending; a person's passkey approval then issues it.
func TestAgentTwoApprovals(t *testing.T) {
	env := newAgentDecisionEnv(t, "")
	id, grantBytes := env.createRequest(t, "assistant-token", "readonly")
	digest := sha256.Sum256(grantBytes)
	sig := signDecision(t, env.edPriv, "approve", digest[:])

	// Agent approval: pending (one of two).
	code, out := env.postDecision(t, "reviewer-token", id, "approve", sig)
	if code != 200 {
		t.Fatalf("agent approve: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("state = %v, want pending", out["state"])
	}

	// A person's passkey approval then issues it.
	assertion := buildAssertion(t, env.reg, "cred-ad-", grantBytes)
	code, out = postAssertion(t, env.audit, env.srv.Routes(), id, "/approve", assertion)
	if code != 200 {
		t.Fatalf("person approve: %d %v", code, out)
	}
	if out["state"] != "approved" {
		t.Fatalf("state = %v, want approved", out["state"])
	}
}

// TestAgentDeny: an agent deny → denied.
func TestAgentDeny(t *testing.T) {
	env := newAgentDecisionEnv(t, "")
	id, grantBytes := env.createRequest(t, "assistant-token", "deploy")
	digest := sha256.Sum256(grantBytes)
	sig := signDecision(t, env.edPriv, "deny", digest[:])
	code, out := env.postDecision(t, "reviewer-token", id, "deny", sig)
	if code != 200 {
		t.Fatalf("deny: %d %v", code, out)
	}
	if out["state"] != "denied" {
		t.Fatalf("state = %v, want denied", out["state"])
	}
}

// TestAgentPendingList: the pending list shows only requests the agent may
// decide, never its own, and grant_b64 decodes to the stored grant bytes.
func TestAgentPendingList(t *testing.T) {
	env := newAgentDecisionEnv(t, "")

	// Two requests the reviewer may decide.
	id1, grant1 := env.createRequest(t, "assistant-token", "deploy")
	id2, _ := env.createRequest(t, "assistant-token", "readonly")

	// A request made by the reviewer itself: never shown to the reviewer.
	selfID, _ := env.createRequest(t, "reviewer-token", "deploy")

	// Fetch the pending list for the reviewer.
	req := httptest.NewRequest("GET", "/api/agent/pending", nil)
	req.Header.Set("Authorization", "Bearer reviewer-token")
	rec := httptest.NewRecorder()
	env.srv.Routes().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("pending: %d %s", rec.Code, rec.Body.String())
	}
	var items []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &items); err != nil {
		t.Fatal(err)
	}

	ids := map[string]bool{}
	byID := map[string]map[string]any{}
	for _, it := range items {
		id, _ := it["id"].(string)
		ids[id] = true
		byID[id] = it
	}

	// The two reviewer-decidable requests are present.
	if !ids[id1] || !ids[id2] {
		t.Fatalf("pending ids = %v, want %s and %s", ids, id1, id2)
	}
	// Its own request is never shown.
	if ids[selfID] {
		t.Fatalf("pending list contains the reviewer's own request %s", selfID)
	}

	// grant_b64 decodes to the stored grant bytes.
	gb, ok := byID[id1]["grant_b64"].(string)
	if !ok {
		t.Fatalf("grant_b64 missing: %v", byID[id1])
	}
	got, err := base64.StdEncoding.DecodeString(gb)
	if err != nil {
		t.Fatalf("grant_b64 not base64: %v", err)
	}
	if !bytes.Equal(got, grant1) {
		t.Fatal("grant_b64 does not decode to the stored grant bytes")
	}

	// The item fields are present and correct for id1.
	it1 := byID[id1]
	if it1["agent"] != "assistant" {
		t.Fatalf("agent = %v, want assistant", it1["agent"])
	}
	if it1["kind"] != "ssh" {
		t.Fatalf("kind = %v, want ssh", it1["kind"])
	}
	if it1["created_at"] == nil || it1["approval_expires_at"] == nil {
		t.Fatalf("created_at / approval_expires_at missing: %v", it1)
	}
	reqs, ok := it1["requirements"].([]any)
	if !ok || len(reqs) != 1 {
		t.Fatalf("requirements = %v", it1["requirements"])
	}
}

// TestAgentDecisionNTFY: when an agent's decision completes or denies the
// request, an FYI ntfy is sent (title "aja: decided by agent", priority
// low); a partial approval sends none.
func TestAgentDecisionNTFY(t *testing.T) {
	type ntfyNote struct{ title, priority, body string }
	var mu sync.Mutex
	var allNTFY []ntfyNote
	done := make(chan struct{}, 10)
	ntfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		allNTFY = append(allNTFY, ntfyNote{r.Header.Get("Title"), r.Header.Get("Priority"), string(body)})
		mu.Unlock()
		done <- struct{}{}
		w.WriteHeader(200)
	}))
	defer ntfy.Close()

	env := newAgentDecisionEnv(t, ntfy.URL)

	// A completing approval sends the notification.
	id, grantBytes := env.createRequest(t, "assistant-token", "deploy")
	digest := sha256.Sum256(grantBytes)
	sig := signDecision(t, env.edPriv, "approve", digest[:])
	if code, out := env.postDecision(t, "reviewer-token", id, "approve", sig); code != 200 {
		t.Fatalf("approve: %d %v", code, out)
	}
	// The request's own "approval needed" FYI (sent at create time) may
	// arrive before or after the decision's; either order is fine, the list
	// below distinguishes the two.
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("no ntfy notification received")
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("request's own ntfy not received")
	}
	mu.Lock()
	var decision *ntfyNote
	for _, n := range allNTFY {
		if n.title == "aja: decided by agent" {
			cp := n
			decision = &cp
			break
		}
	}
	mu.Unlock()
	if decision == nil {
		t.Fatalf("got no 'decided by agent' notification: %v", allNTFY)
	}
	if decision.priority != "low" {
		t.Errorf("ntfy Priority = %q, want low", decision.priority)
	}
	if !strings.Contains(decision.body, "agent reviewer approved assistant's request req_") {
		t.Errorf("ntfy body = %q", decision.body)
	}

	// A partial approval (rule needs 2) sends no notification.
	id2, grant2 := env.createRequest(t, "assistant-token", "readonly")
	d2 := sha256.Sum256(grant2)
	sig2 := signDecision(t, env.edPriv, "approve", d2[:])
	if code, out := env.postDecision(t, "reviewer-token", id2, "approve", sig2); code != 200 {
		t.Fatalf("partial approve: %d %v", code, out)
	}
	select {
	case <-done:
	case <-time.After(300 * time.Millisecond):
	}
	// A second "decided by agent" notification would mean the partial
	// approval sent one (the request's own FYI is titled "approval needed").
	mu.Lock()
	decided := 0
	for _, n := range allNTFY {
		if n.title == "aja: decided by agent" {
			decided++
		}
	}
	mu.Unlock()
	if decided != 1 {
		t.Errorf("%d 'decided by agent' notifications, want 1 (partial approval must send none): %v", decided, allNTFY)
	}
}
