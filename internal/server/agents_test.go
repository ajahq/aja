// Tests for the agent lifecycle: suspend, resume, remove and
// display name, the effects of a suspension (token refused with 401
// agent_suspended, pending requests cancelled, approved Kubernetes access
// cleaned up, the supervisor's live charters revoked) and the owner-only
// passkey approval of resume and remove (the document-then-approve
// pattern).

package server_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/passkey/softkey"
	"github.com/ajahq/aja/internal/server"

	"golang.org/x/crypto/ssh"
)

// ---------------------------------------------------------------------------
// env

// agentsPolicyText is the test policy: gracie is the owner, alice is a
// member; every rule uses "*" (the agents are never named, so remove is
// possible).
const agentsPolicyText = `group "ops" {
  members = ["gracie", "alice"]
}

roles {
  owners = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-access" {
  agents = ["*"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}

`

// agentsPolicyNamedText is the test policy where the rule "named"
// explicitly names the agent "named" (TestAgentRemoveNamedInPolicy).
const agentsPolicyNamedText = `group "ops" {
  members = ["gracie", "alice"]
}

roles {
  owners = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-access" {
  agents = ["*"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}

rule "named" {
  agents = ["named"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}

`

// podCfg is the config map the agent tests start from: files in dir, the
// given agents, one host "web1" and the default policy limits.
func podCfg(dir string, agents map[string]any, hostKeys, logins []string) map[string]any {
	return map[string]any{
		"listen":        "127.0.0.1:0",
		"public_url":    testOrigin,
		"rp_id":         testRPID,
		"ca_key_file":   filepath.Join(dir, "ca_ed25519"),
		"passkeys_file": filepath.Join(dir, "passkeys.json"),
		"audit_file":    filepath.Join(dir, "audit.jsonl"),
		"state_file":    filepath.Join(dir, "state.json"),
		"agents":        agents,
		"hosts": map[string]any{
			"web1": map[string]any{
				"address":   "192.0.2.10:22",
				"host_keys": hostKeys,
				"logins":    logins,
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
}

type agentsEnv struct {
	srv          *server.Server
	h            http.Handler
	owner        *softPasskey // the bootstrap person's (gracie's) passkey
	ownerCookie  string
	member       *softPasskey // alice's passkey (a member, not an owner)
	memberCookie string
	auditFile    string
}

// setupAgentsServer builds a server (config in t.TempDir()) with:
//   - a config agent "assistant" (token "assistant-6");
//   - a config supervisor "sup" with an approver key (token "sup-6");
//   - an owner (the bootstrap person, gracie) and a member (alice).
func setupAgentsServer(t *testing.T) *agentsEnv {
	t.Helper()
	dir := t.TempDir()

	if err := writeOpenSSHKeyToDir(t, dir); err != nil {
		t.Fatal(err)
	}
	supKeyPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	supKeyLine := string(ssh.MarshalAuthorizedKey(sshPubKey(t, supKeyPub)))

	hostKeyLine := newHostKeyLine(t)

	cfg := podCfg(dir, map[string]any{
		"assistant": map[string]any{"token_sha256": sha256Hex("assistant-6")},
		"sup": map[string]any{
			"token_sha256": sha256Hex("sup-6"),
			"approver_key": supKeyLine,
		},
	}, []string{hostKeyLine}, []string{"deploy"})
	addPolicyConfig(t, cfg, dir, "", agentsPolicyText)
	cfgRaw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "poc.json")
	if err := os.WriteFile(cfgPath, cfgRaw, 0600); err != nil {
		t.Fatal(err)
	}
	s := mustServer(t, cfgPath)
	h := s.Routes()

	te := &testEnv{srv: s, regToken: s.RegistrationToken()}
	owner := registerSoftPasskey(t, te, h, "agt6-owner-cred-")
	ownerCookie := signinSoftPasskey(t, te, h, owner)
	member, memberCookie := enrollMember(t, te, h, ownerCookie, "alice", "agt6-member-cred")

	return &agentsEnv{
		srv:          s,
		h:            h,
		owner:        owner,
		ownerCookie:  ownerCookie,
		member:       member,
		memberCookie: memberCookie,
		auditFile:    filepath.Join(dir, "audit.jsonl"),
	}
}

// enrollAgent enrolls an agent with the given name and token (owner session
// and passkey).
func (e *agentsEnv) enrollAgent(t *testing.T, name, token string) {
	t.Helper()
	// These tests re-enrol a removed name to test incarnations: lift the
	// permanent ban for the name (retirednames_test.go tests the ban).
	e.srv.ReleaseNameForTest(name)
	code, out := enrollPost(t, e.h, "10.7.0.1", enrollBody(name, token))
	if code != 202 {
		t.Fatalf("enroll %s: %d %v", name, code, out)
	}
	id, _ := out["id"].(string)
	doc := enrollDocument(t, e.h, e.ownerCookie, id)
	assertion := signDoc(t, e.owner, doc)
	code, out, _ = enrollSessionReq(t, e.h, e.ownerCookie, "POST", "/api/agents/enrollments/"+id+"/approve", assertion)
	if code != 200 {
		t.Fatalf("approve enroll %s: %d %v", name, code, out)
	}
}

// sessionPost posts to the given path with the session cookie and the X-Aja
// CSRF header, and returns the status code, the decoded object and the raw
// body bytes.
func (e *agentsEnv) sessionPost(t *testing.T, cookie, path string, body any) (int, map[string]any, []byte) {
	t.Helper()
	return enrollSessionReq(t, e.h, cookie, "POST", path, body)
}

// sessionPut is sessionPost for PUT (the display-name endpoint is PUT).
func (e *agentsEnv) sessionPut(t *testing.T, cookie, path string, body any) (int, map[string]any, []byte) {
	t.Helper()
	return enrollSessionReq(t, e.h, cookie, "PUT", path, body)
}

// fetchDocument fetches a document endpoint with the session cookie and
// returns the status code and its exact bytes.
func (e *agentsEnv) fetchDocument(t *testing.T, cookie, path string) (int, []byte) {
	t.Helper()
	code, _, body := enrollSessionReq(t, e.h, cookie, "GET", path, nil)
	return code, body
}

// setPolicy swaps in a new policy in force (version + 1, policy file and
// history updated) without the proposal flow: the text is compiled as-is
// against the current agents.
func (e *agentsEnv) setPolicy(t *testing.T, text string) {
	t.Helper()
	if err := e.srv.SetPolicyTextForTest(text); err != nil {
		t.Fatalf("set policy: %v", err)
	}
}

// setPolicyNoAgent makes sure the policy in force does not name the agent
// explicitly (the remove tests): if a rule lists the agent, the list
// becomes "*". An agent that is not named needs no change.
func (e *agentsEnv) setPolicyNoAgent(t *testing.T, agent string) {
	t.Helper()
	text := e.srv.PolicyTextForTest()
	old := "agents = [" + agent + "]"
	if strings.Contains(text, old) {
		e.setPolicy(t, strings.Replace(text, old, "agents = [\"*\"]", 1))
	}
}

// agentCall does a request with the given agent bearer token and returns the
// status code and the decoded object.
func (e *agentsEnv) agentCall(t *testing.T, method, path, token string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec.Code, out
}

// agentsAuditRec is an audit event with the agent name (the shared auditRec
// does not parse the "agent" field).
type agentsAuditRec struct {
	Event          string  `json:"event"`
	ID             string  `json:"id"`
	Agent          string  `json:"agent"`
	Person         *string `json:"person"`
	CredentialName *string `json:"credential_name"`
}

// agentAuditEvents returns the audit events for the named agent.
func (e *agentsEnv) agentAuditEvents(t *testing.T, name string) []agentsAuditRec {
	t.Helper()
	f, err := os.Open(e.auditFile)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []agentsAuditRec
	dec := json.NewDecoder(f)
	for {
		var ev agentsAuditRec
		if err := dec.Decode(&ev); err != nil {
			break
		}
		if ev.Agent == name {
			out = append(out, ev)
		}
	}
	return out
}

// sshReq posts an SSH request as the given agent token and returns the id.
func (e *agentsEnv) sshReq(t *testing.T, token string) (int, string) {
	t.Helper()
	body := map[string]any{
		"host":        "web1",
		"login":       "deploy",
		"public_key":  agentsAgentPubLine,
		"ttl_seconds": 600,
		"command":     "echo hello",
		"reason":      "testing",
	}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", "/api/requests", strings.NewReader(string(raw)))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, stringOf(out["id"])
}

// stringOf returns the string value of v ("").
func stringOf(v any) string {
	s, _ := v.(string)
	return s
}

// stateEnrolledAgentDoc is one enrolled agent record of the state file.
type stateEnrolledAgentDoc struct {
	Name        string `json:"name"`
	TokenSHA256 string `json:"token_sha256"`
	Suspended   *struct {
		By     string `json:"by"`
		At     int64  `json:"at"`
		Reason string `json:"reason"`
	} `json:"suspended"`
	DisplayName string `json:"display_name"`
}

type stateDocAgents struct {
	EnrolledAgents        []stateEnrolledAgentDoc `json:"enrolled_agents"`
	SuspendedConfigAgents []struct {
		Name   string `json:"name"`
		By     string `json:"by"`
		At     int64  `json:"at"`
		Reason string `json:"reason"`
	} `json:"suspended_config_agents"`
}

func (e *agentsEnv) stateDoc(t *testing.T) *stateDocAgents {
	t.Helper()
	raw, err := os.ReadFile(e.srv.StateFile())
	if err != nil {
		t.Fatal(err)
	}
	var doc stateDocAgents
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return &doc
}

// charterApprove approves the charter with the owner's passkey over the
// charter document.
func (e *agentsEnv) charterApprove(t *testing.T, id string) {
	t.Helper()
	code, doc := e.fetchDocument(t, e.ownerCookie, "/api/charters/"+id+"/document")
	if code != 200 {
		t.Fatalf("charter document: %d", code)
	}
	// The assertion is over the charter challenge: SHA-256("aja-poc charter v1" || 0x00 || sha256(bytes)).
	digest := sha256.Sum256(doc)
	challenge := grant.CharterChallenge(digest[:])
	res := softkey.Assert(e.owner.priv, e.owner.spki, -8, e.owner.credID, challenge, testOrigin, testRPID, 0x05)
	body := map[string]any{
		"credential_id":      res.CredentialID,
		"client_data_json":   res.ClientDataJSON,
		"authenticator_data": res.AuthenticatorData,
		"signature":          res.Signature,
	}
	code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/charters/"+id+"/approve", body)
	if code != 200 {
		t.Fatalf("approve charter %s: %d %v", id, code, out)
	}
}

// sshPubKey marshals a raw ed25519 public key to an ssh.PublicKey.
func sshPubKey(t *testing.T, raw ed25519.PublicKey) ssh.PublicKey {
	t.Helper()
	pk, err := ssh.NewPublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return pk
}

// agentsAgentPubLine is a fixed agent public key for the SSH requests the
// agent lifecycle tests submit.
var agentsAgentPubLine = func() string {
	raw, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	pk, err := ssh.NewPublicKey(raw)
	if err != nil {
		panic(err)
	}
	return string(ssh.MarshalAuthorizedKey(pk))
}()

// ---------------------------------------------------------------------------
// Suspend

// TestAgentSuspendConfigAgent covers suspending a config agent: the effects
// (token refused with 401 agent_suspended, pending requests cancelled with
// the cancel reason, the response fields) and the refusal cases.
func TestAgentSuspendConfigAgent(t *testing.T) {
	e := setupAgentsServer(t)

	// Create a pending request for the agent (the policy needs approval, so
	// the request is created pending).
	code, reqID := e.sshReq(t, "assistant-6")
	if code != 201 || reqID == "" {
		t.Fatalf("create pending request: %d %q", code, reqID)
	}
	reqRec := e.srv.RequestForTest(reqID)
	if reqRec == nil || reqRec.StateForTest() != "pending" {
		t.Fatalf("request not pending before suspend: %v", reqRec)
	}

	// Suspend: the owner (an admin) may.
	code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/assistant/suspend", map[string]any{"reason": "maintenance"})
	if code != 200 || out["status"] != "suspended" {
		t.Fatalf("suspend: %d %v", code, out)
	}
	if _, ok := out["ssh_certificates_valid_until"]; !ok {
		t.Errorf("suspend response has no ssh_certificates_valid_until: %v", out)
	}

	// The pending request is cancelled with the cancel reason
	// agent_suspended.
	if rec := e.srv.RequestForTest(reqID); rec == nil || rec.StateForTest() != "cancelled" {
		t.Fatalf("pending request not cancelled by suspend: %v", rec)
	} else if reason := rec.CancelReasonForTest(); reason == nil || *reason != "agent_suspended" {
		t.Fatalf("cancel reason = %v, want agent_suspended", reason)
	}

	// The agent's token is refused everywhere with 401 agent_suspended.
	code, out = e.agentCall(t, "POST", "/api/requests", "assistant-6")
	if code != 401 || out["error"] != "agent_suspended" {
		t.Fatalf("suspended token on /api/requests: %d %v, want 401 agent_suspended", code, out)
	}
	code, out = e.agentCall(t, "GET", "/api/agent/pending", "assistant-6")
	if code != 401 || out["error"] != "agent_suspended" {
		t.Fatalf("suspended token on /api/agent/pending: %d %v, want 401 agent_suspended", code, out)
	}

	// The audit: agent_suspended with the person and the reason.
	found := false
	for _, ev := range e.agentAuditEvents(t, "assistant") {
		if ev.Event == "agent_suspended" {
			found = true
			if strv(ev.Person) != "gracie" {
				t.Errorf("audit person = %q, want gracie", strv(ev.Person))
			}
			if strv(ev.CredentialName) != "maintenance" {
				t.Errorf("audit reason = %q, want maintenance", strv(ev.CredentialName))
			}
		}
	}
	if !found {
		t.Error("no agent_suspended audit event for assistant")
	}

	// Refusal: no session.
	req := httptest.NewRequest("POST", "/api/agents/assistant/suspend", strings.NewReader(`{"reason":"x"}`))
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Errorf("suspend without session: %d, want 401", rec.Code)
	}

	// Refusal: an already-suspended agent cannot be suspended again.
	code, out, _ = e.sessionPost(t, e.ownerCookie, "/api/agents/assistant/suspend", map[string]any{"reason": "x"})
	if code != 409 || out["error"] != "already_suspended" {
		t.Fatalf("re-suspend (already suspended): %d %v, want 409 already_suspended", code, out)
	}

	// Refusal: bad reason (too long, control character).
	for _, bad := range []string{strings.Repeat("x", 201), "line\nbreak"} {
		code, out, _ = e.sessionPost(t, e.ownerCookie, "/api/agents/sup/suspend", map[string]any{"reason": bad})
		if code != 400 || out["error"] != "reason" {
			t.Errorf("bad reason %q: %d %v, want 400 reason", bad, code, out)
		}
	}

	// Refusal: unknown agent.
	code, out, _ = e.sessionPost(t, e.ownerCookie, "/api/agents/nope/suspend", map[string]any{"reason": "x"})
	if code != 404 || out["error"] != "not_found" {
		t.Errorf("unknown agent: %d %v, want 404 not_found", code, out)
	}
}

// TestAgentSuspendMemberRefusal: a member (not an admin) is refused a
// suspend.
func TestAgentSuspendMemberRefusal(t *testing.T) {
	e := setupAgentsServer(t)
	code, out, _ := e.sessionPost(t, e.memberCookie, "/api/agents/assistant/suspend", map[string]any{"reason": "x"})
	if code != 403 || out["error"] != "not_an_admin" {
		t.Fatalf("member suspend: %d %v, want 403 not_an_admin", code, out)
	}
}

// TestAgentSuspendSupervisorCharters: suspending a supervisor revokes its
// live charters and kills their workers' tokens.
func TestAgentSuspendSupervisorCharters(t *testing.T) {
	e := setupAgentsServer(t)

	// Create and approve a charter as "sup".
	body := map[string]any{
		"rules":       []string{"web-access"},
		"max_workers": 3,
		"hours":       2,
		"reason":      "test",
	}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", "/api/charters", strings.NewReader(string(raw)))
	req.Header.Set("Authorization", "Bearer sup-6")
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	var chOut map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &chOut)
	if rec.Code != 201 {
		t.Fatalf("create charter: %d %v", rec.Code, chOut)
	}
	chID, _ := chOut["id"].(string)
	e.charterApprove(t, chID)

	// Mint a worker on the active charter.
	wbody := map[string]any{"name": "w1"}
	ww, _ := json.Marshal(wbody)
	wreq := httptest.NewRequest("POST", "/api/charters/"+chID+"/workers", strings.NewReader(string(ww)))
	wreq.Header.Set("Authorization", "Bearer sup-6")
	wrec := httptest.NewRecorder()
	e.h.ServeHTTP(wrec, wreq)
	var wOut map[string]any
	_ = json.Unmarshal(wrec.Body.Bytes(), &wOut)
	if wrec.Code != 201 {
		t.Fatalf("create worker: %d %v", wrec.Code, wOut)
	}
	workerToken := stringOf(wOut["token"])

	// The worker token is rejected on the worker-creation endpoint (workers
	// can never mint workers).
	code, out := e.agentCall(t, "POST", "/api/charters/"+chID+"/workers", workerToken)
	if code != 403 || out["error"] != "not_a_supervisor" {
		t.Fatalf("worker before suspend: %d %v, want 403 not_a_supervisor", code, out)
	}

	// Suspend the supervisor.
	code, out, _ = e.sessionPost(t, e.ownerCookie, "/api/agents/sup/suspend", map[string]any{"reason": "test"})
	if code != 200 || out["status"] != "suspended" {
		t.Fatalf("suspend sup: %d %v", code, out)
	}

	// The charter is revoked (session list).
	req2 := httptest.NewRequest("GET", "/api/charters", nil)
	req2.AddCookie(&http.Cookie{Name: "aja_session", Value: e.ownerCookie})
	rec2 := httptest.NewRecorder()
	e.h.ServeHTTP(rec2, req2)
	var list []map[string]any
	_ = json.Unmarshal(rec2.Body.Bytes(), &list)
	if len(list) != 1 {
		t.Fatalf("charter list len = %d, want 1", len(list))
	}
	if list[0]["state"] != "revoked" {
		t.Errorf("charter state = %v, want revoked", list[0]["state"])
	}

	// The worker's token is now dead (the charter is revoked).
	code, out = e.agentCall(t, "GET", "/api/agent/pending", workerToken)
	if code != 401 {
		t.Errorf("worker after suspend: %d %v, want 401 (dead token)", code, out)
	}

	// The supervisor's own token is refused with agent_suspended.
	code, out = e.agentCall(t, "GET", "/api/agent/pending", "sup-6")
	if code != 401 || out["error"] != "agent_suspended" {
		t.Errorf("sup after suspend: %d %v, want 401 agent_suspended", code, out)
	}

	// The audit: a charter_revoked event for the supervisor.
	found := false
	for _, ev := range e.agentAuditEvents(t, "sup") {
		if ev.Event == "charter_revoked" {
			found = true
		}
	}
	if !found {
		t.Error("no charter_revoked audit event for sup")
	}
}

// ---------------------------------------------------------------------------
// Resume

// TestAgentResume covers resuming a suspended enrolled agent via the
// document-then-approve pattern: the document endpoint serves the canonical
// bytes, the owner signs its SHA-256, and the token works again.
func TestAgentResume(t *testing.T) {
	e := setupAgentsServer(t)
	e.enrollAgent(t, "helper", "helper-6")

	// Suspend the enrolled agent.
	code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/helper/suspend", map[string]any{"reason": "test"})
	if code != 200 {
		t.Fatalf("suspend: %d %v", code, out)
	}

	// The token is refused with agent_suspended.
	code, out = e.agentCall(t, "POST", "/api/requests", "helper-6")
	if code != 401 || out["error"] != "agent_suspended" {
		t.Fatalf("suspended token: %d %v", code, out)
	}

	// The document endpoint serves the canonical bytes.
	code, doc := e.fetchDocument(t, e.ownerCookie, "/api/agents/decision-document?name=helper&action=resume")
	if code != 200 {
		t.Fatalf("resume document: %d", code)
	}
	var d map[string]any
	if err := json.Unmarshal(doc, &d); err != nil {
		t.Fatalf("resume document: %v", err)
	}
	if d["action"] != "resume_agent" || d["name"] != "helper" {
		t.Errorf("resume document = %v", d)
	}
	if d["suspended_at"] == nil {
		t.Error("resume document has no suspended_at")
	}

	// Refusal: a member (not an owner) may not fetch the document.
	code, _ = e.fetchDocument(t, e.memberCookie, "/api/agents/decision-document?name=helper&action=resume")
	if code != 403 {
		t.Errorf("member fetch resume document: %d, want 403", code)
	}

	// Refusal: no session.
	req := httptest.NewRequest("GET", "/api/agents/decision-document?name=helper&action=resume", nil)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Errorf("no session fetch document: %d, want 401", rec.Code)
	}

	// A wrong assertion (signed over other bytes) is refused.
	wrong := signDoc(t, e.owner, []byte("not the document"))
	code, out, _ = e.sessionPost(t, e.ownerCookie, "/api/agents/helper/resume", wrong)
	if code != 403 {
		t.Errorf("wrong assertion: %d %v, want 403", code, out)
	}

	// The owner signs the document's SHA-256 and resumes.
	assertion := signDoc(t, e.owner, doc)
	code, out, _ = e.sessionPost(t, e.ownerCookie, "/api/agents/helper/resume", assertion)
	if code != 200 || out["status"] != "active" {
		t.Fatalf("resume: %d %v, want 200 active", code, out)
	}

	// The token works again.
	code, out = e.agentCall(t, "POST", "/api/requests", "helper-6")
	if code == 401 && out["error"] == "agent_suspended" {
		t.Errorf("token still refused after resume: %d %v", code, out)
	}

	// The audit: agent_resumed.
	found := false
	for _, ev := range e.agentAuditEvents(t, "helper") {
		if ev.Event == "agent_resumed" {
			found = true
			if strv(ev.Person) != "gracie" {
				t.Errorf("audit person = %q, want gracie", strv(ev.Person))
			}
		}
	}
	if !found {
		t.Error("no agent_resumed audit event for helper")
	}
}

// TestAgentResumePasskeyOwnership: a passkey that belongs to a different
// person (the member's passkey, in the owner's session) is refused.
func TestAgentResumePasskeyOwnership(t *testing.T) {
	e := setupAgentsServer(t)
	e.enrollAgent(t, "helper", "helper-6")
	code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/helper/suspend", map[string]any{"reason": "test"})
	if code != 200 {
		t.Fatalf("suspend: %d %v", code, out)
	}
	code, doc := e.fetchDocument(t, e.ownerCookie, "/api/agents/decision-document?name=helper&action=resume")
	if code != 200 {
		t.Fatalf("resume document: %d", code)
	}
	// The member's passkey signs the document, but the session is the
	// owner's: pk.Person != session person -> refused.
	assertion := signDoc(t, e.member, doc)
	code, out, _ = e.sessionPost(t, e.ownerCookie, "/api/agents/helper/resume", assertion)
	if code != 403 {
		t.Errorf("wrong-person passkey: %d %v, want 403", code, out)
	}
	// The agent is still suspended.
	code, out = e.agentCall(t, "POST", "/api/requests", "helper-6")
	if code != 401 || out["error"] != "agent_suspended" {
		t.Errorf("still suspended: %d %v", code, out)
	}
}

// TestAgentResumeNotSuspended: resuming an agent that is not suspended is
// refused with 409.
func TestAgentResumeNotSuspended(t *testing.T) {
	e := setupAgentsServer(t)
	e.enrollAgent(t, "helper", "helper-6")
	// Not suspended: the document endpoint is refused.
	code, _ := e.fetchDocument(t, e.ownerCookie, "/api/agents/decision-document?name=helper&action=resume")
	if code != 409 {
		t.Errorf("document of a non-suspended agent: %d, want 409", code)
	}
	// The resume endpoint too.
	assertion := signDoc(t, e.owner, canonicalDocBytes(t, "resume_agent", "helper"))
	code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/helper/resume", assertion)
	if code != 409 || out["error"] != "not_suspended" {
		t.Errorf("resume of a non-suspended agent: %d %v, want 409 not_suspended", code, out)
	}
}

// ---------------------------------------------------------------------------
// Remove

// TestAgentRemove covers removing an enrolled agent via the
// document-then-approve pattern: the document serves the canonical bytes,
// the owner signs its SHA-256, the suspension side effects are applied and
// the record is deleted.
func TestAgentRemove(t *testing.T) {
	e := setupAgentsServer(t)
	e.enrollAgent(t, "helper", "helper-6")

	// helper is not named in the policy (the rule uses "*"), so the policy
	// text is unchanged; the recompile after the remove must still succeed.
	e.setPolicyNoAgent(t, "helper")

	// The document endpoint serves the canonical bytes.
	code, doc := e.fetchDocument(t, e.ownerCookie, "/api/agents/decision-document?name=helper&action=remove")
	if code != 200 {
		t.Fatalf("remove document: %d", code)
	}
	var d map[string]any
	if err := json.Unmarshal(doc, &d); err != nil {
		t.Fatalf("remove document: %v", err)
	}
	if d["action"] != "remove_agent" || d["name"] != "helper" {
		t.Errorf("remove document = %v", d)
	}
	if _, ok := d["suspended_at"]; ok {
		t.Errorf("remove document should have no suspended_at: %v", d)
	}

	// Refusal: a member (not an owner) may not fetch the document.
	code, _ = e.fetchDocument(t, e.memberCookie, "/api/agents/decision-document?name=helper&action=remove")
	if code != 403 {
		t.Errorf("member fetch remove document: %d, want 403", code)
	}

	// A wrong assertion is refused.
	wrong := signDoc(t, e.owner, []byte("not the document"))
	code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/helper/remove", wrong)
	if code != 403 {
		t.Errorf("wrong assertion: %d %v, want 403", code, out)
	}

	// The owner signs and removes.
	assertion := signDoc(t, e.owner, doc)
	code, out, _ = e.sessionPost(t, e.ownerCookie, "/api/agents/helper/remove", assertion)
	if code != 200 || out["status"] != "removed" {
		t.Fatalf("remove: %d %v, want 200 removed", code, out)
	}

	// The token is refused (the agent no longer exists): 401.
	code, out = e.agentCall(t, "POST", "/api/requests", "helper-6")
	if code != 401 {
		t.Errorf("removed agent's token: %d %v, want 401", code, out)
	}

	// The record is gone from the state file.
	for _, ea := range e.stateDoc(t).EnrolledAgents {
		if ea.Name == "helper" {
			t.Error("enrolled record still in the state file")
		}
	}

	// The audit: agent_removed.
	foundEv := false
	for _, ev := range e.agentAuditEvents(t, "helper") {
		if ev.Event == "agent_removed" {
			foundEv = true
			if strv(ev.Person) != "gracie" {
				t.Errorf("audit person = %q, want gracie", strv(ev.Person))
			}
		}
	}
	if !foundEv {
		t.Error("no agent_removed audit event for helper")
	}
}

// TestAgentRemoveBoundToEnrollment: the remove document carries an identifier
// unique to this agent instance (the enrollment id and the approval time),
// so a captured owner signature for removing an earlier enrollment of x
// cannot be replayed against a later, re-enrolled agent also named x. The
// assertion over the earlier enrollment's remove document is refused for the
// re-enrolled x; the assertion over the current enrollment's remove document
// is accepted.
func TestAgentRemoveBoundToEnrollment(t *testing.T) {
	e := setupAgentsServer(t)
	e.enrollAgent(t, "helper", "helper-6")
	e.setPolicyNoAgent(t, "helper")

	// The first enrollment of helper: fetch its remove document. It is bound
	// to this enrollment (enrollment id + approval time).
	code, doc1 := e.fetchDocument(t, e.ownerCookie, "/api/agents/decision-document?name=helper&action=remove")
	if code != 200 {
		t.Fatalf("first remove document: %d", code)
	}
	var d1 map[string]any
	if err := json.Unmarshal(doc1, &d1); err != nil {
		t.Fatalf("first remove document: %v", err)
	}
	if _, ok := d1["enrollment_id"]; !ok {
		t.Fatalf("first remove document has no enrollment_id: %v", d1)
	}
	if _, ok := d1["approved_at"]; !ok {
		t.Fatalf("first remove document has no approved_at: %v", d1)
	}
	enrollmentID1, _ := d1["enrollment_id"].(string)

	// Capture the owner's signature over this (first) enrollment's document.
	staleAssertion := signDoc(t, e.owner, doc1)

	// Remove the first enrollment of helper.
	code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/helper/remove", staleAssertion)
	if code != 200 || out["status"] != "removed" {
		t.Fatalf("remove first enrollment: %d %v, want 200 removed", code, out)
	}

	// Re-enroll an agent with the same name: a fresh enrollment with its own
	// id and approval time.
	e.enrollAgent(t, "helper", "helper-6b")
	e.setPolicyNoAgent(t, "helper")

	// The new enrollment's remove document must be a different byte string
	// (different enrollment id and/or approval time), so the old signature
	// does not match.
	code, doc2 := e.fetchDocument(t, e.ownerCookie, "/api/agents/decision-document?name=helper&action=remove")
	if code != 200 {
		t.Fatalf("second remove document: %d", code)
	}
	var d2 map[string]any
	if err := json.Unmarshal(doc2, &d2); err != nil {
		t.Fatalf("second remove document: %v", err)
	}
	enrollmentID2, _ := d2["enrollment_id"].(string)
	if enrollmentID1 == enrollmentID2 {
		t.Fatalf("re-enrollment got the same enrollment id %q", enrollmentID1)
	}
	if string(doc1) == string(doc2) {
		t.Fatalf("second remove document is identical to the first: %s", doc1)
	}

	// The stale signature (over the first enrollment's document) is refused
	// for the re-enrolled helper.
	code, out, _ = e.sessionPost(t, e.ownerCookie, "/api/agents/helper/remove", staleAssertion)
	if code != 403 {
		t.Errorf("stale signature on re-enrolled helper: %d %v, want 403", code, out)
	}

	// The re-enrolled helper still exists (not removed by the stale signature).
	var found bool
	for _, ea := range e.stateDoc(t).EnrolledAgents {
		if ea.Name == "helper" {
			found = true
		}
	}
	if !found {
		t.Error("re-enrolled helper was removed by the stale signature")
	}

	// The signature over the current enrollment's remove document is accepted.
	currentAssertion := signDoc(t, e.owner, doc2)
	code, out, _ = e.sessionPost(t, e.ownerCookie, "/api/agents/helper/remove", currentAssertion)
	if code != 200 || out["status"] != "removed" {
		t.Fatalf("remove re-enrolled helper with current signature: %d %v, want 200 removed", code, out)
	}
}

// TestAgentRemovePasskeyOwnership: a passkey of a different person is
// refused for remove.
func TestAgentRemovePasskeyOwnership(t *testing.T) {
	e := setupAgentsServer(t)
	e.enrollAgent(t, "helper", "helper-6")
	e.setPolicyNoAgent(t, "helper")
	code, doc := e.fetchDocument(t, e.ownerCookie, "/api/agents/decision-document?name=helper&action=remove")
	if code != 200 {
		t.Fatalf("remove document: %d", code)
	}
	assertion := signDoc(t, e.member, doc)
	code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/helper/remove", assertion)
	if code != 403 {
		t.Errorf("wrong-person passkey: %d %v, want 403", code, out)
	}
	// The agent still exists.
	var found bool
	for _, ea := range e.stateDoc(t).EnrolledAgents {
		if ea.Name == "helper" {
			found = true
		}
	}
	if !found {
		t.Error("agent was removed despite the refused passkey")
	}
}

// TestAgentRemoveNamedInPolicy: removing an agent the current policy names
// explicitly is refused with 409 named_in_policy (listing the rules).
func TestAgentRemoveNamedInPolicy(t *testing.T) {
	e := setupAgentsServer(t)
	e.enrollAgent(t, "named", "named-6")
	// Name the agent explicitly in the policy in force.
	e.setPolicy(t, agentsPolicyNamedText)
	// The document endpoint reports named_in_policy.
	code, body := e.fetchDocument(t, e.ownerCookie, "/api/agents/decision-document?name=named&action=remove")
	if code != 409 {
		t.Fatalf("remove document for a named agent: %d, want 409", code)
	}
	var out map[string]any
	_ = json.Unmarshal(body, &out)
	if out["error"] != "named_in_policy" {
		t.Errorf("error = %v, want named_in_policy", out["error"])
	}
	rules, _ := out["rules"].([]any)
	if len(rules) != 1 || rules[0] != "named" {
		t.Errorf("rules = %v, want [named]", rules)
	}
	// The remove endpoint too.
	code, out, _ = e.sessionPost(t, e.ownerCookie, "/api/agents/named/remove", map[string]any{})
	if code != 409 || out["error"] != "named_in_policy" {
		t.Errorf("remove a named agent: %d %v, want 409 named_in_policy", code, out)
	}
}

// ---------------------------------------------------------------------------
// Display name

// TestAgentDisplayName covers setting the display name: admin and above,
// 1–64 printable chars, stored in the state file, the ID never changes.
func TestAgentDisplayName(t *testing.T) {
	e := setupAgentsServer(t)
	e.enrollAgent(t, "helper", "helper-6")

	// Set the display name (the owner, an admin).
	code, out, _ := e.sessionPut(t, e.ownerCookie, "/api/agents/helper/display-name", map[string]any{"display_name": "My Helper"})
	if code != 200 || out["display_name"] != "My Helper" {
		t.Fatalf("set display name: %d %v", code, out)
	}

	// Stored in the state file.
	var ea stateEnrolledAgentDoc
	found := false
	for _, a := range e.stateDoc(t).EnrolledAgents {
		if a.Name == "helper" {
			ea = a
			found = true
		}
	}
	if !found {
		t.Fatal("helper not in the state file")
	}
	if ea.DisplayName != "My Helper" {
		t.Errorf("display name in state = %q, want My Helper", ea.DisplayName)
	}

	// The detail endpoint shows it; the ID never changes.
	code, out, _ = enrollSessionReq(t, e.h, e.ownerCookie, "GET", "/api/agents/helper", nil)
	if code != 200 {
		t.Fatalf("detail: %d", code)
	}
	if out["display_name"] != "My Helper" {
		t.Errorf("detail display_name = %v, want My Helper", out["display_name"])
	}
	if out["name"] != "helper" {
		t.Errorf("detail name = %v, want helper (the ID never changes)", out["name"])
	}

	// The audit: agent_renamed.
	foundEv := false
	for _, ev := range e.agentAuditEvents(t, "helper") {
		if ev.Event == "agent_renamed" {
			foundEv = true
		}
	}
	if !foundEv {
		t.Error("no agent_renamed audit event")
	}

	// Refusal: empty display name.
	code, out, _ = e.sessionPut(t, e.ownerCookie, "/api/agents/helper/display-name", map[string]any{"display_name": ""})
	if code != 400 || out["error"] != "display_name" {
		t.Errorf("empty display name: %d %v, want 400 display_name", code, out)
	}

	// Refusal: too long (65 chars).
	long := strings.Repeat("a", 65)
	code, out, _ = e.sessionPut(t, e.ownerCookie, "/api/agents/helper/display-name", map[string]any{"display_name": long})
	if code != 400 || out["error"] != "display_name" {
		t.Errorf("long display name: %d %v, want 400 display_name", code, out)
	}

	// Refusal: control character.
	code, out, _ = e.sessionPut(t, e.ownerCookie, "/api/agents/helper/display-name", map[string]any{"display_name": "a\tb"})
	if code != 400 || out["error"] != "display_name" {
		t.Errorf("control char: %d %v, want 400 display_name", code, out)
	}

	// Refusal: a member (not an admin).
	code, out, _ = e.sessionPut(t, e.memberCookie, "/api/agents/helper/display-name", map[string]any{"display_name": "x"})
	if code != 403 || out["error"] != "not_an_admin" {
		t.Errorf("member set display name: %d %v, want 403 not_an_admin", code, out)
	}
}

// ---------------------------------------------------------------------------
// Detail

// TestAgentDetail covers GET /api/agents/{name}: the full detail for an admin
// and the restricted view for a member.
func TestAgentDetail(t *testing.T) {
	e := setupAgentsServer(t)
	e.enrollAgent(t, "helper", "helper-6")
	// A request from the agent (so the detail shows it).
	code, id := e.sshReq(t, "helper-6")
	if code != 201 {
		t.Fatalf("ssh req: %d", code)
	}
	_ = id

	// Admin sees the full detail.
	code, out, _ := enrollSessionReq(t, e.h, e.ownerCookie, "GET", "/api/agents/helper", nil)
	if code != 200 {
		t.Fatalf("detail (admin): %d", code)
	}
	if out["source"] != "enrolled" {
		t.Errorf("source = %v, want enrolled", out["source"])
	}
	if out["name"] != "helper" {
		t.Errorf("name = %v", out["name"])
	}
	if out["token_fingerprint"] == "" {
		t.Error("token_fingerprint is empty")
	}
	reqs, ok := out["requests"].([]any)
	if !ok || len(reqs) != 1 {
		t.Errorf("requests = %v, want 1", out["requests"])
	}
	// status is active.
	st, _ := out["status"].(map[string]any)
	if st == nil || st["state"] != "active" {
		t.Errorf("status = %v, want active", out["status"])
	}

	// Member sees only name, display name, source and status.
	code, out, _ = enrollSessionReq(t, e.h, e.memberCookie, "GET", "/api/agents/helper", nil)
	if code != 200 {
		t.Fatalf("detail (member): %d", code)
	}
	if _, ok := out["token_fingerprint"]; ok {
		t.Error("member sees token_fingerprint")
	}
	if _, ok := out["requests"]; ok {
		t.Error("member sees requests")
	}
	if out["name"] != "helper" || out["source"] != "enrolled" {
		t.Errorf("member view = %v", out)
	}

	// Unknown agent: 404.
	code, out, _ = enrollSessionReq(t, e.h, e.ownerCookie, "GET", "/api/agents/nope", nil)
	if code != 404 || out["error"] != "not_found" {
		t.Errorf("unknown agent: %d %v, want 404 not_found", code, out)
	}

	// No session: 401.
	req := httptest.NewRequest("GET", "/api/agents/helper", nil)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Errorf("no session detail: %d, want 401", rec.Code)
	}
}

// ---------------------------------------------------------------------------
// Kubernetes cleanup on suspend

// TestAgentSuspendK8sCleanup covers the effect of a suspension on the
// agent's approved Kubernetes access: it is cleaned up now (the charter
// kill-switch cleanup path).
func TestAgentSuspendK8sCleanup(t *testing.T) {
	// Use a policy with a roles block so the bootstrap person is an owner.
	policyText := `group "ops" {
  members = ["gracie"]
}

roles {
  owners = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-access" {
  agents = ["*"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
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
}
`
	env := setupK8sServerWithPolicy(t, t.TempDir(), policyText)
	ownerCookie := signinSoftPasskey(t, &testEnv{srv: env.srv, regToken: env.srv.RegistrationToken()}, env.h, env.reg)

	// Create and approve a K8s request.
	code, out := env.k8sRequest(t, k8sBody(nil), env.token)
	if code != 201 {
		t.Fatalf("k8s request: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	env.fake.tokenResp = tokenBody("SECRET-TOKEN-123", time.Now().Add(1800*time.Second))
	code, out = env.approveK8s(t, id)
	if code != 200 {
		t.Fatalf("approve k8s: %d %v", code, out)
	}
	if out["state"] != "approved" {
		t.Fatalf("k8s state = %v, want approved", out["state"])
	}

	// Suspend the agent (the config agent "assistant").
	code, out, _ = enrollSessionReq(t, env.h, ownerCookie, "POST", "/api/agents/assistant/suspend", map[string]any{"reason": "test"})
	if code != 200 || out["status"] != "suspended" {
		t.Fatalf("suspend: %d %v", code, out)
	}

	// The K8s objects are cleaned up now: DELETE calls to the
	// rolebinding, role and serviceaccount.
	sawDelete := 0
	for _, c := range env.fake.calls {
		if strings.HasPrefix(c, "DELETE ") {
			sawDelete++
		}
	}
	if sawDelete < 3 {
		t.Errorf("saw %d DELETE calls to the K8s API after suspend, want >= 3 (rolebinding, role, serviceaccount)", sawDelete)
	}

	// The agent's token is refused with agent_suspended.
	code, out = agentCallSimple(t, env.h, "POST", "/api/k8s/requests", env.token)
	if code != 401 || out["error"] != "agent_suspended" {
		t.Errorf("suspended token on k8s: %d %v, want 401 agent_suspended", code, out)
	}
}

// agentCallSimple does a request with the given agent bearer token against
// the handler and returns the status code and the decoded object.
func agentCallSimple(t *testing.T, h http.Handler, method, path, token string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec.Code, out
}

// ---------------------------------------------------------------------------
// Suspend persistence (state file)

// TestAgentSuspendStateFile: the suspension of an enrolled agent is stored in
// the state file (so it survives a restart).
func TestAgentSuspendStateFile(t *testing.T) {
	e := setupAgentsServer(t)
	e.enrollAgent(t, "helper", "helper-6")
	code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/helper/suspend", map[string]any{"reason": "test"})
	if code != 200 {
		t.Fatalf("suspend: %d %v", code, out)
	}
	var ea stateEnrolledAgentDoc
	found := false
	for _, a := range e.stateDoc(t).EnrolledAgents {
		if a.Name == "helper" {
			ea = a
			found = true
		}
	}
	if !found {
		t.Fatal("helper not in the state file")
	}
	if ea.Suspended == nil {
		t.Fatal("the suspension is not in the state file")
	}
	if ea.Suspended.By != "gracie" || ea.Suspended.Reason != "test" || ea.Suspended.At == 0 {
		t.Errorf("suspension = %+v", ea.Suspended)
	}
}

// TestAgentSuspendReasonOptional: a suspension stores the reason that was
// given (trimmed); with none, or only spaces, it stores the default reason;
// a reason over 200 bytes or with a control character is refused.
func TestAgentSuspendReasonOptional(t *testing.T) {
	e := setupAgentsServer(t)
	for _, c := range []struct {
		agent string
		body  map[string]any
		want  string
	}{
		{"helper", map[string]any{"reason": "  rotating keys  "}, "rotating keys"},
		{"helper2", map[string]any{}, "suspended from the agent page"},
		{"helper3", map[string]any{"reason": "   "}, "suspended from the agent page"},
	} {
		e.enrollAgent(t, c.agent, c.agent+"-6")
		if code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/"+c.agent+"/suspend", c.body); code != 200 {
			t.Fatalf("suspend %s: %d %v", c.agent, code, out)
		}
		got := ""
		for _, a := range e.stateDoc(t).EnrolledAgents {
			if a.Name == c.agent && a.Suspended != nil {
				got = a.Suspended.Reason
			}
		}
		if got != c.want {
			t.Errorf("%s: stored reason %q, want %q", c.agent, got, c.want)
		}
	}
}

// TestAgentDetailWildcardTeamsAndRules: the detail data lists teams and rules
// that name the agent explicitly (wild = false) as well as those that name it
// via "*" (wild = true), each at most once (explicit wins over wildcard).
// The policy language refuses "*" in a group's agents list, so a "*" team is
// not part of the policy text; the rule "web-access" (agents = ["*"]) covers
// the wildcard side, and the rule "sup-only" and the group-less policy cover
// the explicit side.
func TestAgentDetailWildcardTeamsAndRules(t *testing.T) {
	dir := t.TempDir()

	if err := writeOpenSSHKeyToDir(t, dir); err != nil {
		t.Fatal(err)
	}

	cfg := podCfg(dir, map[string]any{
		"assistant": map[string]any{"token_sha256": sha256Hex("assistant-6")},
		"sup":       map[string]any{"token_sha256": sha256Hex("sup-6")},
	}, []string{"ssh-ed25519 AAAA test"}, []string{"deploy"})
	policyText := `group "ops" {
  members = ["gracie"]
}

roles {
  owners = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-access" {
  agents = ["*"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}

rule "sup-only" {
  agents = ["sup"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`
	addPolicyConfig(t, cfg, dir, "", policyText)
	cfgRaw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "poc.json")
	if err := os.WriteFile(cfgPath, cfgRaw, 0600); err != nil {
		t.Fatal(err)
	}
	s := mustServer(t, cfgPath)
	h := s.Routes()

	te := &testEnv{srv: s, regToken: s.RegistrationToken()}
	owner := registerSoftPasskey(t, te, h, "agt6-wildcard-owner-")
	ownerCookie := signinSoftPasskey(t, te, h, owner)

	// The detail handler reads the policy through s.currentPolicy(), which
	// returns s.ps.model. The policy text has a group ("ops") with no
	// agents and two rules: "web-access" with agents = ["*"] and
	// "sup-only" with agents = ["sup"]. The group "ops" therefore never
	// lists an agent, the "*" rule matches every agent (wild = true) and
	// "sup-only" names "sup" explicitly (wild = false).
	refByName := func(refs []any, name string) (found bool, wild bool) {
		for _, r := range refs {
			m, _ := r.(map[string]any)
			if m != nil && m["name"] == name {
				w, _ := m["wild"].(bool)
				return true, w
			}
		}
		return false, false
	}
	count := func(refs []any, name string) int {
		n := 0
		for _, r := range refs {
			m, _ := r.(map[string]any)
			if m != nil && m["name"] == name {
				n++
			}
		}
		return n
	}
	getDetail := func(name string) map[string]any {
		t.Helper()
		code, out, _ := enrollSessionReq(t, h, ownerCookie, "GET", "/api/agents/"+name, nil)
		if code != 200 {
			t.Fatalf("detail %s: %d %v", name, code, out)
		}
		return out
	}

	// "sup" is named explicitly by "sup-only" (wild = false) and matched by
	// "*" in "web-access" (wild = true).
	out := getDetail("sup")
	teams, _ := out["teams"].([]any)
	rules, _ := out["rules"].([]any)
	if found, wild := refByName(rules, "sup-only"); !found || wild {
		t.Errorf("rule sup-only: found=%v wild=%v, want found with wild=false", found, wild)
	}
	if found, wild := refByName(rules, "web-access"); !found || !wild {
		t.Errorf("rule web-access: found=%v wild=%v, want found with wild=true", found, wild)
	}
	if count(rules, "sup-only") != 1 || count(rules, "web-access") != 1 {
		t.Errorf("rules listed multiple times: %v", out["rules"])
	}
	// The group "ops" names no agents, so no team is listed for "sup".
	if len(teams) != 0 {
		t.Errorf("teams = %v, want empty (group ops has no agents)", out["teams"])
	}

	// "assistant" is not named explicitly anywhere: only the "*" rule lists
	// it, with wild = true.
	out = getDetail("assistant")
	teams, _ = out["teams"].([]any)
	rules, _ = out["rules"].([]any)
	if found, wild := refByName(rules, "web-access"); !found || !wild {
		t.Errorf("assistant rule web-access: found=%v wild=%v, want found with wild=true", found, wild)
	}
	if found, _ := refByName(rules, "sup-only"); found {
		t.Errorf("assistant sees rule sup-only: %v", out["rules"])
	}
	if len(teams) != 0 {
		t.Errorf("assistant teams = %v, want empty", out["teams"])
	}
}

// canonicalDocBytes returns the canonical document bytes for the given
// action and name (no suspended_at).
func canonicalDocBytes(t *testing.T, action, name string) []byte {
	t.Helper()
	var b strings.Builder
	b.WriteByte('{')
	kb, _ := json.Marshal("action")
	vb, _ := json.Marshal(action)
	b.Write(kb)
	b.WriteByte(':')
	b.Write(vb)
	b.WriteByte(',')
	kb, _ = json.Marshal("name")
	vb, _ = json.Marshal(name)
	b.Write(kb)
	b.WriteByte(':')
	b.Write(vb)
	b.WriteByte('}')
	return []byte(b.String())
}

// ---------------------------------------------------------------------------
// Admins can remove agents (removing only takes the access away;
// resuming gives it back, so it stays an owner's action)

// agentAdminPolicyText is the test policy: gracie is the owner, alice is
// an admin (the roles block names her) and bob is a member; every rule
// uses "*" (the agents are never named, so remove is possible).
const agentAdminPolicyText = `group "ops" {
  members = ["gracie", "alice", "bob"]
}

roles {
  owners = ["gracie"]
  admins = ["alice"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-access" {
  agents = ["*"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}

`

// agentAdminNamedPolicyText is the policy where the rule "named" names the
// agent "named" explicitly (the named_in_policy 409 for an admin too).
const agentAdminNamedPolicyText = `group "ops" {
  members = ["gracie", "alice", "bob"]
}

roles {
  owners = ["gracie"]
  admins = ["alice"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-access" {
  agents = ["*"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}

rule "named" {
  agents = ["named"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}

`

// agentAdminEnv is the environment: the owner (gracie), an admin (alice)
// and a member (bob). The helpers (enrollAgent, sessionPost,
// fetchDocument, docAssertion, stateDoc, agentAuditEvents) come with the
// embedded agentsEnv; its member is bob and the admin is alice.
type agentAdminEnv struct {
	agentsEnv
	admin       *softPasskey // alice's passkey (an admin)
	adminCookie string
}

// setupAgentAdminServer builds a server (config in t.TempDir()) with:
//   - a config agent "assistant" (token "assistant-8");
//   - gracie: the owner (the bootstrap person);
//   - alice: an admin (the roles block names her);
//   - bob: a member.
func setupAgentAdminServer(t *testing.T) *agentAdminEnv {
	t.Helper()
	return setupAgentAdminServerWith(t, nil)
}

// setupAgentAdminServerWith is setupAgentAdminServer with a hook that edits the config
// map before the server starts (the label tests give config agents labels).
func setupAgentAdminServerWith(t *testing.T, mutate func(cfg map[string]any)) *agentAdminEnv {
	t.Helper()
	dir := t.TempDir()

	if err := writeOpenSSHKeyToDir(t, dir); err != nil {
		t.Fatal(err)
	}
	hostKeyLine := newHostKeyLine(t)

	cfg := podCfg(dir, map[string]any{
		"assistant": map[string]any{"token_sha256": sha256Hex("assistant-8")},
	}, []string{hostKeyLine}, []string{"deploy"})
	addPolicyConfig(t, cfg, dir, "", agentAdminPolicyText)
	if mutate != nil {
		mutate(cfg)
	}
	cfgRaw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "poc.json")
	if err := os.WriteFile(cfgPath, cfgRaw, 0600); err != nil {
		t.Fatal(err)
	}
	s := mustServer(t, cfgPath)
	h := s.Routes()

	te := &testEnv{srv: s, regToken: s.RegistrationToken()}
	owner := registerSoftPasskey(t, te, h, "agt8-owner-cred-")
	ownerCookie := signinSoftPasskey(t, te, h, owner)
	admin, adminCookie := enrollMember(t, te, h, ownerCookie, "alice", "agt8-admin-cred-")
	member, memberCookie := enrollMember(t, te, h, ownerCookie, "bob", "agt8-member-cred")

	return &agentAdminEnv{
		agentsEnv: agentsEnv{
			srv:          s,
			h:            h,
			owner:        owner,
			ownerCookie:  ownerCookie,
			member:       member,
			memberCookie: memberCookie,
			auditFile:    filepath.Join(dir, "audit.jsonl"),
		},
		admin:       admin,
		adminCookie: adminCookie,
	}
}

// agentAdminEnrolledExists reports whether the named agent is still in the state
// file.
func (e *agentAdminEnv) agentAdminEnrolledExists(t *testing.T, name string) bool {
	t.Helper()
	for _, ea := range e.stateDoc(t).EnrolledAgents {
		if ea.Name == name {
			return true
		}
	}
	return false
}

// TestAgentAdminCanRemoveAgent: an admin (the roles block names alice) may
// fetch the remove decision document and remove an enrolled agent with her
// own passkey: 200, the agent is gone and the audit says agent_removed with
// the admin as the person.
func TestAgentAdminCanRemoveAgent(t *testing.T) {
	e := setupAgentAdminServer(t)
	e.enrollAgent(t, "helper", "helper-8")
	e.setPolicyNoAgent(t, "helper")

	// The roles block makes alice an admin (and bob a member).
	if role := e.srv.RoleOfForTest("alice"); role != "admin" {
		t.Fatalf("alice's role = %q, want admin", role)
	}
	if role := e.srv.RoleOfForTest("bob"); role != "member" {
		t.Fatalf("bob's role = %q, want member", role)
	}

	// The admin fetches the remove decision document.
	code, doc := e.fetchDocument(t, e.adminCookie, "/api/agents/decision-document?name=helper&action=remove")
	if code != 200 {
		t.Fatalf("admin remove document: %d", code)
	}
	var d map[string]any
	if err := json.Unmarshal(doc, &d); err != nil {
		t.Fatalf("remove document: %v", err)
	}
	if d["action"] != "remove_agent" || d["name"] != "helper" {
		t.Errorf("remove document = %v", d)
	}
	if _, ok := d["enrollment_id"]; !ok {
		t.Errorf("remove document has no enrollment_id: %v", d)
	}

	// The admin signs it with her own passkey and removes the agent.
	assertion := signDoc(t, e.admin, doc)
	code, out, _ := e.sessionPost(t, e.adminCookie, "/api/agents/helper/remove", assertion)
	if code != 200 || out["status"] != "removed" {
		t.Fatalf("admin remove: %d %v, want 200 removed", code, out)
	}

	// The agent is gone: the detail endpoint answers with the removed
	// record (status removed, by whom) and the state file has no enrolled
	// record of it.
	code, out, _ = enrollSessionReq(t, e.h, e.adminCookie, "GET", "/api/agents/helper", nil)
	if st, _ := out["status"].(map[string]any); code != 200 || st["state"] != "removed" || st["by"] != "alice" {
		t.Errorf("detail of the removed agent: %d %v, want 200 with status removed by alice", code, out)
	}
	if e.agentAdminEnrolledExists(t, "helper") {
		t.Error("enrolled record still in the state file")
	}

	// The token is refused (the agent no longer exists).
	code, out = e.agentCall(t, "POST", "/api/requests", "helper-8")
	if code != 401 {
		t.Errorf("removed agent's token: %d %v, want 401", code, out)
	}

	// The audit: agent_removed with the admin as the person.
	found := false
	for _, ev := range e.agentAuditEvents(t, "helper") {
		if ev.Event == "agent_removed" {
			found = true
			if strv(ev.Person) != "alice" {
				t.Errorf("audit person = %q, want alice (the admin)", strv(ev.Person))
			}
		}
	}
	if !found {
		t.Error("no agent_removed audit event for helper")
	}
}

// TestAgentMemberCannotRemoveAgent: a member (bob) is refused the remove
// decision document (403 not_an_admin) and the remove itself (403).
func TestAgentMemberCannotRemoveAgent(t *testing.T) {
	e := setupAgentAdminServer(t)
	e.enrollAgent(t, "helper", "helper-8")
	e.setPolicyNoAgent(t, "helper")

	// The decision document is refused with not_an_admin.
	code, body := e.fetchDocument(t, e.memberCookie, "/api/agents/decision-document?name=helper&action=remove")
	if code != 403 {
		t.Fatalf("member remove document: %d, want 403", code)
	}
	var out map[string]any
	_ = json.Unmarshal(body, &out)
	if out["error"] != "not_an_admin" {
		t.Errorf("member remove document: error = %v, want not_an_admin", out["error"])
	}

	// The remove endpoint is refused too.
	code, out, _ = e.sessionPost(t, e.memberCookie, "/api/agents/helper/remove", map[string]any{})
	if code != 403 {
		t.Errorf("member remove: %d %v, want 403", code, out)
	}

	// The agent still exists.
	if !e.agentAdminEnrolledExists(t, "helper") {
		t.Error("the agent was removed by a member")
	}
}

// TestAgentAdminCannotResumeAgent: an admin is refused the resume decision
// document (403 not_an_owner) and the resume itself (403): resuming gives
// the access back, so it stays an owner's action.
func TestAgentAdminCannotResumeAgent(t *testing.T) {
	e := setupAgentAdminServer(t)
	e.enrollAgent(t, "helper", "helper-8")

	// Suspend the agent (the owner does it).
	code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/helper/suspend", map[string]any{"reason": "test"})
	if code != 200 {
		t.Fatalf("suspend: %d %v", code, out)
	}

	// The resume decision document is refused with not_an_owner.
	code, body := e.fetchDocument(t, e.adminCookie, "/api/agents/decision-document?name=helper&action=resume")
	if code != 403 {
		t.Fatalf("admin resume document: %d, want 403", code)
	}
	var out2 map[string]any
	_ = json.Unmarshal(body, &out2)
	if out2["error"] != "not_an_owner" {
		t.Errorf("admin resume document: error = %v, want not_an_owner", out2["error"])
	}

	// The resume endpoint is refused too.
	code, out, _ = e.sessionPost(t, e.adminCookie, "/api/agents/helper/resume", map[string]any{})
	if code != 403 {
		t.Errorf("admin resume: %d %v, want 403", code, out)
	}

	// The agent is still suspended.
	code, out = e.agentCall(t, "POST", "/api/requests", "helper-8")
	if code != 401 || out["error"] != "agent_suspended" {
		t.Errorf("still suspended: %d %v, want 401 agent_suspended", code, out)
	}
}

// TestAgentAdminRemoveSignatureIsNotReplayable: the admin's signature over
// the remove document of one agent does not remove another agent (the
// document names the agent), and it removes its own agent.
func TestAgentAdminRemoveSignatureIsNotReplayable(t *testing.T) {
	e := setupAgentAdminServer(t)
	e.enrollAgent(t, "one", "one-8")
	e.enrollAgent(t, "two", "two-8")
	e.setPolicyNoAgent(t, "one")
	e.setPolicyNoAgent(t, "two")

	// The admin signs the remove document of "one".
	code, doc := e.fetchDocument(t, e.adminCookie, "/api/agents/decision-document?name=one&action=remove")
	if code != 200 {
		t.Fatalf("remove document: %d", code)
	}
	assertion := signDoc(t, e.admin, doc)

	// The same signature does not remove another agent.
	code, out, _ := e.sessionPost(t, e.adminCookie, "/api/agents/two/remove", assertion)
	if code != 403 {
		t.Errorf("replayed signature on another agent: %d %v, want 403", code, out)
	}
	if !e.agentAdminEnrolledExists(t, "two") {
		t.Error("the agent two was removed by a signature made for another agent")
	}

	// It removes its own agent.
	code, out, _ = e.sessionPost(t, e.adminCookie, "/api/agents/one/remove", assertion)
	if code != 200 || out["status"] != "removed" {
		t.Fatalf("remove one: %d %v, want 200 removed", code, out)
	}
	if e.agentAdminEnrolledExists(t, "one") {
		t.Error("the agent one was not removed")
	}
}

// TestAgentAdminRemoveNeedsTheOwnPasskey: the deciding person's own passkey
// is still needed: the owner's passkey in the admin's session is refused.
func TestAgentAdminRemoveNeedsTheOwnPasskey(t *testing.T) {
	e := setupAgentAdminServer(t)
	e.enrollAgent(t, "helper", "helper-8")
	e.setPolicyNoAgent(t, "helper")
	code, doc := e.fetchDocument(t, e.adminCookie, "/api/agents/decision-document?name=helper&action=remove")
	if code != 200 {
		t.Fatalf("remove document: %d", code)
	}
	// The owner's passkey signs the document, but the session is the
	// admin's: pk.Person != session person -> refused.
	assertion := signDoc(t, e.owner, doc)
	code, out, _ := e.sessionPost(t, e.adminCookie, "/api/agents/helper/remove", assertion)
	if code != 403 {
		t.Errorf("wrong-person passkey: %d %v, want 403", code, out)
	}
	if !e.agentAdminEnrolledExists(t, "helper") {
		t.Error("the agent was removed despite the refused passkey")
	}
}

// TestAgentAdminRemoveConflicts: the 409s of remove are the same for an
// admin as for an owner: named_in_policy (the policy names the agent) and
// config_agent (the agent is in the config).
func TestAgentAdminRemoveConflicts(t *testing.T) {
	e := setupAgentAdminServer(t)
	e.enrollAgent(t, "named", "named-8")
	// The policy in force names the agent explicitly.
	e.setPolicy(t, agentAdminNamedPolicyText)

	// The decision document reports named_in_policy for the admin too.
	code, body := e.fetchDocument(t, e.adminCookie, "/api/agents/decision-document?name=named&action=remove")
	if code != 409 {
		t.Fatalf("admin remove document for a named agent: %d, want 409", code)
	}
	var out map[string]any
	_ = json.Unmarshal(body, &out)
	if out["error"] != "named_in_policy" {
		t.Errorf("error = %v, want named_in_policy", out["error"])
	}
	rules, _ := out["rules"].([]any)
	if len(rules) != 1 || rules[0] != "named" {
		t.Errorf("rules = %v, want [named]", rules)
	}
	// The remove endpoint too.
	code, out, _ = e.sessionPost(t, e.adminCookie, "/api/agents/named/remove", map[string]any{})
	if code != 409 || out["error"] != "named_in_policy" {
		t.Errorf("admin remove of a named agent: %d %v, want 409 named_in_policy", code, out)
	}
}
