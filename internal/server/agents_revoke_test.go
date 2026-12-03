package server_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/passkey/softkey"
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

// Suspension and decisions really take authority away.
//
//   - the operator-mode cleanup deletes the AccessGrant (the access the
//     operator holds), not the three direct-mode objects;
//   - a suspension revokes the agent's standing approvals, and a resumed
//     agent has none;
//   - an approval recorded by an agent that is now suspended (or removed)
//     does not count towards a requirement;
//   - a decision by an agent suspended between the authentication and the
//     lock is refused with 401 agent_suspended;
//   - a non-pending grant is the request's own agent's to read;
//   - the hourly allow-use count survives a restart;
//   - removing an agent does not move the policy version, so the other
//     pending requests stay approvable.

// ---------------------------------------------------------------------------
// Environment

// revokePolicyText is the policy: gracie is an owner (so he may
// suspend and remove agents), "web-access" needs one approval, "web2" needs
// two (from the "reviewers" group: the person gracie and the agent
// "reviewer") and "lab-pods" is the Kubernetes rule.
const revokePolicyText = `group "ops" {
  members = ["gracie"]
}

group "reviewers" {
  members = ["gracie"]
  agents  = ["reviewer"]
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
    hosts      = ["web1"]
    logins     = ["deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}

rule "web2" {
  agents = ["*"]
  ssh {
    hosts      = ["web1"]
    logins     = ["readonly"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["reviewers"]
  approvals = 2
}

rule "lab-pods" {
  agents = ["*", "sup/*"]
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

// revokeAllowPolicyText is the policy with an allow rule for the
// "systemctl status" command: the hourly allow-use
// count is what the restart test measures.
const revokeAllowPolicyText = `group "ops" {
  members = ["gracie"]
}

roles {
  owners = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-status" {
  decision = "allow"
  agents   = ["*"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["systemctl status *"]
  }
  max_ttl = "15m"
}

rule "web-access" {
  agents = ["*"]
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

// revokeEnv is the test environment: one cluster (operator or direct
// mode) pointing at a fake API server, the config agents "assistant" (the
// requester), "reviewer" (an approver) and "sup" (a supervisor), and the
// bootstrap person (gracie, an owner) with a soft passkey.
type revokeEnv struct {
	srv         *server.Server
	fake        *fakeAPI
	dir         string
	h           http.Handler
	reg         *softPasskey
	cookie      string
	agentPub    string
	reviewerKey ed25519.PrivateKey
	te          *testEnv
}

// setupRevokeServer builds the environment with the cluster in the
// given mode ("operator" or "direct").
func setupRevokeServer(t *testing.T, mode string) *revokeEnv {
	t.Helper()
	return setupRevokeServerWithPolicy(t, t.TempDir(), mode, revokePolicyText)
}

// setupRevokeServerWithPolicy builds the environment with the config
// in dir and the given policy text.
func setupRevokeServerWithPolicy(t *testing.T, dir, mode, policyText string) *revokeEnv {
	t.Helper()

	fake := newFakeAPI()
	https := httptest.NewTLSServer(http.HandlerFunc(fake.handler))
	t.Cleanup(https.Close)
	pemBytes := pemEncodeCert(https.Certificate().Raw)
	caPath := filepath.Join(dir, "cluster-ca.crt")
	if err := os.WriteFile(caPath, pemBytes, 0600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "secrets", "targets", "issuer-token") // a token is a file of the targets directory
	_ = os.MkdirAll(filepath.Dir(tokenFile), 0700)
	if err := os.WriteFile(tokenFile, []byte(k8sIssuerTok+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// The broker's CA key.
	if err := writeOpenSSHKeyToDir(t, dir); err != nil {
		t.Fatal(err)
	}

	// The requester's public key (the SSH requests).
	agentPubLine, _ := newAgentKey(t)

	// The host key.
	hostKeyLine := newHostKeyLine(t)

	// The approver keys of the reviewer and of the supervisor.
	_, reviewerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reviewerPub, err := ssh.NewPublicKey(reviewerPriv.Public())
	if err != nil {
		t.Fatal(err)
	}
	reviewerKeyLine := string(ssh.MarshalAuthorizedKey(reviewerPub))
	_, supPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	supPub, err := ssh.NewPublicKey(supPriv.Public())
	if err != nil {
		t.Fatal(err)
	}
	supKeyLine := string(ssh.MarshalAuthorizedKey(supPub))

	cfg := map[string]any{
		"listen":        "127.0.0.1:0",
		"public_url":    testOrigin,
		"rp_id":         testRPID,
		"ca_key_file":   filepath.Join(dir, "ca_ed25519"),
		"passkeys_file": filepath.Join(dir, "passkeys.json"),
		"audit_file":    filepath.Join(dir, "audit.jsonl"),
		"state_file":    filepath.Join(dir, "state.json"),
		"agents": map[string]any{
			"assistant": map[string]any{"token_sha256": sha256Hex("sec3b-assistant")},
			"reviewer": map[string]any{
				"token_sha256": sha256Hex("sec3b-reviewer"),
				"approver_key": reviewerKeyLine,
			},
			"sup": map[string]any{
				"token_sha256": sha256Hex("sec3b-sup"),
				"approver_key": supKeyLine,
			},
		},
		"hosts": map[string]any{
			"web1": map[string]any{
				"address":   "192.0.2.10:22",
				"host_keys": []string{hostKeyLine},
				"logins":    []string{"deploy", "readonly"},
			},
		},
		"clusters": map[string]any{
			k8sCluster: map[string]any{
				"api_server":         https.URL,
				"ca_file":            caPath,
				"token_file":         tokenFile,
				"identity_namespace": k8sIdentityNS,
				"mode":               mode,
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
		"policy": map[string]any{
			"max_ttl_seconds":                   3600,
			"max_open_requests_per_agent":       0,
			"max_requests_per_minute_per_agent": 0,
			"approval_window_seconds":           600,
			"k8s_max_ttl_seconds":               3600,
		},
	}
	addPolicyConfig(t, cfg, dir, k8sCluster, policyText)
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
	te := &testEnv{srv: s, regToken: s.RegistrationToken(), token: "sec3b-assistant", agentPub: agentPubLine}
	reg := registerSoftPasskey(t, te, h, "sec3b-cred-1")
	cookie := signinSoftPasskey(t, te, h, reg)
	return &revokeEnv{
		srv:         s,
		fake:        fake,
		dir:         dir,
		h:           h,
		reg:         reg,
		cookie:      cookie,
		agentPub:    agentPubLine,
		reviewerKey: reviewerPriv,
		te:          te,
	}
}

// enrollAgent enrolls an agent with the given name and token (the owner
// approves the enrollment with her passkey).
func (e *revokeEnv) enrollAgent(t *testing.T, name, token string) {
	t.Helper()
	code, out := enrollPost(t, e.h, "10.9.0.1", enrollBody(name, token))
	if code != 202 {
		t.Fatalf("enroll %s: %d %v", name, code, out)
	}
	id, _ := out["id"].(string)
	doc := enrollDocument(t, e.h, e.cookie, id)
	assertion := signDoc(t, e.reg, doc)
	code, out, _ = enrollSessionReq(t, e.h, e.cookie, "POST", "/api/agents/enrollments/"+id+"/approve", assertion)
	if code != 200 {
		t.Fatalf("approve enroll %s: %d %v", name, code, out)
	}
}

// createSSHRequest posts an SSH request as the given agent and returns the
// request id and the stored grant bytes.
func (e *revokeEnv) createSSHRequest(t *testing.T, token, login, command string) (string, []byte) {
	t.Helper()
	body := map[string]any{
		"host":        "web1",
		"login":       login,
		"public_key":  e.agentPub,
		"ttl_seconds": 600,
		"command":     command,
		"reason":      "sec3b test",
	}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", "/api/requests", strings.NewReader(string(raw)))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != 201 {
		t.Fatalf("ssh request: %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatalf("ssh request: no id: %v", out)
	}
	grantBytes, _ := getGrant(t, e.te, e.h, id)
	return id, grantBytes
}

// createK8sRequest posts a Kubernetes request as the given agent and returns
// the request id.
func (e *revokeEnv) createK8sRequest(t *testing.T, token string) string {
	t.Helper()
	body := map[string]any{
		"cluster":       k8sCluster,
		"namespace":     k8sTargetNS,
		"rules":         []map[string]any{{"resource": "pods", "verbs": []string{"delete"}, "names": []string{"web-7d9f"}}},
		"ttl_seconds":   1800,
		"reason":        "sec3b test",
		"recipient_key": opRecipientKey,
	}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", "/api/k8s/requests", strings.NewReader(string(raw)))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != 201 {
		t.Fatalf("k8s request: %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatalf("k8s request: no id: %v", out)
	}
	return id
}

// approve approves a request with the owner's passkey (the grant digest is
// the challenge).
func (e *revokeEnv) approve(t *testing.T, id string) map[string]any {
	t.Helper()
	grantBytes, _ := getGrant(t, e.te, e.h, id)
	assertion := buildAssertion(t, e.reg, e.reg.credID, grantBytes)
	code, out := postAssertion(t, e.te, e.h, id, "/approve", assertion)
	if code != 200 {
		t.Fatalf("approve %s: %d %v", id, code, out)
	}
	return out
}

// approveStanding approves a request and creates a standing approval for
// the agent (the window is in seconds).
func (e *revokeEnv) approveStanding(t *testing.T, id string, seconds int) map[string]any {
	t.Helper()
	grantBytes, _ := getGrant(t, e.te, e.h, id)
	a := standingAssertion(t, e.reg, e.reg.credID, grantBytes, uint64(seconds))
	body := map[string]any{
		"credential_id":      a["credential_id"],
		"client_data_json":   a["client_data_json"],
		"authenticator_data": a["authenticator_data"],
		"signature":          a["signature"],
		"standing_seconds":   seconds,
	}
	code, out := e.te.post(t, e.h, "POST", "/api/requests/"+id+"/approve", "", body)
	if code != 200 {
		t.Fatalf("standing approve %s: %d %v", id, code, out)
	}
	return out
}

// issueOperator makes the operator issue the sealed token of an
// operator-mode request (the sweeper stores it).
func (e *revokeEnv) issueOperator(t *testing.T, id string) {
	t.Helper()
	e.fake.mu.Lock()
	e.fake.agRaw = `{"apiVersion":"aja.dev/v1alpha1","kind":"AccessGrant","status":` +
		opStatusJSON("Issued", time.Now().Add(1800*time.Second).Unix(), opSealedToken) + `}`
	e.fake.mu.Unlock()
	e.srv.SweepOperatorGrantsForTest()
}

// postDecision posts an agent decision and returns the status and the
// decoded body.
func (e *revokeEnv) postDecision(t *testing.T, token, id, decision, sigB64 string) (int, map[string]any) {
	t.Helper()
	body := map[string]any{"decision": decision, "signature": sigB64}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", "/api/requests/"+id+"/agent-decision", strings.NewReader(string(raw)))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec.Code, out
}

// decisionDocument fetches the canonical decision document of an agent (the
// document-then-approve pattern).
func (e *revokeEnv) decisionDocument(t *testing.T, name, action string) []byte {
	t.Helper()
	code, _, body := enrollSessionReq(t, e.h, e.cookie, "GET", "/api/agents/decision-document?name="+name+"&action="+action, nil)
	if code != 200 {
		t.Fatalf("decision document %s %s: %d %s", action, name, code, body)
	}
	return body
}

// suspend suspends an agent (the owner does it).
func (e *revokeEnv) suspend(t *testing.T, name string) {
	t.Helper()
	code, out, _ := enrollSessionReq(t, e.h, e.cookie, "POST", "/api/agents/"+name+"/suspend", map[string]any{"reason": "sec3b test"})
	if code != 200 || out["status"] != "suspended" {
		t.Fatalf("suspend %s: %d %v", name, code, out)
	}
}

// standingCount returns the number of active standing approvals.
func (e *revokeEnv) standingCount(t *testing.T) int {
	t.Helper()
	code, _, body := enrollSessionReq(t, e.h, e.cookie, "GET", "/api/standing", nil)
	if code != 200 {
		t.Fatalf("GET /api/standing: %d %s", code, body)
	}
	var list []map[string]any
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatalf("GET /api/standing: %v", err)
	}
	return len(list)
}

// policyVersion returns the version of the policy in force.
func (e *revokeEnv) policyVersion(t *testing.T) float64 {
	t.Helper()
	code, _, body := enrollSessionReq(t, e.h, e.cookie, "GET", "/api/policy", nil)
	if code != 200 {
		t.Fatalf("GET /api/policy: %d %s", code, body)
	}
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	v, _ := out["version"].(float64)
	return v
}

// called reports whether the fake API server recorded the given call
// ("METHOD path").
func (e *revokeEnv) called(call string) bool {
	for _, c := range e.fake.callList() {
		if c == call {
			return true
		}
	}
	return false
}

// stateRecord returns the stored state-file record of a request.
func (e *revokeEnv) stateRecord(t *testing.T, id string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(e.srv.StateFile())
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Requests map[string]map[string]any `json:"requests"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	rec, ok := doc.Requests[id]
	if !ok {
		t.Fatalf("request %s not in the state file", id)
	}
	return rec
}

// accessGrantCall is the DELETE call the operator-mode cleanup makes.
func accessGrantCall(id string) string {
	return "DELETE /apis/aja.dev/v1alpha1/accessgrants/" + strings.ReplaceAll(id, "_", "-")
}

// ---------------------------------------------------------------------------
// Operator mode: the AccessGrant is the access, so it is the thing deleted.

// TestOperatorSuspendDeletesAccessGrant covers a security issue: an
// operator-mode request that is cleaned up (here: the agent is suspended)
// must delete the AccessGrant, which holds the access; the request is marked
// cleaned and the sealed token is dropped.
func TestOperatorSuspendDeletesAccessGrant(t *testing.T) {
	t.Parallel()
	env := setupRevokeServer(t, "operator")

	id := env.createK8sRequest(t, "sec3b-assistant")
	env.approve(t, id)
	env.issueOperator(t, id)
	if rec := env.srv.RequestForTest(id); rec == nil || rec.SealedTokenForTest() == "" {
		t.Fatalf("the operator did not issue the request: %v", rec)
	}

	env.suspend(t, "assistant")

	// The AccessGrant is deleted: the access is gone.
	if !env.called(accessGrantCall(id)) {
		t.Fatalf("the AccessGrant was not deleted: %v", env.fake.callList())
	}
	// The direct-mode objects do not exist in operator mode: none of them
	// is deleted.
	for _, c := range env.fake.callList() {
		if strings.HasPrefix(c, "DELETE ") && !strings.Contains(c, "/accessgrants/") {
			t.Fatalf("operator mode deleted a direct-mode object: %v", env.fake.callList())
		}
	}
	// The request is cleaned and the sealed token is dropped.
	if rec := env.srv.RequestForTest(id); rec == nil || rec.SealedTokenForTest() != "" {
		t.Fatalf("the sealed token was not cleared: %v", rec)
	}
	sr := env.stateRecord(t, id)
	if cleaned, _ := sr["cleaned"].(bool); !cleaned {
		t.Fatalf("the request was not marked cleaned: %v", sr)
	}
	if _, ok := sr["sealed_token"]; ok {
		t.Fatalf("the state file still carries the sealed token: %v", sr)
	}
}

// TestOperatorRemoveDeletesAccessGrant covers the same cleanup on the
// remove path: removing an agent takes its access away too.
func TestOperatorRemoveDeletesAccessGrant(t *testing.T) {
	t.Parallel()
	env := setupRevokeServer(t, "operator")
	env.enrollAgent(t, "helper", "sec3b-helper")

	id := env.createK8sRequest(t, "sec3b-helper")
	env.approve(t, id)
	env.issueOperator(t, id)

	// The owner removes the agent (the document-then-approve pattern).
	doc := env.decisionDocument(t, "helper", "remove")
	assertion := signDoc(t, env.reg, doc)
	code, out, _ := enrollSessionReq(t, env.h, env.cookie, "POST", "/api/agents/helper/remove", assertion)
	if code != 200 || out["status"] != "removed" {
		t.Fatalf("remove: %d %v", code, out)
	}

	if !env.called(accessGrantCall(id)) {
		t.Fatalf("the AccessGrant was not deleted: %v", env.fake.callList())
	}
	if rec := env.srv.RequestForTest(id); rec == nil || rec.SealedTokenForTest() != "" {
		t.Fatalf("the sealed token was not cleared: %v", rec)
	}
	sr := env.stateRecord(t, id)
	if cleaned, _ := sr["cleaned"].(bool); !cleaned {
		t.Fatalf("the request was not marked cleaned: %v", sr)
	}
}

// TestOperatorCharterRevokeDeletesAccessGrant covers the charter
// kill-switch: revoking a charter sweeps the access its workers were given,
// which in operator mode is the AccessGrant.
func TestOperatorCharterRevokeDeletesAccessGrant(t *testing.T) {
	t.Parallel()
	env := setupRevokeServer(t, "operator")

	// The supervisor asks for a charter over the Kubernetes rule.
	body := map[string]any{
		"rules":       []string{"lab-pods"},
		"max_workers": 1,
		"hours":       2,
		"reason":      "sec3b test",
	}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", "/api/charters", strings.NewReader(string(raw)))
	req.Header.Set("Authorization", "Bearer sec3b-sup")
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if rec.Code != 201 {
		t.Fatalf("create charter: %d %s", rec.Code, rec.Body.String())
	}
	var chOut map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &chOut)
	chID, _ := chOut["id"].(string)

	// The owner approves the charter (the challenge is domain-separated).
	code, _, docBytes := enrollSessionReq(t, env.h, env.cookie, "GET", "/api/charters/"+chID+"/document", nil)
	if code != 200 {
		t.Fatalf("charter document: %d", code)
	}
	digest := sha256.Sum256(docBytes)
	challenge := grant.CharterChallenge(digest[:])
	res := softkey.Assert(env.reg.priv, env.reg.spki, -8, env.reg.credID, challenge, testOrigin, testRPID, 0x05)
	assertion := map[string]any{
		"credential_id":      res.CredentialID,
		"client_data_json":   res.ClientDataJSON,
		"authenticator_data": res.AuthenticatorData,
		"signature":          res.Signature,
	}
	code, out, _ := enrollSessionReq(t, env.h, env.cookie, "POST", "/api/charters/"+chID+"/approve", assertion)
	if code != 200 {
		t.Fatalf("approve charter: %d %v", code, out)
	}

	// The supervisor mints a worker.
	wbody, _ := json.Marshal(map[string]any{"name": "w1"})
	wreq := httptest.NewRequest("POST", "/api/charters/"+chID+"/workers", strings.NewReader(string(wbody)))
	wreq.Header.Set("Authorization", "Bearer sec3b-sup")
	wrec := httptest.NewRecorder()
	env.h.ServeHTTP(wrec, wreq)
	if wrec.Code != 201 {
		t.Fatalf("create worker: %d %s", wrec.Code, wrec.Body.String())
	}
	var wOut map[string]any
	_ = json.Unmarshal(wrec.Body.Bytes(), &wOut)
	workerToken, _ := wOut["token"].(string)
	if workerToken == "" {
		t.Fatalf("create worker: no token: %v", wOut)
	}

	// The worker asks for Kubernetes access; a human approves it and the
	// operator issues it.
	id := env.createK8sRequest(t, workerToken)
	env.approve(t, id)
	env.issueOperator(t, id)
	if rec := env.srv.RequestForTest(id); rec == nil || rec.SealedTokenForTest() == "" {
		t.Fatalf("the operator did not issue the request: %v", rec)
	}

	// The supervisor revokes the charter: the kill switch sweeps the
	// workers' access.
	revokeReq := httptest.NewRequest("POST", "/api/charters/"+chID+"/revoke", strings.NewReader(""))
	revokeReq.Header.Set("Authorization", "Bearer sec3b-sup")
	revokeRec := httptest.NewRecorder()
	env.h.ServeHTTP(revokeRec, revokeReq)
	if revokeRec.Code != 200 {
		t.Fatalf("revoke charter: %d %s", revokeRec.Code, revokeRec.Body.String())
	}

	if !env.called(accessGrantCall(id)) {
		t.Fatalf("the AccessGrant was not deleted: %v", env.fake.callList())
	}
	if rec := env.srv.RequestForTest(id); rec == nil || rec.SealedTokenForTest() != "" {
		t.Fatalf("the sealed token was not cleared: %v", rec)
	}
	sr := env.stateRecord(t, id)
	if cleaned, _ := sr["cleaned"].(bool); !cleaned {
		t.Fatalf("the request was not marked cleaned: %v", sr)
	}
}

// TestDirectModeStillDeletesTheThreeObjects covers the direct mode: the
// cleanup deletes the RoleBinding, the Role and the ServiceAccount (and no
// AccessGrant).
func TestDirectModeStillDeletesTheThreeObjects(t *testing.T) {
	t.Parallel()
	env := setupRevokeServer(t, "direct")
	env.fake.tokenResp = tokenBody("SECRET-TOKEN-sec3b", time.Now().Add(1800*time.Second))

	id := env.createK8sRequest(t, "sec3b-assistant")
	out := env.approve(t, id)
	if out["state"] != "approved" {
		t.Fatalf("approve: state = %v, want approved", out["state"])
	}

	env.suspend(t, "assistant")

	name := objName(id)
	want := []string{
		"DELETE /apis/rbac.authorization.k8s.io/v1/namespaces/" + k8sTargetNS + "/rolebindings/" + name,
		"DELETE /apis/rbac.authorization.k8s.io/v1/namespaces/" + k8sTargetNS + "/roles/" + name,
		"DELETE /api/v1/namespaces/" + k8sIdentityNS + "/serviceaccounts/" + name,
	}
	for _, w := range want {
		if !env.called(w) {
			t.Fatalf("%s was not deleted: %v", w, env.fake.callList())
		}
	}
	if env.called(accessGrantCall(id)) {
		t.Fatalf("direct mode deleted an AccessGrant: %v", env.fake.callList())
	}
	sr := env.stateRecord(t, id)
	if cleaned, _ := sr["cleaned"].(bool); !cleaned {
		t.Fatalf("the request was not marked cleaned: %v", sr)
	}
}

// ---------------------------------------------------------------------------
// Suspension and standing approvals.

// TestSuspendRevokesStandings: a suspension
// revokes the agent's standing approvals, and a resumed agent has none.
func TestSuspendRevokesStandings(t *testing.T) {
	t.Parallel()
	env := setupRevokeServer(t, "direct")

	// The agent's request is approved with a standing window.
	id, _ := env.createSSHRequest(t, "sec3b-assistant", "deploy", "echo hello")
	out := env.approveStanding(t, id, 3600)
	if out["standing_id"] == "" {
		t.Fatalf("no standing approval was created: %v", out)
	}
	if n := env.standingCount(t); n != 1 {
		t.Fatalf("standing approvals = %d, want 1", n)
	}

	// Suspending the agent revokes them.
	env.suspend(t, "assistant")
	if n := env.standingCount(t); n != 0 {
		t.Fatalf("standing approvals after the suspend = %d, want 0", n)
	}

	// The resumed agent has none either.
	doc := env.decisionDocument(t, "assistant", "resume")
	assertion := signDoc(t, env.reg, doc)
	code, out, _ := enrollSessionReq(t, env.h, env.cookie, "POST", "/api/agents/assistant/resume", assertion)
	if code != 200 || out["status"] != "active" {
		t.Fatalf("resume: %d %v", code, out)
	}
	if n := env.standingCount(t); n != 0 {
		t.Fatalf("standing approvals after the resume = %d, want 0", n)
	}
}

// ---------------------------------------------------------------------------
// Approvals of suspended agents do not count.

// TestSuspendedApprovalDoesNotCount: an
// approval recorded by an agent that is then suspended does not count, so a
// request that needs two approvals is not completed by one further
// approval.
func TestSuspendedApprovalDoesNotCount(t *testing.T) {
	t.Parallel()
	env := setupRevokeServer(t, "direct")

	// A request that needs two approvals (the "web2" rule).
	id, grantBytes := env.createSSHRequest(t, "sec3b-assistant", "readonly", "echo hello")
	digest := sha256.Sum256(grantBytes)
	sig := signDecision(t, env.reviewerKey, "approve", digest[:])
	code, out := env.postDecision(t, "sec3b-reviewer", id, "approve", sig)
	if code != 200 {
		t.Fatalf("agent approve: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("state = %v, want pending (the rule needs two approvals)", out["state"])
	}

	// The reviewing agent is suspended: its approval no longer counts.
	env.suspend(t, "reviewer")

	// The person's approval does not complete the request.
	assertion := buildAssertion(t, env.reg, env.reg.credID, grantBytes)
	code, out = postAssertion(t, env.te, env.h, id, "/approve", assertion)
	if code != 200 {
		t.Fatalf("person approve: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("state = %v, want pending (the suspended agent's approval must not count)", out["state"])
	}
	reqs, _ := out["requirements"].([]any)
	if len(reqs) != 1 {
		t.Fatalf("requirements = %v, want one", out["requirements"])
	}
	r0, _ := reqs[0].(map[string]any)
	if have, _ := r0["have"].(float64); have != 1 {
		t.Fatalf("have = %v, want 1 (the suspended agent's approval does not count)", r0["have"])
	}
}

// ---------------------------------------------------------------------------
// A decision by a suspended agent.

// blockingReader is a request body that blocks until it is released: the
// test uses it to suspend the deciding agent between the authentication and
// the lock.
type blockingReader struct {
	release chan struct{}
	entered chan struct{}
	once    sync.Once
	mu      sync.Mutex
	data    []byte
}

func (b *blockingReader) Read(p []byte) (int, error) {
	b.once.Do(func() { close(b.entered) })
	<-b.release
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, b.data)
	b.data = b.data[n:]
	return n, nil
}

// TestDecisionBySuspendedAgent: an agent
// suspended between the authentication and the lock cannot decide: the
// decision is refused with 401 agent_suspended.
func TestDecisionBySuspendedAgent(t *testing.T) {
	t.Parallel()
	env := setupRevokeServer(t, "direct")

	// A request the reviewer may decide (the "web2" rule).
	id, grantBytes := env.createSSHRequest(t, "sec3b-assistant", "readonly", "echo hello")
	digest := sha256.Sum256(grantBytes)
	sig := signDecision(t, env.reviewerKey, "approve", digest[:])

	body, _ := json.Marshal(map[string]any{"decision": "approve", "signature": sig})
	br := &blockingReader{release: make(chan struct{}), entered: make(chan struct{}), data: body}
	req := httptest.NewRequest("POST", "/api/requests/"+id+"/agent-decision", br)
	req.Header.Set("Authorization", "Bearer sec3b-reviewer")
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		env.h.ServeHTTP(rec, req)
		close(done)
	}()

	// The handler has authenticated and is waiting for the body: the agent
	// is suspended now, between the authentication and the lock.
	<-br.entered
	env.suspend(t, "reviewer")
	close(br.release)
	<-done

	if rec.Code != 401 {
		t.Fatalf("decision by a suspended agent: %d %s, want 401", rec.Code, rec.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["error"] != "agent_suspended" {
		t.Fatalf("error = %v, want agent_suspended", out["error"])
	}
	// The request is still pending: the decision was not applied.
	if r := env.srv.RequestForTest(id); r == nil || r.StateForTest() != "pending" {
		t.Fatalf("the request is not pending: %v", r)
	}
}

// ---------------------------------------------------------------------------
// A non-pending grant belongs to the request's own agent.

// TestGrantIsOnlyReadableByItsAgent: another
// agent's token reads nothing of a non-pending grant (404 not_found), while
// the request's own agent reads it.
func TestGrantIsOnlyReadableByItsAgent(t *testing.T) {
	t.Parallel()
	env := setupRevokeServer(t, "direct")

	id, _ := env.createSSHRequest(t, "sec3b-assistant", "deploy", "echo hello")
	env.approve(t, id)

	// Another agent: 404 not_found.
	req := httptest.NewRequest("GET", "/api/requests/"+id+"/grant", nil)
	req.Header.Set("Authorization", "Bearer sec3b-reviewer")
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if rec.Code != 404 {
		t.Fatalf("other agent's grant: %d %s, want 404", rec.Code, rec.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["error"] != "not_found" {
		t.Fatalf("error = %v, want not_found", out["error"])
	}

	// The request's own agent: the grant.
	req = httptest.NewRequest("GET", "/api/requests/"+id+"/grant", nil)
	req.Header.Set("Authorization", "Bearer sec3b-assistant")
	rec = httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("own agent's grant: %d %s, want 200", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), id) {
		t.Fatalf("the grant body does not carry the request id: %s", rec.Body.String())
	}

	// A session reads it too (unchanged).
	sreq := httptest.NewRequest("GET", "/api/requests/"+id+"/grant", nil)
	sreq.AddCookie(&http.Cookie{Name: "aja_session", Value: env.cookie})
	srec := httptest.NewRecorder()
	env.h.ServeHTTP(srec, sreq)
	if srec.Code != 200 {
		t.Fatalf("session's grant: %d %s, want 200", srec.Code, srec.Body.String())
	}
}

// ---------------------------------------------------------------------------
// The hourly allow-use count survives a restart.

// TestAllowUseCountSurvivesRestart: the
// allow-rule hourly limit (allowUsesLocked) counts the requests of the last
// hour; after a restart the count must be the same, so the limit still
// applies.
func TestAllowUseCountSurvivesRestart(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := setupRevokeServerWithPolicy(t, dir, "direct", revokeAllowPolicyText)

	// The allow rule pre-approves the request: 20 of them fill the hourly
	// limit (policy.AllowUsesPerHour).
	for i := 0; i < 20; i++ {
		code, out := env.allowRequest(t)
		if code != 201 {
			t.Fatalf("allow request %d: %d %v", i, code, out)
		}
		if out["state"] != "approved" || out["allow_rule"] != "web-status" {
			t.Fatalf("allow request %d: %v, want an approved request with allow_rule web-status", i, out)
		}
	}
	// The 21st request is not pre-approved any more: the limit is reached.
	code, out := env.allowRequest(t)
	if code != 201 {
		t.Fatalf("allow request 20: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("allow request 20: state = %v, want pending (the hourly limit is reached)", out["state"])
	}

	// Restart the server from the same files.
	cfgPath := filepath.Join(dir, "poc.json")
	s2 := mustServer(t, cfgPath)
	env2 := &revokeEnv{
		srv:      s2,
		fake:     env.fake,
		dir:      dir,
		h:        s2.Routes(),
		reg:      env.reg,
		cookie:   env.cookie,
		agentPub: env.agentPub,
		te:       &testEnv{srv: s2, regToken: s2.RegistrationToken(), token: "sec3b-assistant", agentPub: env.agentPub},
	}

	// The count is unchanged: the request is still not pre-approved.
	code, out = env2.allowRequest(t)
	if code != 201 {
		t.Fatalf("allow request after the restart: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("allow request after the restart: state = %v, want pending (the hourly count survived the restart)", out["state"])
	}
	if _, ok := out["allow_rule"]; ok {
		t.Fatalf("allow request after the restart carries allow_rule: %v", out)
	}
}

// allowRequest posts a request the allow rule matches and returns the
// status and the decoded body.
func (e *revokeEnv) allowRequest(t *testing.T) (int, map[string]any) {
	t.Helper()
	body := map[string]any{
		"host":        "web1",
		"login":       "deploy",
		"public_key":  e.agentPub,
		"ttl_seconds": 600,
		"command":     "systemctl status nginx",
		"reason":      "sec3b test",
	}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", "/api/requests", strings.NewReader(string(raw)))
	req.Header.Set("Authorization", "Bearer sec3b-assistant")
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec.Code, out
}

// ---------------------------------------------------------------------------
// Removing an agent does not move the policy version.

// TestRemoveKeepsThePolicyVersion: removing an
// agent must not bump the policy version (the text did not change), so the
// other pending requests stay approvable.
func TestRemoveKeepsThePolicyVersion(t *testing.T) {
	t.Parallel()
	env := setupRevokeServer(t, "direct")
	env.enrollAgent(t, "helper", "sec3b-helper")

	// Another agent's pending request.
	id, grantBytes := env.createSSHRequest(t, "sec3b-assistant", "deploy", "echo hello")

	before := env.policyVersion(t)
	if before != 1 {
		t.Fatalf("policy version = %v, want 1", before)
	}

	// The owner removes the other agent.
	doc := env.decisionDocument(t, "helper", "remove")
	assertion := signDoc(t, env.reg, doc)
	code, out, _ := enrollSessionReq(t, env.h, env.cookie, "POST", "/api/agents/helper/remove", assertion)
	if code != 200 || out["status"] != "removed" {
		t.Fatalf("remove: %d %v", code, out)
	}

	// The policy version did not move.
	after := env.policyVersion(t)
	if after != before {
		t.Fatalf("policy version after the remove = %v, want %v", after, before)
	}

	// The pending request is still approvable.
	assertion = buildAssertion(t, env.reg, env.reg.credID, grantBytes)
	code, out = postAssertion(t, env.te, env.h, id, "/approve", assertion)
	if code != 200 {
		t.Fatalf("approve after the remove: %d %v", code, out)
	}
	if out["state"] != "approved" {
		t.Fatalf("state = %v, want approved (the pending request survived the remove)", out["state"])
	}
}
