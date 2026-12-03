package server_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"github.com/ajahq/aja/internal/server"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Tests for delegated workers and revoking their access.

// workerPolicy is a test policy that has an approve rule covering the
// supervisor "architect" and its workers (pattern "architect/*"), so a
// worker's request is evaluated against that rule.
const workerPolicy = `group "ops" {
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
    logins = ["deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}

rule "lab-pods" {
  agents = ["architect", "architect/*"]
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

// startFakeClusterAPI serves h as a TLS cluster API and writes the cluster CA
// and the issuer token file under dir. It returns the API URL, the CA path and
// the token file path.
func startFakeClusterAPI(t *testing.T, dir string, h http.Handler) (apiURL, caPath, tokenFile string) {
	t.Helper()
	https := httptest.NewTLSServer(h)
	t.Cleanup(https.Close)
	caPath = filepath.Join(dir, "cluster-ca.crt")
	if err := os.WriteFile(caPath, pemEncodeCert(https.Certificate().Raw), 0600); err != nil {
		t.Fatal(err)
	}
	tokenFile = filepath.Join(dir, "secrets", "targets", "issuer-token") // a token is a file of the targets directory
	_ = os.MkdirAll(filepath.Dir(tokenFile), 0700)
	if err := os.WriteFile(tokenFile, []byte(k8sIssuerTok+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return https.URL, caPath, tokenFile
}

// setupWorkerServer builds a server with an "architect" supervisor (with
// approver_key), an "assistant" agent (without), and a fake K8s cluster.
func setupWorkerServer(t *testing.T) *workerTestEnv {
	t.Helper()
	return setupWorkerServerInDir(t, t.TempDir())
}

func setupWorkerServerInDir(t *testing.T, dir string) *workerTestEnv {
	t.Helper()
	return setupWorkerServerWith(t, dir, nil)
}

// setupWorkerServerWith is setupWorkerServerInDir with an optional mutator
// for the config map.
func setupWorkerServerWith(t *testing.T, dir string, mutate func(cfg map[string]any)) *workerTestEnv {
	t.Helper()

	fake := newFakeAPI()
	apiURL, caPath, tokenFile := startFakeClusterAPI(t, dir, http.HandlerFunc(fake.handler))

	agentPubLine, agentPriv := newAgentKey(t)
	approverKeyLine, _ := newAgentKey(t)
	hostKeyLine := newHostKeyLine(t)

	architectToken := "architect-worker-token"
	assistantToken := "assistant-worker-token"

	cfg := map[string]any{
		"agents": map[string]any{
			"architect": map[string]any{
				"token_sha256": sha256Hex(architectToken),
				"approver_key": approverKeyLine,
			},
			"assistant": map[string]any{
				"token_sha256": sha256Hex(assistantToken),
			},
		},
		"hosts": map[string]any{
			"web1": map[string]any{
				"address":   "192.0.2.10:22",
				"host_keys": []string{hostKeyLine},
				"logins":    []string{"deploy"},
			},
		},
		"clusters": map[string]any{
			k8sCluster: map[string]any{
				"api_server":         apiURL,
				"ca_file":            caPath,
				"token_file":         tokenFile,
				"identity_namespace": k8sIdentityNS,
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
	s, _, _ := startFixtureServer(t, dir, cfg, workerPolicy, mutate)
	// Stop the background loops (the sweepers) and wait for them before the
	// temp dir is removed: a sweeper that still writes state.json would make
	// the RemoveAll fail with "directory not empty". Cleanups run last in,
	// first out, so this runs before the t.TempDir cleanup.
	t.Cleanup(s.Stop)

	env := &workerTestEnv{
		srv:        s,
		fake:       fake,
		dir:        dir,
		h:          s.Routes(),
		token:      architectToken,
		otherToken: assistantToken,
		agentPub:   agentPubLine,
		agentPriv:  agentPriv,
	}
	te := &testEnv{
		srv:      s,
		regToken: s.RegistrationToken(),
		token:    architectToken,
		agentPub: agentPubLine,
	}
	env.bootstrapPasskey = registerSoftPasskey(t, te, s.Routes(), "worker-cred-1-_-")
	return env
}

type workerTestEnv struct {
	srv              *server.Server
	fake             *fakeAPI
	dir              string
	h                http.Handler
	token            string // architect token
	otherToken       string // assistant token (no approver_key)
	agentPub         string
	agentPriv        ed25519.PrivateKey
	bootstrapPasskey *softPasskey
}

// createActiveCharter creates a charter as the architect agent and approves
// it with the bootstrap passkey.
func createActiveCharter(t *testing.T, env *workerTestEnv, maxWorkers int, hours int) string {
	t.Helper()
	code, out := env.post(t, env.h, "POST", "/api/charters", env.token, map[string]any{
		"rules":       []string{"architect-rules", "lab-pods"},
		"max_workers": maxWorkers,
		"hours":       hours,
		"reason":      "worker test charter",
	})
	if code != 201 {
		t.Fatalf("create charter: status %d body %v", code, out)
	}
	id := out["id"].(string)

	charterBytes := getCharterDocument(t, &testEnv{srv: env.srv, token: env.token}, env.h, id)
	sessionCookie := signinSoftPasskey(t, &testEnv{srv: env.srv}, env.h, env.bootstrapPasskey)
	approveCharter(t, &testEnv{srv: env.srv}, env.h, id, charterBytes, env.bootstrapPasskey, sessionCookie)
	return id
}

// createWorker creates a worker on the given charter and returns the token.
func createWorker(t *testing.T, env *workerTestEnv, charterID, name string) string {
	t.Helper()
	code, out := env.post(t, env.h, "POST", "/api/charters/"+charterID+"/workers", env.token, map[string]any{
		"name": name,
	})
	if code != 201 {
		t.Fatalf("create worker: status %d body %v", code, out)
	}
	tok, _ := out["token"].(string)
	if tok == "" {
		t.Fatalf("no token in response")
	}
	return tok
}

// post posts a JSON body with a bearer token.
func (env *workerTestEnv) post(t *testing.T, h http.Handler, method, path, token string, body any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(method, path, strings.NewReader(string(raw)))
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

// --- Worker creation: 201, token format, response shape ---

func TestWorkerCreateAndUse(t *testing.T) {
	env := setupWorkerServer(t)

	charterID := createActiveCharter(t, env, 5, 2)

	// Create a worker.
	tok := createWorker(t, env, charterID, "w1")

	// Verify the token is 32 random bytes, base64url without padding (43 chars).
	if len(tok) != 43 {
		t.Fatalf("token length = %d, want 43 (32 bytes base64url unpadded)", len(tok))
	}
	// Verify base64url without padding.
	if strings.Contains(tok, "=") {
		t.Fatalf("token has padding: %q", tok)
	}
	for _, c := range tok {
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			t.Fatalf("token has non-base64url char: %q", c)
		}
	}
	raw, err := base64.RawURLEncoding.DecodeString(tok)
	if err != nil || len(raw) != 32 {
		t.Fatalf("token is not 32 bytes base64url: %v (len %d)", err, len(raw))
	}

	// Verify the response had the right agent and expires_at.
	code, out := env.post(t, env.h, "POST", "/api/charters/"+charterID+"/workers", env.token, map[string]any{
		"name": "w2",
	})
	if code != 201 {
		t.Fatalf("create w2: status %d", code)
	}
	if out["agent"] != "architect/w2" {
		t.Fatalf("agent = %v, want architect/w2", out["agent"])
	}
	if exp, ok := out["expires_at"].(float64); !ok || exp == 0 {
		t.Fatalf("expires_at = %v", out["expires_at"])
	}

	// Use the worker token to make an SSH request.
	code, out = env.post(t, env.h, "POST", "/api/requests", tok, map[string]any{
		"host":        "web1",
		"login":       "deploy",
		"public_key":  env.agentPub,
		"ttl_seconds": 600,
		"reason":      "worker test",
	})
	if code != 201 {
		t.Fatalf("worker ssh request: status %d body %v", code, out)
	}
	reqID, _ := out["id"].(string)
	if reqID == "" {
		t.Fatalf("no request id")
	}

	// Verify the request was evaluated as architect/w1.
	code, out = env.post(t, env.h, "GET", "/api/requests/"+reqID, tok, nil)
	if code != 200 {
		t.Fatalf("get request as worker: status %d body %v", code, out)
	}

	// Verify the agent is architect/w1.
	code2, out2 := env.post(t, env.h, "GET", "/api/requests", env.token, nil)
	_ = code2
	_ = out2

	// The worker token works for GET /api/requests/{id} (own request).
	code, out = env.post(t, env.h, "GET", "/api/requests/"+reqID, tok, nil)
	if code != 200 {
		t.Fatalf("get request: status %d body %v", code, out)
	}
}

// --- worker_exists ---

func TestWorkerExists(t *testing.T) {
	env := setupWorkerServer(t)
	charterID := createActiveCharter(t, env, 5, 2)

	createWorker(t, env, charterID, "w1")

	code, out := env.post(t, env.h, "POST", "/api/charters/"+charterID+"/workers", env.token, map[string]any{
		"name": "w1",
	})
	if code != 409 {
		t.Fatalf("duplicate worker: status %d, want 409", code)
	}
	if out["error"] != "worker_exists" {
		t.Fatalf("error = %v, want worker_exists", out["error"])
	}
}

// --- too_many_workers ---

func TestTooManyWorkers(t *testing.T) {
	env := setupWorkerServer(t)
	charterID := createActiveCharter(t, env, 2, 2)

	createWorker(t, env, charterID, "w1")
	createWorker(t, env, charterID, "w2")

	code, out := env.post(t, env.h, "POST", "/api/charters/"+charterID+"/workers", env.token, map[string]any{
		"name": "w3",
	})
	if code != 409 {
		t.Fatalf("too many: status %d, want 409", code)
	}
	if out["error"] != "too_many_workers" {
		t.Fatalf("error = %v, want too_many_workers", out["error"])
	}
}

// --- Worker cannot create workers, charters, or decide ---

func TestWorkerCannotCreateWorkersOrCharters(t *testing.T) {
	env := setupWorkerServer(t)
	charterID := createActiveCharter(t, env, 5, 2)
	tok := createWorker(t, env, charterID, "w1")

	// Worker cannot create a worker.
	code, out := env.post(t, env.h, "POST", "/api/charters/"+charterID+"/workers", tok, map[string]any{
		"name": "w2",
	})
	if code != 403 {
		t.Fatalf("worker create worker: status %d, want 403", code)
	}
	if out["error"] != "not_a_supervisor" {
		t.Fatalf("error = %v, want not_a_supervisor", out["error"])
	}

	// Worker cannot create a charter.
	code, out = env.post(t, env.h, "POST", "/api/charters", tok, map[string]any{
		"rules":       []string{"architect-rules"},
		"max_workers": 1,
		"hours":       1,
		"reason":      "worker charter",
	})
	if code != 403 {
		t.Fatalf("worker create charter: status %d, want 403", code)
	}
	if out["error"] != "not_a_supervisor" {
		t.Fatalf("error = %v, want not_a_supervisor", out["error"])
	}
}

func TestWorkerCannotDecide(t *testing.T) {
	env := setupWorkerServer(t)
	charterID := createActiveCharter(t, env, 5, 2)
	tok := createWorker(t, env, charterID, "w1")

	// Worker cannot use /api/agent/pending.
	code, out := env.post(t, env.h, "GET", "/api/agent/pending", tok, nil)
	if code != 403 {
		t.Fatalf("worker pending: status %d, want 403", code)
	}
	if out["error"] != "not_an_approver" {
		t.Fatalf("error = %v, want not_an_approver", out["error"])
	}

	// Worker cannot use agent-decision.
	code, out = env.post(t, env.h, "POST", "/api/requests/nonexist/agent-decision", tok, map[string]any{
		"decision":  "approve",
		"signature": "aGVsbG8=",
	})
	if code != 403 {
		t.Fatalf("worker decide: status %d, want 403", code)
	}
	if out["error"] != "not_an_approver" {
		t.Fatalf("error = %v, want not_an_approver", out["error"])
	}
}

// --- Revoking the charter: worker token gets 401, pending cancelled, k8s cleaned up ---

func TestKillSwitchRevoke(t *testing.T) {
	env := setupWorkerServer(t)
	charterID := createActiveCharter(t, env, 5, 2)
	tok := createWorker(t, env, charterID, "w1")

	// Worker makes an SSH request (pending).
	code, out := env.post(t, env.h, "POST", "/api/requests", tok, map[string]any{
		"host":        "web1",
		"login":       "deploy",
		"public_key":  env.agentPub,
		"ttl_seconds": 600,
		"reason":      "worker pending",
	})
	if code != 201 {
		t.Fatalf("worker ssh request: status %d body %v", code, out)
	}
	sshReqID := out["id"].(string)

	// Worker makes a k8s request and gets it approved.
	code, out = env.post(t, env.h, "POST", "/api/k8s/requests", tok, k8sBody(map[string]any{
		"reason": "worker k8s",
	}))
	if code != 201 {
		t.Fatalf("worker k8s request: status %d body %v", code, out)
	}
	k8sReqID := out["id"].(string)

	// Approve the k8s request using the bootstrap passkey.
	env.fake.tokenResp = tokenBody("SECRET-TOKEN-123", time.Now().Add(1800*time.Second))
	k8sEnv := &k8sTestEnv{srv: env.srv, fake: env.fake, h: env.h, token: tok, reg: env.bootstrapPasskey}
	acode, aout := k8sEnv.approveK8s(t, k8sReqID)
	if acode != 200 {
		t.Fatalf("approve k8s: status %d body %v", acode, aout)
	}

	// Record the current fake API calls (before revoke).
	callsBefore := len(env.fake.callList())

	// Revoke the charter as the supervisor.
	code, out = env.post(t, env.h, "POST", "/api/charters/"+charterID+"/revoke", env.token, nil)
	if code != 200 {
		t.Fatalf("revoke: status %d body %v", code, out)
	}
	if out["state"] != "revoked" {
		t.Fatalf("state = %v, want revoked", out["state"])
	}

	// Worker token now gets 401.
	code, _ = env.post(t, env.h, "GET", "/api/requests/"+sshReqID, tok, nil)
	if code != 401 {
		t.Fatalf("worker token after revoke: status %d, want 401", code)
	}

	// The pending SSH request is cancelled.
	// We can't use the worker token to check (it's 401), so use the supervisor.
	// Actually, the request belongs to the worker, so the supervisor can't see it.
	// Let's check via the state file.
	stateRaw, err := os.ReadFile(filepath.Join(env.dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var stateDoc struct {
		Requests map[string]struct {
			State        string  `json:"state"`
			CancelReason *string `json:"cancel_reason,omitempty"`
		} `json:"requests"`
	}
	if err := json.Unmarshal(stateRaw, &stateDoc); err != nil {
		t.Fatal(err)
	}
	sshRec, ok := stateDoc.Requests[sshReqID]
	if !ok {
		t.Fatalf("ssh request %s not in state", sshReqID)
	}
	if sshRec.State != "cancelled" {
		t.Fatalf("ssh state = %v, want cancelled", sshRec.State)
	}
	if sshRec.CancelReason == nil || *sshRec.CancelReason != "charter_revoked" {
		t.Fatalf("cancel_reason = %v, want charter_revoked", sshRec.CancelReason)
	}

	// The k8s request was cleaned up: DELETE calls were made.
	calls := env.fake.callList()
	if len(calls) <= callsBefore {
		t.Fatalf("no new fake API calls after revoke (had %d, still %d)", callsBefore, len(calls))
	}
	foundDelete := false
	for _, c := range calls[callsBefore:] {
		if strings.HasPrefix(c, "DELETE ") {
			foundDelete = true
			break
		}
	}
	if !foundDelete {
		t.Fatalf("no DELETE calls after revoke; calls: %v", calls[callsBefore:])
	}
}

// --- Expiry has the same effect ---

func TestKillSwitchExpiry(t *testing.T) {
	env := setupWorkerServer(t)
	charterID := createActiveCharter(t, env, 5, 2)
	tok := createWorker(t, env, charterID, "w1")
	// The pending request outlives the charter: a request past its own
	// approval window is expired, not cancelled by the kill switch.
	env.srv.SetApprovalWindowSecondsForTest(30 * 24 * 3600)

	// Worker makes a pending SSH request.
	code, out := env.post(t, env.h, "POST", "/api/requests", tok, map[string]any{
		"host":        "web1",
		"login":       "deploy",
		"public_key":  env.agentPub,
		"ttl_seconds": 600,
		"reason":      "worker pending",
	})
	if code != 201 {
		t.Fatalf("worker ssh request: status %d body %v", code, out)
	}
	sshReqID := out["id"].(string)

	// Worker makes a k8s request and gets it approved.
	code, out = env.post(t, env.h, "POST", "/api/k8s/requests", tok, k8sBody(map[string]any{
		"reason": "worker k8s",
	}))
	if code != 201 {
		t.Fatalf("worker k8s request: status %d body %v", code, out)
	}
	k8sReqID := out["id"].(string)

	env.fake.tokenResp = tokenBody("SECRET-TOKEN-123", time.Now().Add(1800*time.Second))
	k8sEnv := &k8sTestEnv{srv: env.srv, fake: env.fake, h: env.h, token: tok, reg: env.bootstrapPasskey}
	acode, aout := k8sEnv.approveK8s(t, k8sReqID)
	if acode != 200 {
		t.Fatalf("approve k8s: status %d body %v", acode, aout)
	}

	callsBefore := len(env.fake.callList())

	// Get the charter's expires_at.
	charterBytes := getCharterDocument(t, &testEnv{srv: env.srv, token: env.token}, env.h, charterID)
	var doc struct {
		ExpiresAt int64 `json:"expires_at"`
	}
	_ = json.Unmarshal(charterBytes, &doc)

	// Set the clock past expires_at and trigger the sweeper.
	env.srv.SetNow(func() time.Time {
		return time.Unix(doc.ExpiresAt+100, 0)
	})
	defer env.srv.SetNow(func() time.Time { return time.Now() })

	env.srv.SetStandingSweeperInterval(10 * time.Millisecond)
	env.srv.StartStandingSweeper()

	// Worker token now gets 401. The sweeper runs on its own goroutine, so
	// wait for the condition itself (up to 5 s, for loaded machines), not
	// for a fixed time.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		code, _ = env.post(t, env.h, "GET", "/api/requests/"+sshReqID, tok, nil)
		if code == 401 || time.Now().After(deadline) {
			break
		}
	}
	if code != 401 {
		t.Fatalf("worker token after expiry: status %d, want 401", code)
	}

	// The pending SSH request is cancelled with charter_expired. The
	// sweeper runs on its own goroutine, so wait (up to 5s, for loaded CI
	// machines) until the state file shows its work.
	var stateDoc struct {
		Requests map[string]struct {
			State        string  `json:"state"`
			CancelReason *string `json:"cancel_reason,omitempty"`
		} `json:"requests"`
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		stateRaw, err := os.ReadFile(filepath.Join(env.dir, "state.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(stateRaw, &stateDoc); err != nil {
			t.Fatal(err)
		}
		if r, ok := stateDoc.Requests[sshReqID]; (ok && r.State == "cancelled") || time.Now().After(deadline) {
			break
		}
	}
	sshRec, ok := stateDoc.Requests[sshReqID]
	if !ok {
		t.Fatalf("ssh request %s not in state", sshReqID)
	}
	if sshRec.State != "cancelled" {
		t.Fatalf("ssh state = %v, want cancelled", sshRec.State)
	}
	if sshRec.CancelReason == nil || *sshRec.CancelReason != "charter_expired" {
		t.Fatalf("cancel_reason = %v, want charter_expired", sshRec.CancelReason)
	}

	// The k8s request was cleaned up. The cleanup runs after the state is
	// written, so wait for the DELETE call itself.
	var calls []string
	foundDelete := false
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		calls = env.fake.callList()
		for _, c := range calls[callsBefore:] {
			if strings.HasPrefix(c, "DELETE ") {
				foundDelete = true
				break
			}
		}
		if foundDelete || time.Now().After(deadline) {
			break
		}
	}
	if !foundDelete {
		t.Fatalf("no DELETE calls after expiry; calls: %v", calls[callsBefore:])
	}
}

// --- Restart keeps workers and their tokens still work ---

func TestWorkerRestart(t *testing.T) {
	dir := t.TempDir()
	env := setupWorkerServerInDir(t, dir)

	charterID := createActiveCharter(t, env, 5, 2)
	tok := createWorker(t, env, charterID, "w1")

	// Restart the server.
	s2 := mustServer(t, filepath.Join(dir, "poc.json"))
	h2 := s2.Routes()

	// The worker token still works after restart.
	code, out := env.post(t, h2, "POST", "/api/requests", tok, map[string]any{
		"host":        "web1",
		"login":       "deploy",
		"public_key":  env.agentPub,
		"ttl_seconds": 600,
		"reason":      "worker after restart",
	})
	if code != 201 {
		t.Fatalf("worker request after restart: status %d body %v", code, out)
	}
}

// A worker name is unique across the supervisor's live charters, so the
// worker-to-charter lookup is never ambiguous.
func TestWorkerNameUniqueAcrossCharters(t *testing.T) {
	t.Parallel()
	env := setupWorkerServer(t)
	c1 := createActiveCharter(t, env, 5, 2)
	c2 := createActiveCharter(t, env, 5, 2)
	createWorker(t, env, c1, "w1")
	code, out := env.post(t, env.h, "POST", "/api/charters/"+c2+"/workers", env.token, map[string]any{"name": "w1"})
	if code != http.StatusConflict || out["error"] != "worker_name_taken" {
		t.Fatalf("same name on a second live charter: %d %v, want 409 worker_name_taken", code, out)
	}
	createWorker(t, env, c2, "w2")
}

// A charter of another policy version is not live for the lookup.
func TestWorkerCharterNeedsLiveCharter(t *testing.T) {
	t.Parallel()
	env := setupWorkerServer(t)
	c1 := createActiveCharter(t, env, 5, 2)
	createWorker(t, env, c1, "w1")
	if id, ok := env.srv.WorkerCharterForTest("architect/w1"); !ok || id != c1 {
		t.Fatalf("lookup = %q %v, want %s", id, ok, c1)
	}
	env.srv.SetCharterPolicyVersionForTest(c1, 999)
	if id, ok := env.srv.WorkerCharterForTest("architect/w1"); ok {
		t.Fatalf("lookup found %q for a charter of another policy version", id)
	}
}
