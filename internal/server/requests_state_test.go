package server_test

import (
	"encoding/json"
	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/server"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// One request state on the wire: every endpoint that reports a request state
// (GET /api/requests/{id}, X-Aja-State of the grant document, /api/inbox,
// the agent page list) shows the same value, and a failed request keeps its
// real error across a restart.

// ownerEnv restarts env's server with gracie (the bootstrap person) as the
// recovery owner, so the session may read the agent page, and signs in.
func ownerEnv(t *testing.T, env *k8sTestEnv) (*k8sTestEnv, string) {
	t.Helper()
	cfgPath := filepath.Join(env.dir, "poc.json")
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["recovery_owner"] = "gracie"
	raw, _ = json.Marshal(cfg)
	if err := os.WriteFile(cfgPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	e2 := restartedEnv(t, env)
	cookie := signinSoftPasskey(t, &testEnv{srv: e2.srv, regToken: e2.srv.RegistrationToken(), token: e2.token}, e2.h, e2.reg)
	return e2, cookie
}

// wireStates collects the state of one request as five endpoints report it.
func wireStates(t *testing.T, env *k8sTestEnv, cookie, id string) map[string]string {
	t.Helper()
	out := map[string]string{}
	_, status := env.getK8sStatus(t, id, env.token)
	out["get"], _ = status["state"].(string)

	req := httptest.NewRequest("GET", "/api/requests/"+id+"/grant", nil)
	req.Header.Set("Authorization", "Bearer "+env.token)
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	out["grant"] = rec.Header().Get("X-Aja-State")

	req = httptest.NewRequest("GET", "/api/inbox", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec = httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	var inbox struct {
		Pending []map[string]any `json:"pending"`
		Recent  []map[string]any `json:"recent"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &inbox)
	for _, e := range append(inbox.Pending, inbox.Recent...) {
		if e["id"] == id {
			out["inbox"], _ = e["state"].(string)
		}
	}

	req = httptest.NewRequest("GET", "/api/agents/assistant", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec = httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	var agent struct {
		Requests []map[string]any `json:"requests"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &agent)
	for _, e := range agent.Requests {
		if e["id"] == id {
			out["agent"], _ = e["state"].(string)
			if vb, _ := e["valid_before"].(string); vb != "" {
				out["agent_valid_before"] = vb
			}
		}
	}
	return out
}

func wantWire(t *testing.T, got map[string]string, want string) {
	t.Helper()
	for _, k := range []string{"get", "grant", "inbox", "agent"} {
		if got[k] != want {
			t.Fatalf("%s state = %q, want %q (all: %v)", k, got[k], want, got)
		}
	}
}

// TestWireStateOperatorIssuingApprovedExpired: an operator request the
// operator has not answered reads "issuing" everywhere, "approved" once the
// sealed token is stored and "expired" once valid_before has passed.
func TestWireStateOperatorIssuingApprovedExpired(t *testing.T) {
	t.Parallel()
	env, cookie := ownerEnv(t, setupOperatorK8sServer(t, ""))
	id, _ := approveOperator(t, env)

	wantWire(t, wireStates(t, env, cookie, id), "issuing")

	base := time.Now()
	env.fake.mu.Lock()
	env.fake.agRaw = `{"apiVersion":"aja.dev/v1alpha1","kind":"AccessGrant","status":` + opStatusJSON("Issued", base.Add(1800*time.Second).Unix(), opSealedToken) + `}`
	env.fake.mu.Unlock()
	env.srv.SweepOperatorGrantsForTest()
	got := wireStates(t, env, cookie, id)
	wantWire(t, got, "approved")
	if got["agent_valid_before"] == "" {
		t.Fatalf("agent page list has no valid_before: %v", got)
	}

	env.srv.SetNow(func() time.Time { return base.Add(1801 * time.Second) })
	got = wireStates(t, env, cookie, id)
	wantWire(t, got, "expired")
	if got["agent_valid_before"] == "" {
		t.Fatalf("expired entry has no valid_before: %v", got)
	}
}

// TestWireStateIssuingNeverStoredExpired: an operator request nobody
// answered, past its provisional valid_before, reads "expired".
func TestWireStateIssuingNeverStoredExpired(t *testing.T) {
	t.Parallel()
	env, cookie := ownerEnv(t, setupOperatorK8sServer(t, ""))
	id, _ := approveOperator(t, env)
	env.srv.SetNow(func() time.Time { return time.Now().Add(1801 * time.Second) })
	wantWire(t, wireStates(t, env, cookie, id), "expired")
}

// TestFailedSSHRequestKeepsErrorAfterRestart: the stored failure code of an
// SSH request is restored, and a failure without one reports "internal",
// not a Kubernetes code.
func TestFailedSSHRequestKeepsErrorAfterRestart(t *testing.T) {
	t.Parallel()
	env := setupK8sServer(t)
	code, out := env.sshRequest(t, env.token, nil)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	withErr, _ := out["id"].(string)
	code, out = env.sshRequest(t, env.token, nil)
	if code != http.StatusCreated {
		t.Fatalf("create 2: %d %v", code, out)
	}
	noErr, _ := out["id"].(string)

	var doc map[string]any
	if err := json.Unmarshal(stateFileRaw(t, env), &doc); err != nil {
		t.Fatal(err)
	}
	reqs := doc["requests"].(map[string]any)
	a := reqs[withErr].(map[string]any)
	a["state"], a["fail_error"] = "failed", "charter_ended"
	reqs[noErr].(map[string]any)["state"] = "failed"
	raw, _ := json.Marshal(doc)
	if err := os.WriteFile(env.srv.StateFile(), raw, 0600); err != nil {
		t.Fatal(err)
	}

	e2 := restartedEnv(t, env)
	_, status := e2.getK8sStatus(t, withErr, e2.token)
	if status["state"] != "failed" || status["error"] != "charter_ended" {
		t.Fatalf("after restart: %v, want failed charter_ended", status)
	}
	_, status = e2.getK8sStatus(t, noErr, e2.token)
	if status["error"] != "internal" {
		t.Fatalf("failure without a code: %v, want internal", status)
	}
}

// TestSuspendDoesNotRelabelExpiredPending: a request past its approval
// window stays expired when its agent is suspended; only a live pending
// request becomes cancelled.
func TestSuspendDoesNotRelabelExpiredPending(t *testing.T) {
	t.Parallel()
	env := setupK8sServer(t)
	_, out := env.sshRequest(t, env.token, nil)
	expiredID, _ := out["id"].(string)
	env.srv.SetNow(func() time.Time { return time.Now().Add(24 * time.Hour) })
	_, status := env.getK8sStatus(t, expiredID, env.token)
	if status["state"] != "expired" {
		t.Fatalf("state = %v, want expired", status["state"])
	}
	env.srv.SuspendAgentForTest("assistant", "test", "gracie")
	if st := env.srv.RequestForTest(expiredID).StateForTest(); st != "pending" {
		t.Fatalf("stored state = %q, want pending (not relabelled cancelled)", st)
	}
	_, status = env.getK8sStatus(t, expiredID, env.token)
	if status["state"] == "cancelled" {
		t.Fatalf("expired request reads cancelled: %v", status)
	}
}

// Requests stored in the state file with a pre-bump grant version
// ("aja-poc/1" / "aja-poc/k8s/1") are restored as cancelled (when pending)
// or kept in their stored state, never break startup, and can never be
// approved, issued or signed for. New grants carry "aja-poc/2" and
// "aja-poc/k8s/2".

// writeLegacyStateFile writes a state file at path containing exactly one
// request (id) for agent "assistant", with the given grant document and
// state.
func writeLegacyStateFile(t *testing.T, path, id, state string, grantDoc string) {
	t.Helper()
	doc := map[string]any{
		"requests": map[string]any{
			id: map[string]any{
				"grant_json":       []byte(grantDoc),
				"agent_public_key": "k8s",
				"agent_name":       "assistant",
				"state":            state,
			},
		},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeStateKeepingAgents(t, path, raw); err != nil {
		t.Fatal(err)
	}
}

// loadInbox loads the inbox with a signed-in session and returns the decoded
// document.
func loadInbox(t *testing.T, h http.Handler, cookie string) map[string]any {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/inbox", nil)
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("inbox: bad JSON: %v (body %s)", err, rec.Body.String())
	}
	return out
}

// findSummary finds the summary for id in a recent/pending list.
func findSummary(t *testing.T, list any, id string) map[string]any {
	t.Helper()
	items, ok := list.([]any)
	if !ok {
		t.Fatalf("summary list: not an array: %#v", list)
	}
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if m["id"] == id {
			return m
		}
	}
	t.Fatalf("request %s not found in list", id)
	return nil
}

// oldK8sGrantDoc is the older K8s grant shape: version
// "aja-poc/k8s/1" and an object-valued "rules" field (RBAC rules), no
// policy_version, no policy rule names.
func oldK8sGrantDoc(now int64) string {
	return `{"version":"aja-poc/k8s/1","id":"req_legacyk8s","agent":"assistant","cluster":"lab","api_server":"https://192.0.2.1:6443","namespace":"aja-lab","service_account":"aja-lab/aja-legacyk8s","rules":[{"api_group":"","resource":"pods","verbs":["get","list"],"names":[]}],"ttl_seconds":600,"reason":"testing","created_at":` +
		fmtInt(now) + `,"approval_expires_at":` + fmtInt(now+600) + `}`
}

// oldSSHGrantDoc is the older SSH grant shape: version "aja-poc/1", no
// policy_version, no rules.
func oldSSHGrantDoc(now int64) string {
	return `{"version":"aja-poc/1","id":"req_legacyssh","agent":"assistant","host":"web1","address":"192.0.2.10:22","login":"deploy","principal":"deploy@web1","command":"echo hello","key_fingerprint":"SHA256:legacy","ttl_seconds":600,"reason":"testing","created_at":` +
		fmtInt(now) + `,"approval_expires_at":` + fmtInt(now+600) + `}`
}

func fmtInt(n int64) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// TestLegacyK8sStateFile: a state file with a older K8s request in state
// pending starts fine; the request is restored cancelled with
// grant_format_changed; approve is refused with 409; the inbox loads (200)
// and lists it under recent with kind "legacy".
func TestLegacyK8sStateFile(t *testing.T) {
	env := setupServer(t)
	dir := filepath.Dir(env.srv.StateFile())

	// Register a passkey (stored on disk, survives restart).
	reg := registerSoftPasskey(t, env, env.srv.Routes(), "legacy-k8s-cred-")

	// Write the old-format state file over the (empty) one and restart.
	id := "req_legacyk8s"
	writeLegacyStateFile(t, env.srv.StateFile(), id, "pending", oldK8sGrantDoc(time.Now().Unix()))

	cfgPath := filepath.Join(dir, "poc.json")
	c, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := server.New(c)
	if err != nil {
		t.Fatalf("New with legacy state: %v", err)
	}
	h := s2.Routes()

	// Sign in again on the new server (sessions are in-memory).
	cookie := signinSoftPasskey(t, env, h, reg)

	// GET /api/requests/{id} (agent): cancelled with grant_format_changed.
	st := env.get(t, h, id)
	if st["state"] != "cancelled" {
		t.Fatalf("state = %v, want cancelled", st["state"])
	}
	if st["error"] != "grant_format_changed" {
		t.Fatalf("error = %v, want grant_format_changed", st["error"])
	}

	// Approve returns 409 not_pending.
	code, out := env.post(t, h, "POST", "/api/requests/"+id+"/approve", "", map[string]any{
		"credential_id":      reg.credID,
		"client_data_json":   "",
		"authenticator_data": "",
		"signature":          "",
	})
	if code != http.StatusConflict {
		t.Fatalf("approve: status = %d, want 409; body %v", code, out)
	}
	if out["error"] != "not_pending" {
		t.Fatalf("approve: error = %v, want not_pending", out["error"])
	}

	// Deny also returns 409 not_pending.
	code, out = env.post(t, h, "POST", "/api/requests/"+id+"/deny", "", map[string]any{
		"credential_id":      reg.credID,
		"client_data_json":   "",
		"authenticator_data": "",
		"signature":          "",
	})
	if code != http.StatusConflict {
		t.Fatalf("deny: status = %d, want 409; body %v", code, out)
	}

	// Grant fetch is refused (409): the passkey must not sign it (fetched
	// with the agent's bearer token so the 401 is passed first).
	req := httptest.NewRequest("GET", "/api/requests/"+id+"/grant", nil)
	req.Header.Set("Authorization", "Bearer "+env.token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("grant fetch: status = %d, want 409", rec.Code)
	}

	// The inbox loads (200) and lists the request under recent.
	inbox := loadInbox(t, h, cookie)
	if inbox["pending"] == nil && inbox["recent"] == nil {
		t.Fatalf("inbox: missing pending/recent: %v", inbox)
	}
	sum := findSummary(t, inbox["recent"], id)
	if sum["kind"] != "legacy" {
		t.Fatalf("kind = %v, want legacy", sum["kind"])
	}
	if sum["state"] != "cancelled" {
		t.Fatalf("state = %v, want cancelled", sum["state"])
	}
	if sum["reason"] != "Request from an older version" {
		t.Fatalf("reason = %v, want 'Request from an older version'", sum["reason"])
	}
	if sum["agent"] != "assistant" {
		t.Fatalf("agent = %v, want assistant", sum["agent"])
	}
}

// TestLegacySSHStateFile: a state file with an old-format SSH request in
// state approved starts fine; the certificate fetch returns 409; history
// lists it.
func TestLegacySSHStateFile(t *testing.T) {
	env := setupServer(t)
	dir := filepath.Dir(env.srv.StateFile())

	reg := registerSoftPasskey(t, env, env.srv.Routes(), "legacy-ssh-cred-")

	// Write the old-format SSH state file (approved) and restart.
	id := "req_legacyssh"
	now := time.Now().Unix()
	writeLegacyStateFile(t, env.srv.StateFile(), id, "approved", oldSSHGrantDoc(now))

	cfgPath := filepath.Join(dir, "poc.json")
	c, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := server.New(c)
	if err != nil {
		t.Fatalf("New with legacy state: %v", err)
	}
	h := s2.Routes()

	// Sign in again on the new server (sessions are in-memory).
	cookie := signinSoftPasskey(t, env, h, reg)

	// Certificate fetch (GET when approved) returns 409.
	req := httptest.NewRequest("GET", "/api/requests/"+id, nil)
	req.Header.Set("Authorization", "Bearer "+env.token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("certificate fetch: status = %d, want 409; body %s", rec.Code, rec.Body.String())
	}

	// History (the inbox's recent section) lists it.
	inbox := loadInbox(t, h, cookie)
	sum := findSummary(t, inbox["recent"], id)
	if sum["kind"] != "legacy" {
		t.Fatalf("kind = %v, want legacy", sum["kind"])
	}
	if sum["state"] != "approved" {
		t.Fatalf("state = %v, want approved", sum["state"])
	}
}

// TestNewGrantVersions: new requests carry "aja-poc/2" and "aja-poc/k8s/2"
// and their digests verify (the approve flow signs exactly the grant bytes).
func TestNewGrantVersions(t *testing.T) {
	env := setupServer(t)
	h := env.srv.Routes()

	// SSH grant carries the bumped version; the digest of the fetched bytes
	// is what the approval signs.
	code, out := createRequest(t, env, h, nil)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	grantBytes, stateHdr := getGrant(t, env, h, id)
	if stateHdr != "pending" {
		t.Fatalf("state header = %q, want pending", stateHdr)
	}
	var g struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(grantBytes, &g); err != nil {
		t.Fatal(err)
	}
	if g.Version != "aja-poc/2" {
		t.Fatalf("version = %q, want aja-poc/2", g.Version)
	}
	reg := registerSoftPasskey(t, env, h, "grant-ver-cred_-")
	code, out = postAssertion(t, env, h, id, "/approve", buildAssertion(t, reg, reg.credID, grantBytes))
	if code != http.StatusOK {
		t.Fatalf("approve: status = %d body %v, want 200", code, out)
	}
	if out["state"] != "approved" {
		t.Fatalf("approve: state = %v, want approved", out["state"])
	}

	// K8s grant carries the bumped K8s version.
	kenv := setupK8sServer(t)
	kh := kenv.srv.Routes()
	kcode, kout := kenv.k8sRequest(t, k8sBody(nil), kenv.token)
	if kcode != http.StatusCreated {
		t.Fatalf("k8s create: %d %v", kcode, kout)
	}
	kid, _ := kout["id"].(string)
	req := httptest.NewRequest("GET", "/api/requests/"+kid+"/grant", nil)
	rec := httptest.NewRecorder()
	kh.ServeHTTP(rec, req)
	var kg struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &kg); err != nil {
		t.Fatal(err)
	}
	if kg.Version != "aja-poc/k8s/2" {
		t.Fatalf("version = %q, want aja-poc/k8s/2", kg.Version)
	}
}

func TestSSHStatusExpiredAfterValidBefore(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-expiry-ssh-")
	code, out := createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	grantBytes, _ := getGrant(t, env, h, id)
	if c, o := postAssertion(t, env, h, id, "/approve", buildAssertion(t, reg, "cred-expiry-ssh-", grantBytes)); c != 200 || o["state"] != "approved" {
		t.Fatalf("approve: %d %v", c, o)
	}
	st := env.get(t, h, id)
	vb, err := time.Parse(time.RFC3339, st["valid_before"].(string))
	if err != nil || st["state"] != "approved" || st["certificate"] == nil {
		t.Fatalf("status before expiry = %v (%v)", st, err)
	}
	env.srv.SetNow(func() time.Time { return vb.Add(time.Second) })
	st = env.get(t, h, id)
	if st["state"] != "expired" || st["certificate"] != nil {
		t.Fatalf("status after expiry = %v", st)
	}
}

func TestAWSStatusExpiredAfterValidBefore(t *testing.T) {
	t.Parallel()
	env := setupAWSServer(t)
	id := env.create(t)
	if c, o := env.approve(t, id); c != 200 || o["state"] != "approved" {
		t.Fatalf("approve = %d %v", c, o)
	}
	_, st := env.getK8sStatus(t, id, env.token)
	vb, err := time.Parse(time.RFC3339, st["valid_before"].(string))
	if err != nil || st["state"] != "approved" {
		t.Fatalf("status before expiry = %v (%v)", st, err)
	}
	env.srv.SetNow(func() time.Time { return vb.Add(time.Second) })
	_, st = env.getK8sStatus(t, id, env.token)
	if st["state"] != "expired" || st["sealed_credentials"] != nil {
		t.Fatalf("status after expiry = %v", st)
	}
}

// A request of an enrolled agent stays bound to that enrollment across a
// restart: an agent re-enrolled under the same name cannot read it.
func TestRequestInstanceSurvivesRestart(t *testing.T) {
	t.Parallel()
	e := setupAgentsServer(t)
	e.enrollAgent(t, "helper", "helper-6")
	e.setPolicyNoAgent(t, "helper")
	code, id := e.sshReq(t, "helper-6")
	if code != 201 || id == "" {
		t.Fatalf("request: %d %q", code, id)
	}
	code, doc := e.fetchDocument(t, e.ownerCookie, "/api/agents/decision-document?name=helper&action=remove")
	if code != 200 {
		t.Fatalf("remove document: %d", code)
	}
	if code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/helper/remove", signDoc(t, e.owner, doc)); code != 200 {
		t.Fatalf("remove: %d %v", code, out)
	}
	e.enrollAgent(t, "helper", "helper-6b")
	e.setPolicyNoAgent(t, "helper")
	if err := e.srv.WriteStateForTest(); err != nil {
		t.Fatal(err)
	}
	s2 := mustServer(t, filepath.Join(filepath.Dir(e.auditFile), "poc.json"))
	e.h = s2.Routes()
	if code, out := e.agentCall(t, "GET", "/api/requests/"+id, "helper-6b"); code != http.StatusNotFound {
		t.Fatalf("re-enrolled agent reads the old instance's request: %d %v, want 404", code, out)
	}
}
