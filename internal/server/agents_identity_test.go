package server_test

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/passkey/softkey"
	"github.com/ajahq/aja/internal/server"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Tests for the agent identity, enrollment, sign-in and passkey rules:
// unique token hashes and names, failed state writes leaving nothing
// changed, a suspension that cannot be overtaken by a request in flight,
// approvals bound to the agent instance, the sign-in nonce limits and the
// OIDC first-passkey rule.

// identityBreakState makes every state write fail until the returned
// function is called: the state file is replaced by a non-empty directory,
// so the atomic rename over it fails (also as root).
func identityBreakState(t *testing.T, s *server.Server) (restore func()) {
	t.Helper()
	path := s.StateFile()
	bak := path + ".bak"
	if err := os.Rename(path, bak); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "x"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(bak, path); err != nil {
			t.Fatal(err)
		}
	}
}

// identityRestart starts another server from the same config dir after the
// config map was mutated. The error of server.New is returned.
func identityRestart(t *testing.T, dir string, mutate func(cfg map[string]any)) (*server.Server, error) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "poc.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(cfg)
	}
	out, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "poc-restart.json")
	if err := os.WriteFile(p, out, 0600); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	return server.New(c)
}

// identityStateMap reads the state file as a generic map.
func identityStateMap(t *testing.T, s *server.Server) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(s.StateFile())
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// identityPending requests an enrollment and returns its id.
func identityPending(t *testing.T, e *agentsEnv, ip, name, token string) string {
	t.Helper()
	code, out := enrollPost(t, e.h, ip, enrollBody(name, token))
	if code != 202 {
		t.Fatalf("enroll %s: %d %v", name, code, out)
	}
	id, _ := out["id"].(string)
	return id
}

// identityApprove approves the enrollment with the owner's passkey.
func identityApprove(t *testing.T, h http.Handler, owner *softPasskey, cookie, id string) (int, map[string]any) {
	t.Helper()
	doc := enrollDocument(t, h, cookie, id)
	code, out, _ := enrollSessionReq(t, h, cookie, "POST", "/api/agents/enrollments/"+id+"/approve", signDoc(t, owner, doc))
	return code, out
}

// identityRemove removes the enrolled agent with the owner's passkey.
func identityRemove(t *testing.T, e *agentsEnv, name string) (int, map[string]any) {
	t.Helper()
	code, doc := e.fetchDocument(t, e.ownerCookie, "/api/agents/decision-document?name="+name+"&action=remove")
	if code != 200 {
		t.Fatalf("remove document: %d", code)
	}
	code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/"+name+"/remove", signDoc(t, e.owner, doc))
	return code, out
}

// identitySuspend suspends the agent as the owner.
func identitySuspend(t *testing.T, e *agentsEnv, name string) (int, map[string]any) {
	t.Helper()
	code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/"+name+"/suspend", map[string]any{"reason": "identity test"})
	return code, out
}

// identitySSH posts an SSH request as the token and returns the status and
// the decoded body.
func identitySSH(e *agentsEnv, token string) (int, map[string]any) {
	raw, _ := json.Marshal(map[string]any{
		"host": "web1", "login": "deploy", "public_key": agentsAgentPubLine,
		"ttl_seconds": 600, "command": "echo hello", "reason": "testing",
	})
	req := httptest.NewRequest("POST", "/api/requests", strings.NewReader(string(raw)))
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

// ---------------------------------------------------------------------------
// 1. Token hash uniqueness

// TestIdentityEnrollRefusesDuplicateTokenHash: a token hash that a config
// agent, an enrolled agent or a pending enrollment already has is refused
// with 409 token_taken.
func TestIdentityEnrollRefusesDuplicateTokenHash(t *testing.T) {
	e := setupAgentsServer(t)

	code, out := enrollPost(t, e.h, "10.9.0.1", enrollBody("alpha", "assistant-6"))
	if code != 409 || out["error"] != "not_available" {
		t.Errorf("config agent's token: %d %v, want 409 not_available", code, out)
	}

	e.enrollAgent(t, "beta", "beta-token")
	code, out = enrollPost(t, e.h, "10.9.0.2", enrollBody("gamma", "beta-token"))
	if code != 409 || out["error"] != "not_available" {
		t.Errorf("enrolled agent's token: %d %v, want 409 not_available", code, out)
	}

	identityPending(t, e, "10.9.0.3", "delta", "delta-token")
	code, out = enrollPost(t, e.h, "10.9.0.4", enrollBody("epsilon", "delta-token"))
	if code != 409 || out["error"] != "not_available" {
		t.Errorf("pending enrollment's token: %d %v, want 409 not_available", code, out)
	}
}

// ---------------------------------------------------------------------------
// 3. Failed state writes

// TestIdentitySuspendFailedWriteChangesNothing: when the state cannot be
// written, a suspension answers 500 and nothing is suspended or cancelled.
func TestIdentitySuspendFailedWriteChangesNothing(t *testing.T) {
	for _, tc := range []struct{ name, token string }{{"helper", "helper-token"}, {"assistant", "assistant-6"}} {
		t.Run(tc.name, func(t *testing.T) {
			e := setupAgentsServer(t)
			if tc.name == "helper" {
				e.enrollAgent(t, "helper", tc.token)
			}
			code, id := e.sshReq(t, tc.token)
			if code != 201 {
				t.Fatalf("request: %d", code)
			}

			restore := identityBreakState(t, e.srv)
			code, out := identitySuspend(t, e, tc.name)
			restore()
			if code != 500 {
				t.Fatalf("suspend with a failing write: %d %v, want 500", code, out)
			}
			if st := e.srv.RequestForTest(id).StateForTest(); st != "pending" {
				t.Errorf("request state = %q, want pending (not cancelled)", st)
			}
			if code, out := identitySSH(e, tc.token); code != 201 {
				t.Errorf("token after the failed suspend: %d %v, want 201", code, out)
			}

			// The same call works once the state can be written.
			code, out = identitySuspend(t, e, tc.name)
			if code != 200 {
				t.Fatalf("suspend: %d %v", code, out)
			}
			if st := e.srv.RequestForTest(id).StateForTest(); st != "cancelled" {
				t.Errorf("request state = %q, want cancelled", st)
			}
			if code, out := identitySSH(e, tc.token); code != 401 || out["error"] != "agent_suspended" {
				t.Errorf("token after the suspend: %d %v, want 401 agent_suspended", code, out)
			}
		})
	}
}

// TestIdentityRemoveFailedWriteChangesNothing: when the state cannot be
// written, a removal answers 500, the agent still exists and its requests
// are untouched.
func TestIdentityRemoveFailedWriteChangesNothing(t *testing.T) {
	e := setupAgentsServer(t)
	e.enrollAgent(t, "helper", "helper-token")
	e.setPolicyNoAgent(t, "helper")
	code, id := e.sshReq(t, "helper-token")
	if code != 201 {
		t.Fatalf("request: %d", code)
	}

	restore := identityBreakState(t, e.srv)
	code, out := identityRemove(t, e, "helper")
	restore()
	if code != 500 {
		t.Fatalf("remove with a failing write: %d %v, want 500", code, out)
	}
	if st := e.srv.RequestForTest(id).StateForTest(); st != "pending" {
		t.Errorf("request state = %q, want pending", st)
	}
	if code, out := identitySSH(e, "helper-token"); code != 201 {
		t.Errorf("token after the failed remove: %d %v, want 201", code, out)
	}
	if code, out = identityRemove(t, e, "helper"); code != 200 {
		t.Fatalf("remove: %d %v", code, out)
	}
	if code, _ := identitySSH(e, "helper-token"); code != 401 {
		t.Errorf("token after the remove: %d, want 401", code)
	}
}

// TestIdentityRemoveRecompileFailureChangesNothing: the policy recompile is
// checked before the removal is stored, so a failing recompile answers 500
// with the agent still there (and a removal is never reported as failed
// after it was stored).
func TestIdentityRemoveRecompileFailureChangesNothing(t *testing.T) {
	e := setupAgentsServer(t)
	e.enrollAgent(t, "helper", "helper-token")
	e.setPolicyNoAgent(t, "helper")

	e.srv.SetPolicyTextHookForTest(func(string) error { return os.ErrInvalid })
	code, out := identityRemove(t, e, "helper")
	e.srv.SetPolicyTextHookForTest(nil)
	if code != 500 {
		t.Fatalf("remove with a failing recompile: %d %v, want 500", code, out)
	}
	if code, out := identitySSH(e, "helper-token"); code != 201 {
		t.Errorf("token after the failed remove: %d %v, want 201", code, out)
	}
	found := false
	for _, ea := range e.stateDoc(t).EnrolledAgents {
		found = found || ea.Name == "helper"
	}
	if !found {
		t.Error("enrolled record gone from the state file after a failed remove")
	}
	if code, out = identityRemove(t, e, "helper"); code != 200 {
		t.Fatalf("remove: %d %v", code, out)
	}
}

// TestIdentityInactiveSweepFailedWrite: the inactivity sweep suspends nothing
// when the state cannot be written, and suspends at the next sweep.
func TestIdentityInactiveSweepFailedWrite(t *testing.T) {
	e := setupAgentsServer(t)
	e.enrollAgent(t, "helper", "helper-token")
	base := time.Now()
	later := func() { e.srv.SetNow(func() time.Time { return base.Add(100 * 24 * time.Hour) }) }
	now := func() { e.srv.SetNow(func() time.Time { return base }) }

	// The default window is 90 days. The sessions are only valid near
	// now, so the clock goes back before the status is read.
	later()
	restore := identityBreakState(t, e.srv)
	e.srv.SweepInactiveAgentsForTest()
	restore()
	now()
	if st := e.agentStatus(t, "helper"); st != "active" {
		t.Fatalf("status after a sweep with a failing write = %q, want active", st)
	}
	later()
	e.srv.SweepInactiveAgentsForTest()
	now()
	if st := e.agentStatus(t, "helper"); st != "suspended" {
		t.Fatalf("status after the next sweep = %q, want suspended", st)
	}
}

// agentStatus returns the state of the agent from the agent detail.
func (e *agentsEnv) agentStatus(t *testing.T, name string) string {
	t.Helper()
	code, out, _ := enrollSessionReq(t, e.h, e.ownerCookie, "GET", "/api/agents/"+name, nil)
	if code != 200 {
		t.Fatalf("agent %s: %d %v", name, code, out)
	}
	st, _ := out["status"].(map[string]any)
	s, _ := st["state"].(string)
	return s
}

// TestIdentityEnrollDecisionFailedWrite: a failed state write leaves the
// enrollment pending, for approve and for deny, and creates no agent.
func TestIdentityEnrollDecisionFailedWrite(t *testing.T) {
	e := setupAgentsServer(t)
	idA := identityPending(t, e, "10.9.3.1", "apple", "apple-token")
	idD := identityPending(t, e, "10.9.3.2", "dates", "dates-token")

	restore := identityBreakState(t, e.srv)
	code, out := identityApprove(t, e.h, e.owner, e.ownerCookie, idA)
	if code != 500 {
		t.Errorf("approve with a failing write: %d %v, want 500", code, out)
	}
	code, out, _ = e.sessionPost(t, e.ownerCookie, "/api/agents/enrollments/"+idD+"/deny", nil)
	if code != 500 {
		t.Errorf("deny with a failing write: %d %v, want 500", code, out)
	}
	restore()

	if code, out := enrollStatus(t, e.h, idA, "apple-token"); code != 200 || out["status"] != "pending" {
		t.Errorf("approved-then-failed enrollment: %d %v, want pending", code, out)
	}
	if code, out := enrollStatus(t, e.h, idD, "dates-token"); code != 200 || out["status"] != "pending" {
		t.Errorf("denied-then-failed enrollment: %d %v, want pending", code, out)
	}
	if code, _ := identitySSH(e, "apple-token"); code != 401 {
		t.Errorf("token of the failed approve: %d, want 401", code)
	}
	if code, out := identityApprove(t, e.h, e.owner, e.ownerCookie, idA); code != 200 {
		t.Errorf("approve afterwards: %d %v, want 200", code, out)
	}
	if code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/enrollments/"+idD+"/deny", nil); code != 200 {
		t.Errorf("deny afterwards: %d %v, want 200", code, out)
	}
}

// ---------------------------------------------------------------------------
// 4. Suspension between authenticate and issue

// TestIdentitySSHSuspendedInFlight: an agent suspended or removed after its
// token was accepted and before the request is stored gets agent_suspended
// and no request.
func TestIdentitySSHSuspendedInFlight(t *testing.T) {
	for _, how := range []string{"suspend", "remove"} {
		t.Run(how, func(t *testing.T) {
			e := setupAgentsServer(t)
			e.enrollAgent(t, "helper", "helper-token")
			e.setPolicyNoAgent(t, "helper")
			fired := false
			e.srv.SetSubmitTestHook(func() {
				fired = true
				var code int
				var out map[string]any
				if how == "suspend" {
					code, out = identitySuspend(t, e, "helper")
				} else {
					code, out = identityRemove(t, e, "helper")
				}
				if code != 200 {
					t.Errorf("%s in the window: %d %v", how, code, out)
				}
			})
			code, out := identitySSH(e, "helper-token")
			e.srv.SetSubmitTestHook(nil)
			if !fired {
				t.Fatal("the test hook did not run")
			}
			if code != 401 || out["error"] != "agent_suspended" {
				t.Fatalf("request in flight: %d %v, want 401 agent_suspended", code, out)
			}
			if out["id"] != nil {
				t.Errorf("a request was created: %v", out)
			}
		})
	}
}

// TestIdentityK8sSuspendedInFlight: the same for a Kubernetes request.
func TestIdentityK8sSuspendedInFlight(t *testing.T) {
	env := setupK8sServer(t)
	fired := false
	env.srv.SetSubmitTestHook(func() {
		fired = true
		env.srv.SuspendAgentForTest("assistant", "identity test", "gracie")
	})
	code, out := env.k8sRequest(t, k8sBody(nil), env.token)
	env.srv.SetSubmitTestHook(nil)
	if !fired {
		t.Fatal("the test hook did not run")
	}
	if code != 401 || out["error"] != "agent_suspended" {
		t.Fatalf("k8s request in flight: %d %v, want 401 agent_suspended", code, out)
	}
}

// TestIdentityAWSSuspendedInFlight: the same for an AWS request.
func TestIdentityAWSSuspendedInFlight(t *testing.T) {
	env := setupAWSServer(t)
	fired := false
	env.srv.SetSubmitTestHook(func() {
		fired = true
		env.srv.SuspendAgentForTest("assistant", "identity test", "gracie")
	})
	code, out := env.post(t, env.body(nil), env.token)
	env.srv.SetSubmitTestHook(nil)
	if !fired {
		t.Fatal("the test hook did not run")
	}
	if code != 401 || out["error"] != "agent_suspended" {
		t.Fatalf("aws request in flight: %d %v, want 401 agent_suspended", code, out)
	}
}

// ---------------------------------------------------------------------------
// 5. Approvals are bound to the agent instance

// TestIdentityAgentApprovalRecordsInstance: an agent approval is stored with
// the instance of the approving agent (a config agent: its approver key's
// fingerprint).
func TestIdentityAgentApprovalRecordsInstance(t *testing.T) {
	s, edPriv := setupRaceServer(t)
	id, gb := raceCreateRequest(t, s)
	digest := sha256.Sum256(gb)
	code, out := raceDecideWithHook(t, s, edPriv, id, "approve", digest[:], func() {})
	if code != 200 {
		t.Fatalf("decision: %d %v", code, out)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(approverKeyLine(t, edPriv)))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(s.StateFile())
	if err != nil {
		t.Fatal(err)
	}
	want := `"agent_inst":"config:` + ssh.FingerprintSHA256(pub) + `"`
	if !strings.Contains(string(raw), want) {
		t.Errorf("state file has no %s", want)
	}
}

// ---------------------------------------------------------------------------
// 6. Old state files

// TestIdentityOldSuspensionRecordLoads: a suspension record that still has
// the removed "resumed" key loads, and the agent is suspended.
func TestIdentityOldSuspensionRecordLoads(t *testing.T) {
	e := setupAgentsServer(t)
	dir := filepath.Dir(e.srv.StateFile())
	e.enrollAgent(t, "helper", "helper-token")
	st := identityStateMap(t, e.srv)
	for _, a := range st["enrolled_agents"].([]any) {
		if a.(map[string]any)["name"] == "helper" {
			a.(map[string]any)["suspended"] = map[string]any{"by": "gracie", "at": 1, "reason": "old", "resumed": true}
		}
	}
	raw, _ := json.Marshal(st)
	if err := writeStateKeepingAgents(t, e.srv.StateFile(), raw); err != nil {
		t.Fatal(err)
	}
	s2, err := identityRestart(t, dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/requests", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer helper-token")
	rec := httptest.NewRecorder()
	s2.Routes().ServeHTTP(rec, req)
	if rec.Code != 401 || !strings.Contains(rec.Body.String(), "agent_suspended") {
		t.Errorf("suspended agent after the restart: %d %s, want 401 agent_suspended", rec.Code, rec.Body.String())
	}
}

// ---------------------------------------------------------------------------
// 7. Sign-in nonces

func identityBegin(h http.Handler, ip string) (int, string) {
	req := httptest.NewRequest("POST", "/api/signin/begin", nil)
	req.RemoteAddr = ip + ":4321"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out struct {
		Nonce string `json:"nonce"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out.Nonce
}

// identityFinishError posts a sign-in finish with an unknown credential and
// returns the error code: "bad_nonce" when the nonce is not outstanding,
// "unknown_credential" when it was.
func identityFinishError(h http.Handler, nonce string) string {
	raw, _ := json.Marshal(map[string]any{"nonce": nonce, "credential_id": "nope"})
	req := httptest.NewRequest("POST", "/api/signin/finish", strings.NewReader(string(raw)))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	s, _ := out["error"].(string)
	return s
}

// TestIdentitySigninBeginRateLimited: a client IP that begins too many
// sign-ins gets 429; another IP is not affected.
func TestIdentitySigninBeginRateLimited(t *testing.T) {
	env := setupServer(t)
	h := env.srv.Routes()
	limited := false
	for i := 0; i < 200; i++ {
		code, _ := identityBegin(h, "10.8.0.1")
		if code == http.StatusTooManyRequests {
			limited = true
			break
		}
		if code != 200 {
			t.Fatalf("begin: %d", code)
		}
	}
	if !limited {
		t.Fatal("200 sign-in begins from one IP were never rate limited")
	}
	if code, _ := identityBegin(h, "10.8.0.2"); code != 200 {
		t.Errorf("begin from another IP: %d, want 200", code)
	}
}

// TestIdentitySigninFloodKeepsOtherNonces: one client IP cannot push the
// nonces of other clients out of the table.
func TestIdentitySigninFloodKeepsOtherNonces(t *testing.T) {
	env := setupServer(t)
	h := env.srv.Routes()
	code, victim := identityBegin(h, "10.8.1.1")
	if code != 200 {
		t.Fatalf("begin: %d", code)
	}
	var first string
	for i := 0; i < 300; i++ {
		if code, n := identityBegin(h, "10.8.1.2"); code == 200 && first == "" {
			first = n
		}
	}
	if got := identityFinishError(h, victim); got != "unknown_credential" {
		t.Errorf("the other client's nonce after the flood: %q, want it still valid", got)
	}
	if got := identityFinishError(h, first); got != "bad_nonce" {
		t.Errorf("the flooding client's oldest nonce: %q, want it dropped", got)
	}
}

// ---------------------------------------------------------------------------
// 8 and 9. OIDC first passkey, add-allowed pre-flight

// TestIdentityOIDCFirstPasskeyNeedsBootstrapPerson: while the installation
// has no passkey at all, an OIDC session may register the first one only for
// the bootstrap person.
func TestIdentityOIDCFirstPasskeyNeedsBootstrapPerson(t *testing.T) {
	prov := newFakeProvider(t)
	env := setupAuthorityOIDCServer(t, prov, map[string]string{oidcTestSubject: "newcomer"}, authorityPlainPolicy)
	base := time.Now()
	token := signInOIDC(t, env, base)
	env.env.srv.SetNow(func() time.Time { return base.Add(time.Minute) })

	req := httptest.NewRequest("GET", "/api/passkeys/add-allowed", nil)
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: token})
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if rec.Code != 403 || !strings.Contains(rec.Body.String(), "reauth_required") {
		t.Errorf("pre-flight for a linked non-bootstrap user: %d %s, want 403 reauth_required", rec.Code, rec.Body.String())
	}
	rec = addPasskey(t, env, token, "first-passkey")
	if rec.Code != 403 || !strings.Contains(rec.Body.String(), "reauth_required") {
		t.Fatalf("add passkey: %d %s, want 403 reauth_required", rec.Code, rec.Body.String())
	}
	if pk := env.env.srv.PasskeyCountForTest(); pk != 0 {
		t.Errorf("%d passkeys stored, want none: setup must stay open", pk)
	}
}

// TestIdentityOIDCFirstPasskeyBootstrapPersonAllowed: the bootstrap person
// may register the first passkey through OIDC.
func TestIdentityOIDCFirstPasskeyBootstrapPersonAllowed(t *testing.T) {
	prov := newFakeProvider(t)
	env := setupOIDCServer(t, prov, map[string]string{oidcTestSubject: oidcTestPerson})
	base := time.Now()
	token := signInOIDC(t, env, base)
	env.env.srv.SetNow(func() time.Time { return base.Add(time.Minute) })
	if rec := addPasskey(t, env, token, "first-passkey"); rec.Code != 200 {
		t.Fatalf("add passkey: %d %s, want 200", rec.Code, rec.Body.String())
	}
}

// TestIdentityPasskeyAddAllowedPreflight: GET /api/passkeys/add-allowed
// answers like the re-authentication rule of POST /api/passkeys.
func TestIdentityPasskeyAddAllowedPreflight(t *testing.T) {
	e := setupAgentsServer(t)
	get := func(cookie string) int {
		code, _, _ := enrollSessionReq(t, e.h, cookie, "GET", "/api/passkeys/add-allowed", nil)
		return code
	}
	if code := get(""); code != 401 {
		t.Errorf("no session: %d, want 401", code)
	}
	cookie := signinSoftPasskey(t, &testEnv{srv: e.srv, regToken: e.srv.RegistrationToken()}, e.h, e.owner)
	if code := get(cookie); code != 200 {
		t.Errorf("fresh sign-in: %d, want 200", code)
	}
	e.srv.SetNow(func() time.Time { return time.Now().Add(30 * time.Minute) })
	code, out, _ := enrollSessionReq(t, e.h, cookie, "GET", "/api/passkeys/add-allowed", nil)
	if code != 403 || out["error"] != "reauth_required" {
		t.Errorf("stale sign-in: %d %v, want 403 reauth_required", code, out)
	}
}

// ---------------------------------------------------------------------------
// 9. Agent actions follow the server's rule

// TestIdentityBootstrapPersonAgentActionsConsistent: while the policy has no
// roles block the bootstrap person is the admin and owner for agents; Suspend
// and Remove follow the same rule, and /api/me says so.
func TestIdentityBootstrapPersonAgentActionsConsistent(t *testing.T) {
	dir := t.TempDir()
	env := setupServerInDir(t, dir, nil)
	h := env.srv.Routes()
	owner, cookie := enrollOwner(t, env, h, "cred-owner_-")
	if code, out := enrollPost(t, h, "10.9.4.1", enrollBody("helper", "helper-token")); code != 202 {
		t.Fatalf("enroll: %d %v", code, out)
	} else {
		id, _ := out["id"].(string)
		if code, out := identityApprove(t, h, owner, cookie, id); code != 200 {
			t.Fatalf("approve: %d %v", code, out)
		}
	}
	code, me, _ := enrollSessionReq(t, h, cookie, "GET", "/api/me", nil)
	if code != 200 || me["can_manage_agents"] != true || me["can_approve_agents"] != true {
		t.Fatalf("/api/me = %d %v, want can_manage_agents and can_approve_agents true", code, me)
	}
	code, out, _ := enrollSessionReq(t, h, cookie, "POST", "/api/agents/helper/suspend", map[string]any{"reason": "bootstrap"})
	if code != 200 {
		t.Errorf("suspend by the bootstrap person: %d %v, want 200", code, out)
	}
}

// ---------------------------------------------------------------------------
// 10. Enrollment status

// TestIdentityEnrollStatusFollowsTheAgent: an approved enrollment reports the
// agent's current status; an expired one says expired.
func TestIdentityEnrollStatusFollowsTheAgent(t *testing.T) {
	e := setupAgentsServer(t)
	e.setPolicyNoAgent(t, "helper")
	id := identityPending(t, e, "10.9.5.1", "helper", "helper-token")
	if code, out := identityApprove(t, e.h, e.owner, e.ownerCookie, id); code != 200 {
		t.Fatalf("approve: %d %v", code, out)
	}
	status := func() any {
		code, out := enrollStatus(t, e.h, id, "helper-token")
		if code != 200 {
			t.Fatalf("status: %d %v", code, out)
		}
		return out["status"]
	}
	if got := status(); got != "approved" {
		t.Errorf("status = %v, want approved", got)
	}
	if code, out := identitySuspend(t, e, "helper"); code != 200 {
		t.Fatalf("suspend: %d %v", code, out)
	}
	if got := status(); got != "suspended" {
		t.Errorf("status of a suspended agent = %v, want suspended", got)
	}
	code, doc := e.fetchDocument(t, e.ownerCookie, "/api/agents/decision-document?name=helper&action=resume")
	if code != 200 {
		t.Fatalf("resume document: %d", code)
	}
	if code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/helper/resume", signDoc(t, e.owner, doc)); code != 200 {
		t.Fatalf("resume: %d %v", code, out)
	}
	if got := status(); got != "approved" {
		t.Errorf("status after the resume = %v, want approved", got)
	}
	if code, out := identityRemove(t, e, "helper"); code != 200 {
		t.Fatalf("remove: %d %v", code, out)
	}
	// The agent is gone: the status is removed (the enrollment record
	// stays, so a polling agent learns the outcome).
	if got := status(); got != "removed" {
		t.Errorf("status of a removed agent = %v, want removed", got)
	}

	id2 := identityPending(t, e, "10.9.5.2", "late", "late-token")
	e.srv.SetNow(func() time.Time { return time.Now().Add(25 * time.Hour) })
	if code, out := enrollStatus(t, e.h, id2, "late-token"); code != 200 || out["status"] != "expired" {
		t.Errorf("expired enrollment: %d %v, want status expired", code, out)
	}
}

// TestIdentityUnknownEnrollmentStateIsDenied: an enrollment record with an
// unknown state decides nothing: it is treated as denied.
func TestIdentityUnknownEnrollmentStateIsDenied(t *testing.T) {
	e := setupAgentsServer(t)
	dir := filepath.Dir(e.srv.StateFile())
	id := identityPending(t, e, "10.9.6.1", "weird", "weird-token")
	st := identityStateMap(t, e.srv)
	for _, en := range st["enrollments"].([]any) {
		en.(map[string]any)["state"] = "approvd"
	}
	raw, _ := json.Marshal(st)
	if err := writeStateKeepingAgents(t, e.srv.StateFile(), raw); err != nil {
		t.Fatal(err)
	}
	s2, err := identityRestart(t, dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	h2 := s2.Routes()
	if code, out := enrollStatus(t, h2, id, "weird-token"); code != 200 || out["status"] != "denied" {
		t.Errorf("status of an unknown state: %d %v, want denied", code, out)
	}
	te2 := &testEnv{srv: s2, regToken: s2.RegistrationToken()}
	cookie := signinSoftPasskey(t, te2, h2, e.owner)
	if code, out := identityApprove(t, h2, e.owner, cookie, id); code != 409 || out["error"] != "not_pending" {
		t.Errorf("approve of an unknown state: %d %v, want 409 not_pending", code, out)
	}
}

// ---------------------------------------------------------------------------
// Lock gaps

// TestIdentityResumeAndRenameFailedWrite: a failed state write leaves the
// agent suspended (resume) and the display name as it was (rename).
func TestIdentityResumeAndRenameFailedWrite(t *testing.T) {
	e := setupAgentsServer(t)
	e.enrollAgent(t, "helper", "helper-token")
	if code, out := identitySuspend(t, e, "helper"); code != 200 {
		t.Fatalf("suspend: %d %v", code, out)
	}
	code, doc := e.fetchDocument(t, e.ownerCookie, "/api/agents/decision-document?name=helper&action=resume")
	if code != 200 {
		t.Fatalf("resume document: %d", code)
	}
	restore := identityBreakState(t, e.srv)
	code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/helper/resume", signDoc(t, e.owner, doc))
	restore()
	if code != 500 {
		t.Fatalf("resume with a failing write: %d %v, want 500", code, out)
	}
	if st := e.agentStatus(t, "helper"); st != "suspended" {
		t.Errorf("status after the failed resume = %q, want suspended", st)
	}
	if code, out := identitySSH(e, "helper-token"); code != 401 {
		t.Errorf("token after the failed resume: %d %v, want 401", code, out)
	}
	for _, ev := range e.agentAuditEvents(t, "helper") {
		if ev.Event == "agent_resumed" {
			t.Error("agent_resumed audited for a failed resume")
		}
	}
	if code, out, _ = e.sessionPost(t, e.ownerCookie, "/api/agents/helper/resume", signDoc(t, e.owner, doc)); code != 200 {
		t.Fatalf("resume: %d %v", code, out)
	}

	restore = identityBreakState(t, e.srv)
	code, out, _ = e.sessionPut(t, e.ownerCookie, "/api/agents/helper/display-name", map[string]any{"display_name": "Nice"})
	restore()
	if code != 500 {
		t.Fatalf("rename with a failing write: %d %v, want 500", code, out)
	}
	_, got, _ := enrollSessionReq(t, e.h, e.ownerCookie, "GET", "/api/agents/helper", nil)
	if got["display_name"] == "Nice" {
		t.Errorf("display name changed by a failed rename: %v", got["display_name"])
	}
}

// identityFreshOwner signs the owner in again (a test may have ended the
// session).
func (e *agentsEnv) identityFreshOwner(t *testing.T) {
	t.Helper()
	e.ownerCookie = signinSoftPasskey(t, &testEnv{srv: e.srv, regToken: e.srv.RegistrationToken()}, e.h, e.owner)
}

// TestIdentitySessionEndedBeforeTheAct: a session that ends after
// requireSession and before the locked act completes nothing.
func TestIdentitySessionEndedBeforeTheAct(t *testing.T) {
	e := setupAgentsServer(t)
	e.enrollAgent(t, "helper", "helper-token")
	idPending := identityPending(t, e, "10.9.7.1", "pending", "pending-token")
	idDeny := identityPending(t, e, "10.9.7.2", "denyme", "denyme-token")

	drop := func() { e.srv.SetSessionTestHook(func() { e.srv.DropSessionsForTest() }) }
	defer e.srv.SetSessionTestHook(nil)

	drop()
	code, out := identitySuspend(t, e, "helper")
	e.srv.SetSessionTestHook(nil)
	if code != 401 {
		t.Errorf("suspend after the session ended: %d %v, want 401", code, out)
	}
	e.identityFreshOwner(t)
	if st := e.agentStatus(t, "helper"); st != "active" {
		t.Errorf("agent status = %q, want active", st)
	}

	drop()
	code, out, _ = e.sessionPost(t, e.ownerCookie, "/api/agents/enrollments/"+idDeny+"/deny", nil)
	e.srv.SetSessionTestHook(nil)
	if code != 401 {
		t.Errorf("deny after the session ended: %d %v, want 401", code, out)
	}
	e.identityFreshOwner(t)

	drop()
	code, out = identityApprove(t, e.h, e.owner, e.ownerCookie, idPending)
	e.srv.SetSessionTestHook(nil)
	if code != 401 {
		t.Errorf("approve after the session ended: %d %v, want 401", code, out)
	}
	if code, out := enrollStatus(t, e.h, idPending, "pending-token"); code != 200 || out["status"] != "pending" {
		t.Errorf("enrollment after the refused approve: %d %v, want pending", code, out)
	}
	if code, out := enrollStatus(t, e.h, idDeny, "denyme-token"); code != 200 || out["status"] != "pending" {
		t.Errorf("enrollment after the refused deny: %d %v, want pending", code, out)
	}
}

// TestIdentityEnrollApprovePasskeyGone: a passkey removed after its
// assertion was verified does not approve.
func TestIdentityEnrollApprovePasskeyGone(t *testing.T) {
	e := setupAgentsServer(t)
	id := identityPending(t, e, "10.9.8.1", "gap", "gap-token")
	e.srv.SetVerifyTestHook(func() { e.srv.RemovePasskeyForTest(e.owner.credID) })
	code, out := identityApprove(t, e.h, e.owner, e.ownerCookie, id)
	e.srv.SetVerifyTestHook(nil)
	if code != 403 {
		t.Fatalf("approve with the passkey removed in the gap: %d %v, want 403", code, out)
	}
	if code, out := enrollStatus(t, e.h, id, "gap-token"); code != 200 || out["status"] != "pending" {
		t.Errorf("enrollment: %d %v, want pending", code, out)
	}
}

// TestIdentitySigninFinishKeyReplaced: the credential re-resolved under the
// lock must be the verified one (same key).
func TestIdentitySigninFinishKeyReplaced(t *testing.T) {
	e := setupAgentsServer(t)
	e.srv.SetVerifyTestHook(func() { e.srv.ReplacePasskeyKeyForTest(e.owner.credID, "AAAA") })
	defer e.srv.SetVerifyTestHook(nil)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/signin/begin", nil))
	var begin struct {
		Nonce string `json:"nonce"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &begin)
	nb, _ := base64.RawURLEncoding.DecodeString(begin.Nonce)
	ch := sha256.Sum256(append(append([]byte("aja-poc signin"), 0), nb...))
	res := softkey.Assert(e.owner.priv, e.owner.spki, -8, e.owner.credID, ch[:], testOrigin, testRPID, 0x05)
	raw, _ := json.Marshal(map[string]any{
		"nonce": begin.Nonce, "credential_id": res.CredentialID, "client_data_json": res.ClientDataJSON,
		"authenticator_data": res.AuthenticatorData, "signature": res.Signature,
	})
	rec = httptest.NewRecorder()
	e.h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/signin/finish", strings.NewReader(string(raw))))
	if rec.Code != 403 {
		t.Fatalf("sign-in with the key replaced in the gap: %d %s, want 403", rec.Code, rec.Body.String())
	}
}

// TestIdentityOIDCPersonGone: an OIDC subject linked to a person who is no
// longer in the policy or the passkeys does not get a session.
func TestIdentityOIDCPersonGone(t *testing.T) {
	prov := newFakeProvider(t)
	env := setupAuthorityOIDCServer(t, prov, map[string]string{oidcTestSubject: "newcomer"}, authorityPlainPolicy)
	gone := strings.Replace(authorityPlainPolicy, `members = ["newcomer"]`, `members = ["dave"]`, 1)
	if err := env.env.srv.SetPolicyTextForTest(gone); err != nil {
		t.Fatal(err)
	}
	st := startOIDC(t, env.h, "")
	env.prov.setToken(env.prov.claimsFor(oidcTestSubject, st.nonce), "RS256")
	rec := callbackOIDC(t, env.h, st, "the-code")
	if rec.Code != http.StatusForbidden || sessionCookie(rec) != "" {
		t.Fatalf("callback for a person who is gone: %d (cookie %q), want 403 and no session", rec.Code, sessionCookie(rec))
	}
}

// TestIdentityGetRequestRechecksTheAgent: an agent suspended after its token
// was accepted gets no answer from GET /api/requests/{id}.
func TestIdentityGetRequestRechecksTheAgent(t *testing.T) {
	e := setupAgentsServer(t)
	e.enrollAgent(t, "helper", "helper-token")
	code, id := e.sshReq(t, "helper-token")
	if code != 201 {
		t.Fatalf("request: %d", code)
	}
	e.srv.SetSubmitTestHook(func() { e.srv.SuspendAgentForTest("helper", "identity test", "gracie") })
	req := httptest.NewRequest("GET", "/api/requests/"+id, nil)
	req.Header.Set("Authorization", "Bearer helper-token")
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	e.srv.SetSubmitTestHook(nil)
	if rec.Code != 401 || !strings.Contains(rec.Body.String(), "agent_suspended") {
		t.Fatalf("GET in the window: %d %s, want 401 agent_suspended", rec.Code, rec.Body.String())
	}
}

// TestIdentityWorkerCharterEnded: a worker whose charter ended after its
// token was accepted gets no request; a same-named worker of a later charter
// cannot read the request of the earlier one.
func TestIdentityWorkerCharterEnded(t *testing.T) {
	env := setupSupervisorServer(t)
	ch1 := env.createActiveCharter(t, []string{"architect-rules"}, 5, 2, 0, env.token)
	tok1 := env.createWorker(t, ch1, "w1", env.token)
	id, _ := env.sshRequest(t, tok1, "deploy", 600)

	// A charter that ends in the submission window refuses the request.
	env.srv.SetSubmitTestHook(func() {
		env.post(t, "POST", "/api/charters/"+ch1+"/revoke", env.token, nil)
	})
	code, out := env.post(t, "POST", "/api/requests", tok1, map[string]any{
		"host": "web1", "login": "deploy", "public_key": agentsAgentPubLine,
		"ttl_seconds": 600, "command": "echo hello", "reason": "testing",
	})
	env.srv.SetSubmitTestHook(nil)
	if code == 201 {
		t.Fatalf("a worker's request in the window its charter ended: %d %v, want a refusal", code, out)
	}

	ch2 := env.createActiveCharter(t, []string{"architect-rules"}, 5, 2, 0, env.token)
	tok2 := env.createWorker(t, ch2, "w1", env.token)
	if code, out := env.post(t, "GET", "/api/requests/"+id, tok2, nil); code != 404 {
		t.Errorf("the later charter's w1 reads the earlier one's request: %d %v, want 404", code, out)
	}
}
