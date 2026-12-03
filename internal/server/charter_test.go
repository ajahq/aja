package server_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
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

// charterPolicy is a test policy with an approve rule that the supervisor
// agent "architect" is in, so charters can be created and approved.
const charterPolicy = `group "ops" {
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
    logins = ["deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}

rule "lab-pods" {
  agents = ["*"]
  ssh {
    hosts  = ["web1"]
    logins = ["readonly"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
}

rule "architect-only" {
  agents = ["architect"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
}

rule "other-agent" {
  agents = ["assistant"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
}
`

// setupCharterServer builds a server with an "architect" agent that has an
// approver_key and a policy with the rules needed for charter tests.
func setupCharterServer(t *testing.T) *testEnv {
	t.Helper()
	return setupCharterServerInDir(t, t.TempDir())
}

// startFixtureServer completes cfg (listen address, origin, key and state
// files under dir, the default policy limits and bootstrap person), writes a
// fresh CA key and the policy text, and starts the server. It returns the
// server, the policy file path and the CA public key. mutate, when not nil,
// edits the completed config just before it is written.
func startFixtureServer(t *testing.T, dir string, cfg map[string]any, policyText string, mutate func(cfg map[string]any)) (*server.Server, string, ssh.PublicKey) {
	t.Helper()
	caPubRaw, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caPubKey, err := ssh.NewPublicKey(caPubRaw)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeOpenSSHKey(caPriv, filepath.Join(dir, "ca_ed25519")); err != nil {
		t.Fatal(err)
	}
	cfg["listen"] = "127.0.0.1:0"
	cfg["public_url"] = testOrigin
	cfg["rp_id"] = testRPID
	cfg["ca_key_file"] = filepath.Join(dir, "ca_ed25519")
	cfg["passkeys_file"] = filepath.Join(dir, "passkeys.json")
	cfg["audit_file"] = filepath.Join(dir, "audit.jsonl")
	cfg["state_file"] = filepath.Join(dir, "state.json")
	cfg["policy"] = map[string]any{
		"max_ttl_seconds":         3600,
		"approval_window_seconds": 600,
	}
	policyPath, err := addPolicyConfig(t, cfg, dir, "", policyText)
	if err != nil {
		t.Fatal(err)
	}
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
	return mustServer(t, cfgPath), policyPath, caPubKey
}

// setupCharterServerInDir builds a charter test server in a specific directory
// (for the restart test).
func setupCharterServerInDir(t *testing.T, dir string) *testEnv {
	t.Helper()

	agentPubLine, agentPriv := newAgentKey(t)
	// Approver key for the architect agent.
	approverKeyLine, _ := newAgentKey(t)
	hostKeyLine := newHostKeyLine(t)

	architectToken := "architect-token"
	assistantToken := "assistant-token"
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
				"logins":    []string{"deploy", "readonly"},
			},
		},
	}
	s, policyPath, caPubKey := startFixtureServer(t, dir, cfg, charterPolicy, nil)

	env := &testEnv{
		srv:        s,
		regToken:   s.RegistrationToken(),
		token:      architectToken,
		otherToken: assistantToken,
		agentPub:   agentPubLine,
		agentPriv:  agentPriv,
		caPub:      caPubKey,
		policyPath: policyPath,
		auditFile:  filepath.Join(dir, "audit.jsonl"),
	}
	// Register the bootstrap passkey up front so tests can use it to create
	// invites for other people (the bootstrap token is single-use: once the
	// first passkey is registered, /api/register no longer works).
	env.bootstrapPasskey = registerSoftPasskey(t, env, s.Routes(), "test-cred-bootstrap-")
	return env
}

// registerSoftPasskeyAs registers a fresh soft passkey for the named person
// (the bootstrap person by default, via /api/register; any other person via
// /api/passkeys under that person's own fresh session) and returns its
// credential info.
func registerSoftPasskeyAs(t *testing.T, env *testEnv, h http.Handler, credID, person string) *softPasskey {
	t.Helper()
	spki, priv, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	if person == "" {
		// /api/register binds to the bootstrap person.
		code, out := env.post(t, h, "POST", "/api/register", "", withAtt(map[string]any{
			"token": env.regToken,
			"name":  "test-phone",
		}, attest(t, h, "bootstrap", env.regToken, priv, credID)))
		if code != 200 {
			t.Fatalf("register: status %d body %v", code, out)
		}
		return &softPasskey{spki: spki, credID: credID, priv: priv}
	}
	// Create an invite for the person using the bootstrap passkey's session
	// (the bootstrap person is a policy approver, so can create invites),
	// redeem it with the new credential, then sign in as that person to
	// register a second credential under their own session (the person is
	// not a policy approver, so they cannot create invites).
	gracieCookie := signinSoftPasskey(t, env, h, env.bootstrapPasskey)
	code, out := postJSONWithCookie(t, h, "POST", "/api/invites", gracieCookie, map[string]any{
		"person": person,
	})
	if code != 200 {
		t.Fatalf("create invite: status %d body %v", code, out)
	}
	url, _ := out["url"].(string)
	tok := url[strings.LastIndex(url, "token=")+len("token="):]
	code, out = env.post(t, h, "POST", "/api/invites/redeem", "", withAtt(map[string]any{
		"token": tok,
		"name":  person + "-phone",
	}, attest(t, h, "invite", tok, priv, canonID(credID+"-inv"))))
	if code != 200 {
		t.Fatalf("redeem invite: status %d body %v", code, out)
	}
	personCookie := signinSoftPasskey(t, env, h, &softPasskey{spki: spki, credID: canonID(credID + "-inv"), priv: priv})
	code, out = postJSONWithCookie(t, h, "POST", "/api/passkeys", personCookie, withAtt(map[string]any{
		"name": person + "-phone-2",
	}, attest(t, h, "add", personCookie, priv, credID)))
	if code != 200 {
		t.Fatalf("add passkey as person: status %d body %v", code, out)
	}
	env.srv.ApplyPasskeyAdditionsForTest()
	return &softPasskey{spki: spki, credID: credID, priv: priv}
}

// postJSONWithCookie posts a JSON body with X-Aja and a session cookie, and
// returns the status code and decoded object.
func postJSONWithCookie(t *testing.T, h http.Handler, method, path, cookie string, body any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(method, path, strings.NewReader(string(raw)))
	req.Header.Set("X-Aja", "1")
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// postCharterDecision posts a passkey assertion to the given charter decision
// path (approve/deny/revoke) with X-Aja and the session cookie.
func postCharterDecision(t *testing.T, h http.Handler, path string, reg *softPasskey, credID string, challenge []byte, sessionCookie string) (int, map[string]any) {
	t.Helper()
	res := softkey.Assert(reg.priv, reg.spki, -8, credID, challenge, testOrigin, testRPID, 0x05)
	body := charterMustJSON(t, map[string]any{
		"credential_id":      res.CredentialID,
		"client_data_json":   res.ClientDataJSON,
		"authenticator_data": res.AuthenticatorData,
		"signature":          res.Signature,
	})
	req := httptest.NewRequest("POST", path, strings.NewReader(body))
	req.Header.Set("X-Aja", "1")
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: sessionCookie})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// --- Challenge vector test ---

func TestCharterChallengeVector(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(filepath.Join("testdata", "charter.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vec struct {
		Digest    string `json:"digest"`
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatal(err)
	}
	digest, err := hex.DecodeString(vec.Digest)
	if err != nil {
		t.Fatal(err)
	}
	got := grant.CharterChallenge(digest)
	want, err := hex.DecodeString(vec.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Errorf("challenge = %x, want %x", got, want)
	}
}

// --- Create → approve with softkey → active ---

func TestCharterCreateApprove(t *testing.T) {
	t.Parallel()
	env := setupCharterServer(t)
	h := env.srv.Routes()

	// Create a charter as the architect agent.
	code, out := env.post(t, h, "POST", "/api/charters", env.token, map[string]any{
		"rules":       []string{"web-access"},
		"max_workers": 5,
		"hours":       2,
		"reason":      "test charter",
	})
	if code != 201 {
		t.Fatalf("create charter: status %d body %v", code, out)
	}
	id, _ := out["id"].(string)
	if id == "" || !strings.HasPrefix(id, "chr_") {
		t.Fatalf("bad charter id: %q", id)
	}
	if out["state"] != "pending" {
		t.Fatalf("state = %v, want pending", out["state"])
	}

	// Fetch the charter document.
	charterBytes := getCharterDocument(t, env, h, id)
	var doc struct {
		Version    string   `json:"version"`
		ID         string   `json:"id"`
		Supervisor string   `json:"supervisor"`
		Rules      []string `json:"rules"`
		MaxWorkers int      `json:"max_workers"`
	}
	if err := json.Unmarshal(charterBytes, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != "aja-poc/charter/1" {
		t.Fatalf("version = %q", doc.Version)
	}
	if doc.Supervisor != "architect" {
		t.Fatalf("supervisor = %q", doc.Supervisor)
	}

	// Register a soft passkey and sign in.
	reg := env.bootstrapPasskey
	sessionCookie := signinSoftPasskey(t, env, h, reg)

	// Approve the charter with a passkey assertion over the charter challenge.
	approveCharter(t, env, h, id, charterBytes, reg, sessionCookie)

	// Verify via GET /api/charters.
	req3 := httptest.NewRequest("GET", "/api/charters", nil)
	req3.AddCookie(&http.Cookie{Name: "aja_session", Value: sessionCookie})
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != 200 {
		t.Fatalf("list: status %d", rec3.Code)
	}
	var list []map[string]any
	_ = json.Unmarshal(rec3.Body.Bytes(), &list)
	if len(list) != 1 {
		t.Fatalf("list len = %d, want 1", len(list))
	}
	if list[0]["state"] != "active" {
		t.Fatalf("state = %v, want active", list[0]["state"])
	}
}

// TestCharterDecisionOwnPasskey: the approver decides with their own passkey
// only. A session of person A with a valid assertion from person B's passkey
// is refused (403 not_your_passkey) and records nothing: the charter stays
// pending and the audit log holds no charter_approved or charter_denied
// event.
func TestCharterDecisionOwnPasskey(t *testing.T) {
	t.Parallel()
	env := setupCharterServer(t)
	h := env.srv.Routes()

	// Create a charter as the architect agent.
	code, out := env.post(t, h, "POST", "/api/charters", env.token, map[string]any{
		"rules":       []string{"web-access"},
		"max_workers": 5,
		"hours":       2,
		"reason":      "own passkey test",
	})
	if code != 201 {
		t.Fatalf("create charter: status %d body %v", code, out)
	}
	id, _ := out["id"].(string)
	charterBytes := getCharterDocument(t, env, h, id)

	// gracie (a policy approver) signs in; eve (a member, not an approver)
	// has her own valid passkey.
	gracieReg := env.bootstrapPasskey
	gracieCookie := signinSoftPasskey(t, env, h, gracieReg)
	eveReg := registerSoftPasskeyAs(t, env, h, "test-cred-eve-ownpk", "eve")

	// gracie's session with eve's (valid) passkey: refused, and the same
	// for deny (the deny assertion signs the deny challenge).
	for _, path := range []string{"/approve", "/deny"} {
		digest := sha256.Sum256(charterBytes)
		var challenge []byte
		if path == "/deny" {
			challenge = grant.DenyChallenge(digest[:])
		} else {
			challenge = grant.CharterChallenge(digest[:])
		}
		code, out = postCharterDecision(t, h, "/api/charters/"+id+path,
			eveReg, eveReg.credID, challenge, gracieCookie)
		if code != 403 || out["error"] != "not_your_passkey" {
			t.Errorf("charter %s with another person's passkey: %d %v, want 403 not_your_passkey", path, code, out)
		}
	}

	// Nothing was recorded: the charter is still pending, and the audit log
	// holds no charter decision event.
	req := httptest.NewRequest("GET", "/api/charters", nil)
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: gracieCookie})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("list: status %d", rec.Code)
	}
	var list []map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	found := false
	for _, ch := range list {
		if ch["id"] == id {
			found = true
			if ch["state"] != "pending" {
				t.Fatalf("state after the refused decision = %v, want pending", ch["state"])
			}
		}
	}
	if !found {
		t.Fatal("charter not found in list")
	}
	for _, ev := range readAuditFile(t, env) {
		if ev.Event == "charter_approved" || ev.Event == "charter_denied" {
			t.Errorf("audit log holds %s after the refused decision", ev.Event)
		}
	}

	// gracie with their own passkey: approved, and the decider recorded is
	// gracie (the passkey owner) with gracie's credential.
	approveCharter(t, env, h, id, charterBytes, gracieReg, gracieCookie)
	did := ""
	for _, ev := range readAuditFile(t, env) {
		if ev.Event == "charter_approved" && ev.ID == id {
			did = strv(ev.CredentialName)
		}
	}
	if did != "gracie" {
		t.Errorf("audit charter_approved: credential_name = %q, want %q", did, "gracie")
	}
}

// --- Error codes ---

func TestCharterErrors(t *testing.T) {
	t.Parallel()
	env := setupCharterServer(t)
	h := env.srv.Routes()

	// 401: no token.
	code, _ := env.post(t, h, "POST", "/api/charters", "", map[string]any{})
	if code != 401 {
		t.Fatalf("no token: status %d, want 401", code)
	}

	// 403 not_a_supervisor: agent without approver_key.
	code, out := env.post(t, h, "POST", "/api/charters", env.otherToken, map[string]any{
		"rules":       []string{"web-access"},
		"max_workers": 1,
		"hours":       1,
		"reason":      "test",
	})
	if code != 403 {
		t.Fatalf("no approver_key: status %d body %v", code, out)
	}
	if out["error"] != "not_a_supervisor" {
		t.Fatalf("error = %v, want not_a_supervisor", out["error"])
	}

	// 400 bad_request: max_workers out of range.
	code, _ = env.post(t, h, "POST", "/api/charters", env.token, map[string]any{
		"rules":       []string{"web-access"},
		"max_workers": 0,
		"hours":       1,
		"reason":      "test",
	})
	if code != 400 {
		t.Fatalf("max_workers=0: status %d, want 400", code)
	}

	// 400 bad_request: max_workers too large.
	code, _ = env.post(t, h, "POST", "/api/charters", env.token, map[string]any{
		"rules":       []string{"web-access"},
		"max_workers": 101,
		"hours":       1,
		"reason":      "test",
	})
	if code != 400 {
		t.Fatalf("max_workers=101: status %d, want 400", code)
	}

	// 400 bad_request: hours out of range.
	code, _ = env.post(t, h, "POST", "/api/charters", env.token, map[string]any{
		"rules":       []string{"web-access"},
		"max_workers": 1,
		"hours":       25,
		"reason":      "test",
	})
	if code != 400 {
		t.Fatalf("hours=25: status %d, want 400", code)
	}

	// 400 bad_request: empty rules.
	code, _ = env.post(t, h, "POST", "/api/charters", env.token, map[string]any{
		"rules":       []string{},
		"max_workers": 1,
		"hours":       1,
		"reason":      "test",
	})
	if code != 400 {
		t.Fatalf("empty rules: status %d, want 400", code)
	}

	// 400 bad_request: duplicate rules.
	code, _ = env.post(t, h, "POST", "/api/charters", env.token, map[string]any{
		"rules":       []string{"web-access", "web-access"},
		"max_workers": 1,
		"hours":       1,
		"reason":      "test",
	})
	if code != 400 {
		t.Fatalf("duplicate rules: status %d, want 400", code)
	}

	// 400 bad_request: reason too long.
	code, _ = env.post(t, h, "POST", "/api/charters", env.token, map[string]any{
		"rules":       []string{"web-access"},
		"max_workers": 1,
		"hours":       1,
		"reason":      strings.Repeat("a", 501),
	})
	if code != 400 {
		t.Fatalf("long reason: status %d, want 400", code)
	}

	// 400 unknown_rule.
	code, out = env.post(t, h, "POST", "/api/charters", env.token, map[string]any{
		"rules":       []string{"nonexistent"},
		"max_workers": 1,
		"hours":       1,
		"reason":      "test",
	})
	if code != 400 {
		t.Fatalf("unknown rule: status %d, want 400", code)
	}
	if out["error"] != "unknown_rule" {
		t.Fatalf("error = %v, want unknown_rule", out["error"])
	}

	// 403 not_in_rule: the rule exists but its agents do not include the
	// supervisor ("other-agent" is restricted to "assistant").
	code, out = env.post(t, h, "POST", "/api/charters", env.token, map[string]any{
		"rules":       []string{"other-agent"},
		"max_workers": 1,
		"hours":       1,
		"reason":      "test",
	})
	if code != 403 {
		t.Fatalf("not in rule: status %d, want 403", code)
	}
	if out["error"] != "not_in_rule" {
		t.Fatalf("error = %v, want not_in_rule", out["error"])
	}

	// 400 unknown_rule takes precedence over 403 not_in_rule: the first rule
	// exists but does not cover the supervisor, the second does not exist
	// at all, so the existence pass must fail first.
	code, out = env.post(t, h, "POST", "/api/charters", env.token, map[string]any{
		"rules":       []string{"other-agent", "nonexistent"},
		"max_workers": 1,
		"hours":       1,
		"reason":      "test",
	})
	if code != 400 {
		t.Fatalf("unknown rule precedence: status %d, want 400", code)
	}
	if out["error"] != "unknown_rule" {
		t.Fatalf("error = %v, want unknown_rule", out["error"])
	}

	// 404 not_found: approve a non-existent charter (a fresh bootstrap
	// passkey is registered here, before any other registration).
	reg := env.bootstrapPasskey
	sessionCookie := signinSoftPasskey(t, env, h, reg)
	res := softkey.Assert(reg.priv, reg.spki, -8, reg.credID, make([]byte, 32), testOrigin, testRPID, 0x05)
	body := charterMustJSON(t, map[string]any{
		"credential_id":      res.CredentialID,
		"client_data_json":   res.ClientDataJSON,
		"authenticator_data": res.AuthenticatorData,
		"signature":          res.Signature,
	})
	req := httptest.NewRequest("POST", "/api/charters/chr_nonexistent/approve", strings.NewReader(body))
	req.Header.Set("X-Aja", "1")
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: sessionCookie})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 404 {
		t.Fatalf("nonexistent charter: status %d, want 404", rec.Code)
	}

	// 403 not_an_approver: a person who is not in a policy_approvers group
	// cannot approve or deny.
	nonApproverReg := registerSoftPasskeyAs(t, env, h, "test-cred-nonapprover-_-", "eve")
	nonApproverCookie := signinSoftPasskey(t, env, h, nonApproverReg)

	code, out = env.post(t, h, "POST", "/api/charters", env.token, map[string]any{
		"rules":       []string{"web-access"},
		"max_workers": 1,
		"hours":       1,
		"reason":      "not_an_approver test",
	})
	if code != 201 {
		t.Fatalf("create for not_an_approver: status %d body %v", code, out)
	}
	idNA := out["id"].(string)
	naDoc := getCharterDocument(t, env, h, idNA)
	naDigest := sha256.Sum256(naDoc)

	code, out = postCharterDecision(t, h, "/api/charters/"+idNA+"/approve",
		nonApproverReg, "test-cred-nonapprover-_-", grant.CharterChallenge(naDigest[:]), nonApproverCookie)
	if code != 403 {
		t.Fatalf("approve by non-approver: status %d, want 403", code)
	}
	if out["error"] != "not_an_approver" {
		t.Fatalf("error = %v, want not_an_approver", out["error"])
	}
	code, out = postCharterDecision(t, h, "/api/charters/"+idNA+"/deny",
		nonApproverReg, "test-cred-nonapprover-_-", grant.DenyChallenge(naDigest[:]), nonApproverCookie)
	if code != 403 {
		t.Fatalf("deny by non-approver: status %d, want 403", code)
	}
	if out["error"] != "not_an_approver" {
		t.Fatalf("error = %v, want not_an_approver", out["error"])
	}

	// 409 not_pending: a second approve after the charter is already active.
	gracieReg := env.bootstrapPasskey
	gracieCookie := signinSoftPasskey(t, env, h, gracieReg)
	approveCharter(t, env, h, idNA, naDoc, gracieReg, gracieCookie)

	code, out = postCharterDecision(t, h, "/api/charters/"+idNA+"/approve",
		gracieReg, gracieReg.credID, grant.CharterChallenge(naDigest[:]), gracieCookie)
	if code != 409 {
		t.Fatalf("re-approve active charter: status %d, want 409", code)
	}
	if out["error"] != "not_pending" {
		t.Fatalf("error = %v, want not_pending", out["error"])
	}
	code, out = postCharterDecision(t, h, "/api/charters/"+idNA+"/deny",
		gracieReg, gracieReg.credID, grant.CharterChallenge(naDigest[:]), gracieCookie)
	if code != 409 {
		t.Fatalf("deny active charter: status %d, want 409", code)
	}
	if out["error"] != "not_pending" {
		t.Fatalf("error = %v, want not_pending", out["error"])
	}

	// 409 not_pending: the 1-hour approval window has passed (pending but
	// expired).
	code, out = env.post(t, h, "POST", "/api/charters", env.token, map[string]any{
		"rules":       []string{"web-access"},
		"max_workers": 1,
		"hours":       1,
		"reason":      "window test",
	})
	if code != 201 {
		t.Fatalf("create for window: status %d body %v", code, out)
	}
	idWin := out["id"].(string)
	winDoc := getCharterDocument(t, env, h, idWin)
	winDigest := sha256.Sum256(winDoc)
	savedNow := env.srv.Now()
	env.srv.SetSessionIdleForTest(100 * 365 * 24 * time.Hour)
	env.srv.SetNow(func() time.Time { return savedNow.Add(time.Hour + time.Second) })
	defer env.srv.SetNow(func() time.Time { return time.Now() })

	code, out = postCharterDecision(t, h, "/api/charters/"+idWin+"/approve",
		gracieReg, gracieReg.credID, grant.CharterChallenge(winDigest[:]), gracieCookie)
	if code != 409 {
		t.Fatalf("approve after window: status %d, want 409", code)
	}
	if out["error"] != "not_pending" {
		t.Fatalf("error = %v, want not_pending", out["error"])
	}
}

// Test that the plain grant-digest challenge and the standing challenge do not
// verify as charter approvals.
func TestCharterChallengeDomainSeparation(t *testing.T) {
	t.Parallel()
	env := setupCharterServer(t)
	h := env.srv.Routes()

	// Create a charter.
	code, out := env.post(t, h, "POST", "/api/charters", env.token, map[string]any{
		"rules":       []string{"web-access"},
		"max_workers": 5,
		"hours":       2,
		"reason":      "test charter",
	})
	if code != 201 {
		t.Fatalf("create: status %d", code)
	}
	id := out["id"].(string)
	charterBytes := getCharterDocument(t, env, h, id)

	reg := env.bootstrapPasskey
	sessionCookie := signinSoftPasskey(t, env, h, reg)

	// Sign with the charter challenge — must fail: a signature over the
	// plain digest (no domain prefix) is not a charter approval.
	digest := sha256.Sum256(charterBytes)
	res := softkey.Assert(reg.priv, reg.spki, -8, reg.credID, digest[:], testOrigin, testRPID, 0x05)
	body := charterMustJSON(t, map[string]any{
		"credential_id":      res.CredentialID,
		"client_data_json":   res.ClientDataJSON,
		"authenticator_data": res.AuthenticatorData,
		"signature":          res.Signature,
	})
	req2 := httptest.NewRequest("POST", "/api/charters/"+id+"/approve", strings.NewReader(body))
	req2.Header.Set("X-Aja", "1")
	req2.AddCookie(&http.Cookie{Name: "aja_session", Value: sessionCookie})
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 403 {
		t.Fatalf("plain digest challenge: status %d, want 403", rec2.Code)
	}

	// Sign with the standing challenge over the same digest — must also
	// fail (domain separation).
	standingChal := grant.StandingChallenge(digest[:], 3600)
	res2 := softkey.Assert(reg.priv, reg.spki, -8, reg.credID, standingChal, testOrigin, testRPID, 0x05)
	body2 := charterMustJSON(t, map[string]any{
		"credential_id":      res2.CredentialID,
		"client_data_json":   res2.ClientDataJSON,
		"authenticator_data": res2.AuthenticatorData,
		"signature":          res2.Signature,
	})
	req3 := httptest.NewRequest("POST", "/api/charters/"+id+"/approve", strings.NewReader(body2))
	req3.Header.Set("X-Aja", "1")
	req3.AddCookie(&http.Cookie{Name: "aja_session", Value: sessionCookie})
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != 403 {
		t.Fatalf("standing challenge: status %d, want 403", rec3.Code)
	}
}

// --- Revoke by a person and by the supervisor ---

func TestCharterRevoke(t *testing.T) {
	t.Parallel()
	env := setupCharterServer(t)
	h := env.srv.Routes()

	// Create a charter.
	code, out := env.post(t, h, "POST", "/api/charters", env.token, map[string]any{
		"rules":       []string{"web-access"},
		"max_workers": 5,
		"hours":       2,
		"reason":      "test charter",
	})
	if code != 201 {
		t.Fatalf("create: status %d", code)
	}
	id := out["id"].(string)

	// Revoke by the supervisor (agent token).
	code, out = env.post(t, h, "POST", "/api/charters/"+id+"/revoke", env.token, nil)
	if code != 200 {
		t.Fatalf("revoke by supervisor: status %d body %v", code, out)
	}
	if out["state"] != "revoked" {
		t.Fatalf("state = %v, want revoked", out["state"])
	}

	// Create another charter and revoke by a person (session).
	code, out = env.post(t, h, "POST", "/api/charters", env.token, map[string]any{
		"rules":       []string{"web-access"},
		"max_workers": 5,
		"hours":       2,
		"reason":      "test charter 2",
	})
	if code != 201 {
		t.Fatalf("create 2: status %d", code)
	}
	id2 := out["id"].(string)

	reg := env.bootstrapPasskey
	sessionCookie := signinSoftPasskey(t, env, h, reg)

	req := httptest.NewRequest("POST", "/api/charters/"+id2+"/revoke", strings.NewReader("{}"))
	req.Header.Set("X-Aja", "1")
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: sessionCookie})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("revoke by person: status %d body %s", rec.Code, rec.Body.String())
	}
	var revOut map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &revOut)
	if revOut["state"] != "revoked" {
		t.Fatalf("state = %v, want revoked", revOut["state"])
	}
}

// --- Expiry by the sweeper with a fake clock ---

func TestCharterExpirySweeper(t *testing.T) {
	env := setupCharterServer(t)
	h := env.srv.Routes()

	// Create a charter with 1 hour.
	code, out := env.post(t, h, "POST", "/api/charters", env.token, map[string]any{
		"rules":       []string{"web-access"},
		"max_workers": 5,
		"hours":       1,
		"reason":      "test expiry",
	})
	if code != 201 {
		t.Fatalf("create: status %d", code)
	}
	id := out["id"].(string)
	charterBytes := getCharterDocument(t, env, h, id)

	// Approve it to make it active.
	reg := env.bootstrapPasskey
	sessionCookie := signinSoftPasskey(t, env, h, reg)
	approveCharter(t, env, h, id, charterBytes, reg, sessionCookie)

	// Get the charter's expires_at.
	var doc struct {
		ExpiresAt int64 `json:"expires_at"`
	}
	_ = json.Unmarshal(charterBytes, &doc)

	// Set the clock past expires_at.
	env.srv.SetSessionIdleForTest(100 * 365 * 24 * time.Hour)
	env.srv.SetNow(func() time.Time {
		return time.Unix(doc.ExpiresAt+100, 0)
	})
	defer env.srv.SetNow(func() time.Time { return time.Now() })

	// Trigger the sweeper: shrink the interval, then start the loop.
	env.srv.SetStandingSweeperInterval(10 * time.Millisecond)
	env.srv.StartStandingSweeper()
	// Stop the sweeper before the temp dir is removed: a sweep that writes the
	// state file during the removal made the cleanup fail under load.
	t.Cleanup(env.srv.Stop)
	time.Sleep(50 * time.Millisecond)

	// Check the charter state.
	req3 := httptest.NewRequest("GET", "/api/charters", nil)
	req3.AddCookie(&http.Cookie{Name: "aja_session", Value: sessionCookie})
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	var list []map[string]any
	_ = json.Unmarshal(rec3.Body.Bytes(), &list)
	found := false
	for _, ch := range list {
		if ch["id"] == id {
			found = true
			if ch["state"] != "expired" {
				t.Fatalf("state = %v, want expired", ch["state"])
			}
		}
	}
	if !found {
		t.Fatal("charter not found in list")
	}
}

// --- Policy apply revokes pending/active charters ---

func TestCharterPolicyApplyRevokes(t *testing.T) {
	t.Parallel()
	env := setupCharterServer(t)
	h := env.srv.Routes()

	// Create a charter (pending).
	code, out := env.post(t, h, "POST", "/api/charters", env.token, map[string]any{
		"rules":       []string{"web-access"},
		"max_workers": 5,
		"hours":       2,
		"reason":      "test policy revoke",
	})
	if code != 201 {
		t.Fatalf("create: status %d", code)
	}
	id := out["id"].(string)

	// Apply a new policy version.
	newPolicyText := `group "ops" {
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
    logins = ["deploy"]
    full_shell = true
  }
  max_ttl   = "30m"
  approvers = ["ops"]
  approvals = 1
}
`
	if err := env.srv.ApplyProposalForTest("test-proposal", newPolicyText, []string{"gracie"}); err != nil {
		t.Fatalf("apply policy: %v", err)
	}

	// Check the charter state.
	reg := env.bootstrapPasskey
	sessionCookie := signinSoftPasskey(t, env, h, reg)
	req := httptest.NewRequest("GET", "/api/charters", nil)
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: sessionCookie})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var list []map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	found := false
	for _, ch := range list {
		if ch["id"] == id {
			found = true
			if ch["state"] != "revoked" {
				t.Fatalf("state = %v, want revoked", ch["state"])
			}
			if rb, ok := ch["revoked_by"].(string); !ok || rb != "policy_changed" {
				t.Fatalf("revoked_by = %v, want policy_changed", ch["revoked_by"])
			}
		}
	}
	if !found {
		t.Fatal("charter not found in list")
	}
}

// --- Server restart keeps charters ---

func TestCharterRestart(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := setupCharterServerInDir(t, dir)
	h := env.srv.Routes()

	// Create a charter.
	code, out := env.post(t, h, "POST", "/api/charters", env.token, map[string]any{
		"rules":       []string{"web-access"},
		"max_workers": 5,
		"hours":       2,
		"reason":      "test restart",
	})
	if code != 201 {
		t.Fatalf("create: status %d", code)
	}
	id := out["id"].(string)

	// Restart the server.
	s2 := mustServer(t, filepath.Join(dir, "poc.json"))
	h2 := s2.Routes()

	// Fetch the charter as the agent.
	req := httptest.NewRequest("GET", "/api/charters/"+id+"/document", nil)
	req.Header.Set("Authorization", "Bearer "+env.token)
	rec := httptest.NewRecorder()
	h2.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("get document after restart: status %d", rec.Code)
	}
	var doc map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &doc)
	if doc["id"] != id {
		t.Fatalf("id = %v, want %s", doc["id"], id)
	}
	if doc["supervisor"] != "architect" {
		t.Fatalf("supervisor = %v", doc["supervisor"])
	}
}

// --- Helpers ---

func charterMustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// getCharterDocument fetches the charter document bytes via the agent token.
func getCharterDocument(t *testing.T, env *testEnv, h http.Handler, id string) []byte {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/charters/"+id+"/document", nil)
	req.Header.Set("Authorization", "Bearer "+env.token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("get document: status %d body %s", rec.Code, rec.Body.String())
	}
	b := rec.Body.Bytes()
	return b
}

// approveCharter approves a charter with a passkey assertion over the
// charter challenge.
func approveCharter(t *testing.T, env *testEnv, h http.Handler, id string, charterBytes []byte, reg *softPasskey, sessionCookie string) {
	t.Helper()
	digest := sha256.Sum256(charterBytes)
	challenge := grant.CharterChallenge(digest[:])
	res := softkey.Assert(reg.priv, reg.spki, -8, reg.credID, challenge, testOrigin, testRPID, 0x05)
	body := charterMustJSON(t, map[string]any{
		"credential_id":      res.CredentialID,
		"client_data_json":   res.ClientDataJSON,
		"authenticator_data": res.AuthenticatorData,
		"signature":          res.Signature,
	})
	req := httptest.NewRequest("POST", "/api/charters/"+id+"/approve", strings.NewReader(body))
	req.Header.Set("X-Aja", "1")
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: sessionCookie})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("approve: status %d body %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["state"] != "active" {
		t.Fatalf("state = %v, want active", out["state"])
	}
}

// TestCharterReasonPrintable: a charter reason follows the request
// reason rule: printable ASCII only, so a bidi override or a newline is
// refused with bad_reason and a plain reason is accepted.
func TestCharterReasonPrintable(t *testing.T) {
	t.Parallel()
	env := setupCharterServer(t)
	h := env.srv.Routes()
	create := func(reason string) (int, map[string]any) {
		return env.post(t, h, "POST", "/api/charters", env.token, map[string]any{
			"rules": []string{"web-access"}, "max_workers": 1, "hours": 1, "reason": reason,
		})
	}
	for _, reason := range []string{"safe\u202etxt", "line one\nline two", "", strings.Repeat("x", 501)} {
		code, out := create(reason)
		if code != 400 || out["error"] != "bad_reason" {
			t.Errorf("reason %q: %d %v, want 400 bad_reason", reason, code, out)
		}
	}
	if code, out := create("plain ASCII reason"); code != 200 && code != 201 {
		t.Errorf("plain reason: %d %v, want success", code, out)
	}
}

// M5: 5 pending charters per incarnation, a refused sixth is audited, lapsed
// charters are deleted by the sweep, and the push is sent once a minute.
func TestCharterCapPruneAndPush(t *testing.T) {
	t.Parallel()
	env := setupCharterServer(t)
	h := env.srv.Routes()
	now := time.Now()
	env.srv.SetNow(func() time.Time { return now })
	create := func() (int, map[string]any) {
		return env.post(t, h, "POST", "/api/charters", env.token, map[string]any{
			"rules": []string{"web-access"}, "max_workers": 2, "hours": 1, "reason": "flood",
		})
	}
	for i := 0; i < 5; i++ {
		if code, out := create(); code != 201 {
			t.Fatalf("charter %d: %d %v", i, code, out)
		}
	}
	if p := env.srv.CharterPushesForTest(); p != 1 {
		t.Errorf("pushes = %d after 5 charters in a minute, want 1", p)
	}
	code, out := create()
	if code != http.StatusTooManyRequests || out["error"] != "too_many_open_charters" {
		t.Fatalf("sixth charter: %d %v, want 429 too_many_open_charters", code, out)
	}
	raw, _ := os.ReadFile(env.auditFile)
	if ev := eventsNamed(decodeAuditLines(t, raw), "charter_refused"); len(ev) != 1 || ev[0]["error"] != "too_many_open_charters" {
		t.Errorf("charter_refused = %v, want one too_many_open_charters", ev)
	}
	if n := env.srv.ChartersForTest(); n != 5 {
		t.Fatalf("charters = %d, want 5", n)
	}
	// The approval window ends: they lapse. An hour later the sweep deletes them.
	env.srv.SetNow(func() time.Time { return now.Add(61 * time.Minute) })
	env.srv.SweepChartersForTest()
	if n := env.srv.ChartersForTest(); n != 5 {
		t.Fatalf("charters = %d right after lapsing, want 5 (kept for people to see)", n)
	}
	env.srv.SetNow(func() time.Time { return now.Add(2*time.Hour + 2*time.Minute) })
	env.srv.SweepChartersForTest()
	if n := env.srv.ChartersForTest(); n != 0 {
		t.Fatalf("charters = %d after the retention, want 0", n)
	}
	if code, out := create(); code != 201 {
		t.Fatalf("charter after pruning: %d %v", code, out)
	}
}
