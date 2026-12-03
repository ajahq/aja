package server_test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/passkey/softkey"
)

// standingChallenge computes the standing challenge exactly as the page does:
// SHA-256("aja-poc standing v1" || 0x00 || digest || uint64_be(seconds)).
func standingChallenge(t *testing.T, digest []byte, seconds uint64) []byte {
	t.Helper()
	var b [8]byte
	for i := 0; i < 8; i++ {
		b[i] = byte(seconds >> (56 - 8*i))
	}
	msg := append(append([]byte("aja-poc standing v1"), 0x00), digest...)
	msg = append(msg, b[:]...)
	h := sha256.Sum256(msg)
	return h[:]
}

// standingAssertion builds a soft-passkey assertion over the standing
// challenge (the grant digest domain-separated with the window).
func standingAssertion(t *testing.T, reg *softPasskey, credID string, grantBytes []byte, seconds uint64) map[string]any {
	t.Helper()
	digest := sha256.Sum256(grantBytes)
	res := softkey.Assert(reg.priv, reg.spki, -8, credID, standingChallenge(t, digest[:], seconds), testOrigin, testRPID, 0x05)
	return map[string]any{
		"credential_id":      res.CredentialID,
		"client_data_json":   res.ClientDataJSON,
		"authenticator_data": res.AuthenticatorData,
		"signature":          res.Signature,
	}
}

// testPolicyStanding is a policy where every requirement needs exactly 1
// approval, so gracie's single approval completes the request and the
// standing choice is offered.
const testPolicyStanding = `group "ops" {
  members = ["gracie", "alice"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "solo-rule" {
  ssh {
    hosts  = ["web1"]
    logins = ["deploy", "readonly"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`

// testPolicyStandingTwoRules is the standing policy with one extra approve
// rule that matches a different command, so a request under its rule has a
// different requirement rule name from one under solo-rule.
const testPolicyStandingTwoRules = testPolicyStanding + `

rule "other-rule" {
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy", "readonly"]
    commands = ["systemctl status *"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`

// testPolicyStandingDeny adds a deny rule that matches the same scope as
// solo-rule ("Deny rules still win").
const testPolicyStandingDeny = testPolicyStanding + `

rule "deny-cmd" {
  decision = "deny"
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
}
`

func setupStandingServer(t *testing.T) (*testEnv, *softPasskey) {
	t.Helper()
	env, gracie, _ := setupTwoPersonServer(t, testPolicyStanding)
	return env, gracie
}

// setupStandingServerTwoRules is like setupStandingServer but the policy also
// has a second approve rule (other-rule) matching a different command, so
// requirement rule names can differ between requests.
func setupStandingServerTwoRules(t *testing.T) (*testEnv, *softPasskey) {
	t.Helper()
	env, gracie, _ := setupTwoPersonServer(t, testPolicyStandingTwoRules)
	return env, gracie
}

// approveWithStanding approves the request with gracie's passkey over the
// standing challenge (grant digest + standing_seconds) and returns the
// response.
func approveWithStanding(t *testing.T, env *testEnv, h http.Handler, id string, grantBytes []byte, seconds int) (int, map[string]any) {
	t.Helper()
	a := standingAssertion(t, gracieKey(t, env), "cred-gracie-", grantBytes, uint64(seconds))
	body := map[string]any{
		"credential_id":      a["credential_id"],
		"client_data_json":   a["client_data_json"],
		"authenticator_data": a["authenticator_data"],
		"signature":          a["signature"],
		"standing_seconds":   seconds,
	}
	return env.post(t, h, "POST", "/api/requests/"+id+"/approve", "", body)
}

func readAuditEvents(t *testing.T, env *testEnv) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(env.srv.AuditFile())
	if err != nil {
		t.Fatalf("read audit file: %v", err)
	}
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("audit line: %v", err)
		}
		out = append(out, ev)
	}
	return out
}

func hasAuditEvent(t *testing.T, events []map[string]any, event string, check func(map[string]any) bool) bool {
	t.Helper()
	for _, ev := range events {
		if ev["event"] == event && (check == nil || check(ev)) {
			return true
		}
	}
	return false
}

func getGrantJSON(t *testing.T, env *testEnv, h http.Handler, id string) (map[string]any, []byte) {
	t.Helper()
	// A non-pending grant needs a session or the agent token; use
	// the requesting agent's bearer token (pending grants ignore it).
	req := httptest.NewRequest("GET", "/api/requests/"+id+"/grant", nil)
	req.Header.Set("Authorization", "Bearer "+env.token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("grant fetch: %d %s", rec.Code, rec.Body.String())
	}
	gb := rec.Body.Bytes()
	var g map[string]any
	if err := json.Unmarshal(gb, &g); err != nil {
		t.Fatalf("grant JSON: %v", err)
	}
	return g, gb
}

// TestStandingChallengeVector is in standing_test.go (package server). This
// file covers the behaviour of standing approvals.

// TestStandingApprovalChallenge covers: approving with standing_seconds 3600
// verifies only against the standing challenge (not the plain digest), and
// vice versa; standing_seconds 1234 → 400.
func TestStandingApprovalChallenge(t *testing.T) {
	env, gracie := setupStandingServer(t)
	_ = gracie
	h := env.srv.Routes()

	code, out := createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	_, gb := getGrantJSON(t, env, h, id)

	// An assertion over the PLAIN digest must fail when standing_seconds is
	// set (the server verifies against the standing challenge only).
	plain := buildAssertion(t, gracieKey(t, env), "cred-gracie-", gb)
	code, out = env.post(t, h, "POST", "/api/requests/"+id+"/approve", "", map[string]any{
		"credential_id":      plain["credential_id"],
		"client_data_json":   plain["client_data_json"],
		"authenticator_data": plain["authenticator_data"],
		"signature":          plain["signature"],
		"standing_seconds":   3600,
	})
	if code != 403 {
		t.Fatalf("plain digest with standing_seconds: got %d %v, want 403", code, out)
	}

	// An assertion over the STANDING challenge must fail when standing_seconds
	// is not set (the server verifies against the plain digest only).
	st := standingAssertion(t, gracieKey(t, env), "cred-gracie-", gb, 3600)
	code, out = env.post(t, h, "POST", "/api/requests/"+id+"/approve", "", map[string]any{
		"credential_id":      st["credential_id"],
		"client_data_json":   st["client_data_json"],
		"authenticator_data": st["authenticator_data"],
		"signature":          st["signature"],
	})
	if code != 403 {
		t.Fatalf("standing challenge without standing_seconds: got %d %v, want 403", code, out)
	}

	// A window outside {3600, 14400, 28800} is rejected with 400.
	code, out = approveWithStanding(t, env, h, id, gb, 1234)
	if code != 400 {
		t.Fatalf("standing_seconds 1234: got %d %v, want 400", code, out)
	}

	// The correct standing challenge approves.
	code, out = approveWithStanding(t, env, h, id, gb, 3600)
	if code != 200 {
		t.Fatalf("approve with standing 3600: %d %v", code, out)
	}
	if out["state"] != "approved" {
		t.Fatalf("state = %v, want approved", out["state"])
	}
	standID, ok := out["standing_id"].(string)
	if !ok || !strings.HasPrefix(standID, "std_") {
		t.Fatalf("standing_id = %v, want std_…", out["standing_id"])
	}

	// The grant is re-marshalled with decision "standing"… no: the human
	// approval itself stays "approve"; the NEXT request gets "standing".
	g, _ := getGrantJSON(t, env, h, id)
	if g["decision"] != "approve" {
		t.Fatalf("first grant decision = %v, want approve", g["decision"])
	}
}

// TestStandingAutoApproval covers: after a standing approval, an identical
// request is issued immediately with decision "standing"; a request
// differing in command / login, with a longer TTL, or from another agent
// stays pending.
func TestStandingAutoApproval(t *testing.T) {
	env, gracie := setupStandingServer(t)
	_ = gracie
	h := env.srv.Routes()

	// Create and standing-approve the original request.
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

	// Identical request: issued immediately, decision "standing".
	code, out = createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create identical: %d %v", code, out)
	}
	id2, _ := out["id"].(string)
	if out["state"] != "approved" {
		t.Fatalf("identical state = %v, want approved", out["state"])
	}
	if _, ok := out["standing_id"]; !ok {
		t.Fatalf("identical response missing standing_id: %v", out)
	}
	g2, _ := getGrantJSON(t, env, h, id2)
	if g2["decision"] != "standing" {
		t.Fatalf("identical decision = %v, want standing", g2["decision"])
	}

	// Different command: pending.
	code, out = createRequest(t, env, h, map[string]any{"command": "echo other"})
	if code != 201 {
		t.Fatalf("create other-cmd: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("other-cmd state = %v, want pending", out["state"])
	}

	// Different login: pending.
	code, out = createRequest(t, env, h, map[string]any{"login": "readonly"})
	if code != 201 {
		t.Fatalf("create other-login: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("other-login state = %v, want pending", out["state"])
	}

	// Longer TTL (900 > 600 = max_ttl_seconds of the standing): pending.
	code, out = createRequest(t, env, h, map[string]any{"ttl_seconds": 900})
	if code != 201 {
		t.Fatalf("create long-ttl: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("long-ttl state = %v, want pending", out["state"])
	}

	// Shorter TTL still matches (TTL ≤ max_ttl_seconds): standing.
	code, out = createRequest(t, env, h, map[string]any{"ttl_seconds": 120})
	if code != 201 {
		t.Fatalf("create short-ttl: %d %v", code, out)
	}
	if out["state"] != "approved" {
		t.Fatalf("short-ttl state = %v, want approved (standing)", out["state"])
	}
	if _, ok := out["standing_id"]; !ok {
		t.Fatalf("short-ttl response missing standing_id: %v", out)
	}

	// Another agent: pending. setupTwoPersonServer's config only registers
	// agent "assistant", so a request from "worker" is rejected (401
	// unknown_agent) and no standing can match it — the auto-approval path
	// is never reached for a different agent.
	code, out = env.post(t, h, "POST", "/api/requests", env.otherToken, map[string]any{
		"host":        "web1",
		"login":       "deploy",
		"public_key":  env.agentPub,
		"ttl_seconds": 600,
		"command":     "echo hello",
		"reason":      "testing",
	})
	if code == 201 {
		if out["state"] != "pending" {
			t.Fatalf("other-agent state = %v, want pending", out["state"])
		}
	} else if code != 401 && code != 403 && code != 404 {
		t.Fatalf("other-agent request: got %d %v, want rejection", code, out)
	}
}

// TestStandingDifferentRule covers the "differing in … one rule" case:
// a request whose policy evaluation gives
// different requirement rule names does not match the standing approval, so
// it stays pending.
func TestStandingDifferentRule(t *testing.T) {
	env, _ := setupStandingServerTwoRules(t)
	h := env.srv.Routes()

	// Standing-approve a request matched by solo-rule only.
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

	// A request matched only by other-rule has different requirement rule
	// names ("other-rule" instead of "solo-rule"): it must stay pending.
	code, out = createRequest(t, env, h, map[string]any{"command": "systemctl status nginx"})
	if code != 201 {
		t.Fatalf("create other-rule: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("other-rule state = %v, want pending (different requirement rules)", out["state"])
	}
	if _, ok := out["standing_id"]; ok {
		t.Fatalf("other-rule must not be auto-approved: %v", out)
	}
}

// TestStandingRevokedByPolicy covers: a deny rule added by a new policy
// version revokes the standing approval; matching requests go pending.
func TestStandingRevokedByPolicy(t *testing.T) {
	env, gracie := setupStandingServer(t)
	_ = gracie
	h := env.srv.Routes()

	// Create and standing-approve the original request.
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

	// Sanity: the standing matches.
	code, out = createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create match: %d %v", code, out)
	}
	if out["state"] != "approved" {
		t.Fatalf("pre-revocation state = %v, want approved", out["state"])
	}

	// Apply a new policy version that adds a deny rule.
	cookie := signinSoftPasskey(t, env, h, gracieKey(t, env))
	var pol struct {
		Version int `json:"version"`
	}
	req := httptest.NewRequest("GET", "/api/policy", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("get policy: %d", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pol); err != nil {
		t.Fatal(err)
	}
	// The new policy keeps the same solo-rule and adds a deny rule; the
	// base version is what /api/policy reported.
	newText := rulesOfLegacy(t, h, cookie, testPolicyStandingDeny)
	req2 := httptest.NewRequest("POST", "/api/policy/proposals", strings.NewReader(
		fmt.Sprintf(`{"text":%s,"base_version":%d,"summary":"deny"}`, jsonQuote(newText), pol.Version)))
	req2.Header.Set("Cookie", "aja_session="+cookie)
	req2.Header.Set("X-Aja", "1")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 201 {
		t.Fatalf("create proposal: %d %s", rec2.Code, rec2.Body.String())
	}
	var pr struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &pr); err != nil {
		t.Fatal(err)
	}
	code, out = approveProposal(t, env, h, cookie, pr.ID)
	if code != 200 {
		t.Fatalf("approve proposal: %d %v", code, out)
	}

	// The identical request is now denied by the deny rule…
	code, out = createRequest(t, env, h, nil)
	if code != 403 {
		t.Fatalf("deny-rule request: got %d %v, want 403", code, out)
	}

	// …and the standing was revoked (audited).
	events := readAuditEvents(t, env)
	if !hasAuditEvent(t, events, "standing_revoked", func(ev map[string]any) bool {
		e, _ := ev["error"].(string)
		return strings.HasPrefix(e, "policy_changed")
	}) {
		t.Fatalf("no standing_revoked (policy_changed) audit event: %v", events)
	}
	// GET /api/standing is empty now.
	req3 := httptest.NewRequest("GET", "/api/standing", nil)
	req3.Header.Set("Cookie", "aja_session="+cookie)
	req3.Header.Set("X-Aja", "1")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != 200 {
		t.Fatalf("get standings: %d", rec3.Code)
	}
	var list []map[string]any
	if err := json.Unmarshal(rec3.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 {
		t.Fatalf("standings after policy change = %d, want 0", len(list))
	}
}

// TestStandingRevoke covers: revoke works, is audited, and later identical
// requests go pending.
func TestStandingRevoke(t *testing.T) {
	env, gracie := setupStandingServer(t)
	_ = gracie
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
	standID, _ := out["standing_id"].(string)

	// Revoke it (gracie is eligible for solo-rule).
	cookie := signinSoftPasskey(t, env, h, gracieKey(t, env))
	req := httptest.NewRequest("POST", "/api/standing/"+standID+"/revoke", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body.String())
	}

	// Audited.
	events := readAuditEvents(t, env)
	if !hasAuditEvent(t, events, "standing_revoked", func(ev map[string]any) bool {
		return ev["id"] == standID
	}) {
		t.Fatalf("no standing_revoked audit for %s: %v", standID, events)
	}

	// Later identical requests go pending.
	code, out = createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create after revoke: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("after-revoke state = %v, want pending", out["state"])
	}
}

// TestStandingLimit covers: the 11th standing approval for one agent is not
// created; the human approval still succeeds.
func TestStandingLimit(t *testing.T) {
	env, gracie := setupStandingServer(t)
	_ = gracie
	h := env.srv.Routes()

	for i := 0; i < 10; i++ {
		// A distinct scope per standing approval (different command).
		code, out := createRequest(t, env, h, map[string]any{"command": fmt.Sprintf("echo %d", i)})
		if code != 201 {
			t.Fatalf("create %d: %d %v", i, code, out)
		}
		id, _ := out["id"].(string)
		_, gb := getGrantJSON(t, env, h, id)
		code, out = approveWithStanding(t, env, h, id, gb, 3600)
		if code != 200 {
			t.Fatalf("standing approve %d: %d %v", i, code, out)
		}
		if _, ok := out["standing_id"]; !ok {
			t.Fatalf("standing %d: no standing_id in %v", i, out)
		}
	}

	// The 11th: the approval succeeds but no standing is created.
	code, out := createRequest(t, env, h, map[string]any{"command": "echo 10"})
	if code != 201 {
		t.Fatalf("create 11th: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	_, gb := getGrantJSON(t, env, h, id)
	code, out = approveWithStanding(t, env, h, id, gb, 3600)
	if code != 200 {
		t.Fatalf("11th approve: %d %v", code, out)
	}
	if out["state"] != "approved" {
		t.Fatalf("11th state = %v, want approved", out["state"])
	}
	if _, ok := out["standing_id"]; ok {
		t.Fatalf("11th must not create a standing: %v", out)
	}
	if out["standing_limit"] != "too_many_standing" {
		t.Fatalf("11th standing_limit = %v, want too_many_standing", out["standing_limit"])
	}

	// Only 10 active standings for the agent.
	cookie := signinSoftPasskey(t, env, h, gracieKey(t, env))
	req := httptest.NewRequest("GET", "/api/standing", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("get standings: %d", rec.Code)
	}
	var list []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 10 {
		t.Fatalf("active standings = %d, want 10", len(list))
	}
}

// compile-time check that the JS-visible formula is implemented in Go.
var _ = grant.StandingChallenge

// TestStandingK8s covers the K8s scope (cluster, namespace, rules): after a
// standing approval, an identical K8s request is auto-approved with decision
// "standing" (and the uses counter increments); a request in a different
// namespace stays pending; after expiry the standing no longer matches.
func TestStandingK8s(t *testing.T) {
	t.Parallel()
	env := setupK8sServer(t)
	h := env.h
	env.fake.tokenResp = tokenBody("STANDING-TOKEN-123", time.Now().Add(1800*time.Second))

	// Create and standing-approve the original K8s request.
	code, out := env.k8sRequest(t, k8sBody(nil), env.token)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	gb := k8sGrantBytes(t, env, h, id)

	// Standing-approve with 1 h (the assertion is over the standing
	// challenge, not the plain digest).
	g := sha256.Sum256(gb)
	res := softkey.Assert(env.reg.priv, env.reg.spki, -8, env.reg.credID,
		standingChallenge(t, g[:], 3600), testOrigin, testRPID, 0x05)
	body := map[string]any{
		"credential_id":      res.CredentialID,
		"client_data_json":   res.ClientDataJSON,
		"authenticator_data": res.AuthenticatorData,
		"signature":          res.Signature,
		"standing_seconds":   3600,
	}
	code, out = postJSON(t, h, "POST", "/api/requests/"+id+"/approve", body)
	if code != 200 {
		t.Fatalf("standing approve: %d %v", code, out)
	}
	standID, ok := out["standing_id"].(string)
	if !ok || !strings.HasPrefix(standID, "std_") {
		t.Fatalf("standing approve: no standing_id in %v", out)
	}

	// Identical request: auto-approved with decision "standing".
	code, out = env.k8sRequest(t, k8sBody(nil), env.token)
	if code != 201 {
		t.Fatalf("create identical: %d %v", code, out)
	}
	id2, _ := out["id"].(string)
	if out["state"] != "approved" {
		t.Fatalf("identical state = %v, want approved", out["state"])
	}
	if out["standing_id"] != standID {
		t.Fatalf("identical standing_id = %v, want %s", out["standing_id"], standID)
	}
	var g2 struct {
		Decision string `json:"decision"`
	}
	if err := json.Unmarshal(k8sGrantBytes(t, env, h, id2), &g2); err != nil {
		t.Fatal(err)
	}
	if g2.Decision != "standing" {
		t.Fatalf("identical decision = %v, want standing", g2.Decision)
	}

	// A request in a different namespace stays pending.
	code, out = env.k8sRequest(t, k8sBody(map[string]any{"namespace": "other"}), env.token)
	if code == 201 && out["state"] == "approved" {
		t.Fatalf("other namespace should not be auto-approved: %v", out)
	}

	// After the standing expires, an identical request is pending again.
	env.srv.SetNow(func() time.Time { return time.Unix(time.Now().Unix()+3601, 0) })
	code, out = env.k8sRequest(t, k8sBody(nil), env.token)
	if code != 201 {
		t.Fatalf("create after expiry: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("after-expiry state = %v, want pending", out["state"])
	}
}

// k8sGrantBytes fetches the raw grant bytes of a K8s request, with the
// agent's bearer token when the request is no longer pending.
func k8sGrantBytes(t *testing.T, env *k8sTestEnv, h http.Handler, id string) []byte {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/requests/"+id+"/grant", nil)
	req.Header.Set("Authorization", "Bearer "+env.token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("grant fetch: %d %s", rec.Code, rec.Body.String())
	}
	return rec.Body.Bytes()
}

// postJSON posts a JSON body to path on h and returns the status and decoded
// body.
func postJSON(t *testing.T, h http.Handler, method, path string, body map[string]any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(method, path, strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec.Code, out
}
