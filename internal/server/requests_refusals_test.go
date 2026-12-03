package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Agent-facing refusals say what to do, and people can see them.
//
// The agent gets a message naming the agent and the scope (or the range of
// the duration), and every refusal by the policy is recorded in the audit
// log, so that a person can see it on the Audit page.

// refusalPolicyNoRule is a policy with no rule at all: every request matches
// no rule.
const refusalPolicyNoRule = `group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}
`

// refusalPolicyCommand is a policy with one rule that covers the host and the
// login but no full shell: a request that carries a command matches it, a
// command-less request does not. The rule allows up to 15 minutes.
const refusalPolicyCommand = `group "ops" {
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
  }
  max_ttl   = "15m"
  approvers = ["ops"]
  approvals = 1
}
`

// refusalPolicyDeny is a policy with a deny rule for one login: the request
// for that login is denied, the request for the other login matches no
// rule.
const refusalPolicyDeny = `group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "no-readonly" {
  decision = "deny"
  agents = ["*"]
  ssh {
    hosts  = ["web1"]
    logins = ["readonly"]
  }
}
`

// refusalServer builds a server whose policy file holds policyText.
func refusalServer(t *testing.T, policyText string) *testEnv {
	t.Helper()
	dir := t.TempDir()
	return setupServerInDir(t, dir, func(cfg map[string]any) {
		histDir := filepath.Join(dir, "policy-history")
		if err := os.MkdirAll(histDir, 0700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "policy.aja")
		if err := os.WriteFile(path, []byte(policyText), 0600); err != nil {
			t.Fatal(err)
		}
		cfg["policy_file"] = path
		cfg["policy_history_dir"] = histDir
		cfg["bootstrap_person"] = "gracie"
	})
}

// refusalPost posts a JSON body with a bearer token and returns the status
// code and the decoded object.
func refusalPost(t *testing.T, h http.Handler, token, path string, body any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", path, strings.NewReader(string(raw)))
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

// refusalGet gets a path with a bearer token and returns the response and the
// decoded object.
func refusalGet(t *testing.T, h http.Handler, token, path string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("GET", path, nil)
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
	return rec, out
}

// refusalRefusals returns the request_refused events of an audit file, in
// file order.
func refusalRefusals(t *testing.T, path string) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("audit line %q: %v", line, err)
		}
		if ev["event"] == "request_refused" {
			out = append(out, ev)
		}
	}
	return out
}

// TestSSHNoMatchingRuleMessage: an SSH request that matches no rule is
// refused with 403 no_matching_rule and a message that names the agent and
// the scope, so the agent knows what to ask a person for.
func TestSSHNoMatchingRuleMessage(t *testing.T) {
	t.Parallel()
	env := refusalServer(t, refusalPolicyNoRule)
	h := env.srv.Routes()

	code, out := createRequest(t, env, h, nil)
	if code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body %v", code, out)
	}
	if out["error"] != "no_matching_rule" {
		t.Fatalf("error = %v, want no_matching_rule", out["error"])
	}
	msg, _ := out["message"].(string)
	if msg == "" {
		t.Fatalf("no message in %v", out)
	}
	if !strings.Contains(msg, "assistant") {
		t.Errorf("message does not name the agent: %q", msg)
	}
	if !strings.Contains(msg, "web1") || !strings.Contains(msg, "deploy") {
		t.Errorf("message does not name the scope: %q", msg)
	}
	if strings.Contains(msg, "This needs a command") {
		t.Errorf("no rule covers the host: the message should not ask for a command: %q", msg)
	}
}

// TestK8sNoMatchingRuleMessage: a K8s request that matches no rule is
// refused with 403 no_matching_rule and a message that names the agent, the
// cluster, the namespace and the resources.
func TestK8sNoMatchingRuleMessage(t *testing.T) {
	t.Parallel()
	env := setupK8sServerWithPolicy(t, t.TempDir(), refusalPolicyNoRule)
	h := env.h

	code, out := refusalPost(t, h, env.token, "/api/k8s/requests", k8sBody(nil))
	if code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body %v", code, out)
	}
	if out["error"] != "no_matching_rule" {
		t.Fatalf("error = %v, want no_matching_rule", out["error"])
	}
	msg, _ := out["message"].(string)
	if msg == "" {
		t.Fatalf("no message in %v", out)
	}
	for _, want := range []string{"assistant", k8sCluster, k8sTargetNS, "pods"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message does not name %q: %q", want, msg)
		}
	}
}

// TestSSHNeedsCommandMessage: a command-less SSH request that a rule
// would match with a command says so.
func TestSSHNeedsCommandMessage(t *testing.T) {
	t.Parallel()
	env := refusalServer(t, refusalPolicyCommand)
	h := env.srv.Routes()

	// A request that carries a command matches the rule.
	code, out := createRequest(t, env, h, nil)
	if code != http.StatusCreated {
		t.Fatalf("request with a command: status = %d, want 201; body %v", code, out)
	}

	// A request without a command matches no rule: it needs a command.
	code, out = createRequest(t, env, h, map[string]any{"command": ""})
	if code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body %v", code, out)
	}
	if out["error"] != "no_matching_rule" {
		t.Fatalf("error = %v, want no_matching_rule", out["error"])
	}
	msg, _ := out["message"].(string)
	if msg != "This needs a command; a full shell is not allowed by any rule." {
		t.Fatalf("message = %q, want the command message", msg)
	}
}

// TestSSHBadTTLMessage: a refused SSH duration says the range: the
// minimum and the smallest max_ttl of the matching rules.
func TestSSHBadTTLMessage(t *testing.T) {
	t.Parallel()
	env := refusalServer(t, refusalPolicyCommand)
	h := env.srv.Routes()

	// The rule allows up to 15 minutes; the connector allows 60. Below the
	// minimum gives the same range.
	for _, ttl := range []int{3600, 30} {
		code, out := createRequest(t, env, h, map[string]any{"ttl_seconds": ttl})
		if code != http.StatusBadRequest {
			t.Fatalf("ttl %d: status = %d, want 400; body %v", ttl, code, out)
		}
		if out["error"] != "bad_ttl" {
			t.Fatalf("ttl %d: error = %v, want bad_ttl", ttl, out["error"])
		}
		msg, _ := out["message"].(string)
		if msg != "Duration must be between 1 and 15 minutes for this request." {
			t.Fatalf("ttl %d: message = %q, want the 1 to 15 minute range", ttl, msg)
		}
	}
}

// TestK8sBadTTLMessage: a refused K8s duration says the range: 600
// seconds and the cluster maximum.
func TestK8sBadTTLMessage(t *testing.T) {
	t.Parallel()
	env := setupK8sServerWithPolicy(t, t.TempDir(), refusalPolicyNoRule)
	h := env.h

	code, out := refusalPost(t, h, env.token, "/api/k8s/requests", k8sBody(map[string]any{"ttl_seconds": 300}))
	if code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body %v", code, out)
	}
	if out["error"] != "bad_ttl" {
		t.Fatalf("error = %v, want bad_ttl", out["error"])
	}
	msg, _ := out["message"].(string)
	if msg != "Duration must be between 10 and 60 minutes for this request." {
		t.Fatalf("message = %q, want the 10 to 60 minute range", msg)
	}
}

// TestDeniedRequestKeepsCodeAndStatus: a denial keeps its code and
// status (the deny reasons are out of scope), and it is recorded too.
func TestDeniedRequestKeepsCodeAndStatus(t *testing.T) {
	t.Parallel()
	env := refusalServer(t, refusalPolicyDeny)
	h := env.srv.Routes()

	code, out := createRequest(t, env, h, map[string]any{"login": "readonly"})
	if code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body %v", code, out)
	}
	if out["error"] != "denied_by_policy" {
		t.Fatalf("error = %v, want denied_by_policy", out["error"])
	}
	events := refusalRefusals(t, env.auditFile)
	if len(events) != 1 {
		t.Fatalf("refusal events = %d, want 1", len(events))
	}
	if events[0]["error"] != "denied_by_policy" {
		t.Errorf("error = %v, want denied_by_policy", events[0]["error"])
	}
}

// TestRefusedRequestAudited: a refused request is recorded once, a
// second identical refusal within a minute is not recorded again, and after
// a minute it is recorded again (the test clock moves).
func TestRefusedRequestAudited(t *testing.T) {
	t.Parallel()
	env := refusalServer(t, refusalPolicyNoRule)
	h := env.srv.Routes()

	code, _ := createRequest(t, env, h, nil)
	if code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", code)
	}
	events := refusalRefusals(t, env.auditFile)
	if len(events) != 1 {
		t.Fatalf("refusal events = %d, want 1", len(events))
	}
	ev := events[0]
	if ev["agent"] != "assistant" {
		t.Errorf("agent = %v, want assistant", ev["agent"])
	}
	if ev["error"] != "no_matching_rule" {
		t.Errorf("error = %v, want no_matching_rule", ev["error"])
	}
	if ev["host"] != "web1" || ev["login"] != "deploy" {
		t.Errorf("scope = %v/%v, want web1/deploy", ev["host"], ev["login"])
	}
	if ev["kind"] != "ssh" {
		t.Errorf("kind = %v, want ssh", ev["kind"])
	}

	// The same refusal again within the minute: not recorded again.
	code, _ = createRequest(t, env, h, nil)
	if code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", code)
	}
	if got := len(refusalRefusals(t, env.auditFile)); got != 1 {
		t.Fatalf("refusal events = %d, want 1 (the rate limit)", got)
	}

	// A minute later it is recorded again.
	now := time.Now()
	env.srv.SetNow(func() time.Time { return now.Add(time.Minute + time.Second) })
	code, _ = createRequest(t, env, h, nil)
	if code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", code)
	}
	if got := len(refusalRefusals(t, env.auditFile)); got != 2 {
		t.Fatalf("refusal events = %d, want 2 (after a minute)", got)
	}
}

// TestK8sRefusedRequestAudited: a refused K8s request is recorded with
// the cluster, the namespace and the resources.
func TestK8sRefusedRequestAudited(t *testing.T) {
	t.Parallel()
	env := setupK8sServerWithPolicy(t, t.TempDir(), refusalPolicyNoRule)
	h := env.h

	code, _ := refusalPost(t, h, env.token, "/api/k8s/requests", k8sBody(nil))
	if code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", code)
	}
	events := refusalRefusals(t, filepath.Join(env.dir, "audit.jsonl"))
	if len(events) != 1 {
		t.Fatalf("refusal events = %d, want 1", len(events))
	}
	ev := events[0]
	if ev["agent"] != "assistant" {
		t.Errorf("agent = %v, want assistant", ev["agent"])
	}
	if ev["error"] != "no_matching_rule" {
		t.Errorf("error = %v, want no_matching_rule", ev["error"])
	}
	if ev["cluster"] != k8sCluster || ev["namespace"] != k8sTargetNS {
		t.Errorf("scope = %v/%v, want %s/%s", ev["cluster"], ev["namespace"], k8sCluster, k8sTargetNS)
	}
}

// TestRefusalAuditPerErrorCode: the rate limit is per error code: two
// different refusals in the same minute are both recorded.
func TestRefusalAuditPerErrorCode(t *testing.T) {
	t.Parallel()
	env := refusalServer(t, refusalPolicyDeny)
	h := env.srv.Routes()

	// A denial (the deny rule) and a request that matches no rule.
	code, _ := createRequest(t, env, h, map[string]any{"login": "readonly"})
	if code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", code)
	}
	code, _ = createRequest(t, env, h, map[string]any{"login": "deploy"})
	if code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", code)
	}
	events := refusalRefusals(t, env.auditFile)
	if len(events) != 2 {
		t.Fatalf("refusal events = %d, want 2 (one per error code)", len(events))
	}
	codes := map[string]bool{}
	for _, ev := range events {
		codes[ev["error"].(string)] = true
	}
	if !codes["denied_by_policy"] || !codes["no_matching_rule"] {
		t.Errorf("codes = %v, want denied_by_policy and no_matching_rule", codes)
	}
}

// TestUnmatchedAPIPathIsJSON: an /api/ path that matches no route
// answers JSON 404, never the HTML sign-in page.
func TestUnmatchedAPIPathIsJSON(t *testing.T) {
	t.Parallel()
	env := refusalServer(t, refusalPolicyNoRule)
	h := env.srv.Routes()

	for _, path := range []string{"/api", "/api/requests", "/api/nonexistent"} {
		rec, out := refusalGet(t, h, env.token, path)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s: status = %d, want 404", path, rec.Code)
		}
		if out["error"] != "not_found" {
			t.Fatalf("GET %s: error = %v, want not_found", path, out["error"])
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Errorf("GET %s: content type = %q, want JSON", path, ct)
		}
		if body := rec.Body.String(); strings.Contains(body, "<html") {
			t.Errorf("GET %s: HTML body: %q", path, body)
		}
	}
}

// TestPersonRouteNeedsSession: an agent with a bearer token and no
// session on a person-only route is told it needs a session, in JSON.
func TestPersonRouteNeedsSession(t *testing.T) {
	t.Parallel()
	env := refusalServer(t, refusalPolicyNoRule)
	h := env.srv.Routes()

	rec, out := refusalGet(t, h, env.token, "/api/audit")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if out["error"] != "session_required" {
		t.Fatalf("error = %v, want session_required", out["error"])
	}
	if body := rec.Body.String(); strings.Contains(body, "<html") {
		t.Errorf("HTML body: %q", body)
	}

	// Without a bearer token the answer is the plain refusal.
	rec, out = refusalGet(t, h, "", "/api/audit")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if out["error"] != "unauthorized" {
		t.Fatalf("error = %v, want unauthorized", out["error"])
	}
}
