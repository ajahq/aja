package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

// The server passes the request's reason to the policy and
// explains a reason_format refusal.

// reasonPolicy builds a policy with one SSH rule and one K8s rule. settings
// and rule hold extra attribute lines for the settings block and both rules.
func reasonPolicy(settings, rule string, withK8s bool) string {
	k8sRule := ""
	if withK8s {
		k8sRule = `
rule "lab-pods" {
  agents = ["*"]
  k8s {
    cluster    = "prod"
    namespaces = ["aja-lab"]
    resources  = ["pods"]
    verbs      = ["get", "list", "delete"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
` + rule + `}
`
	}
	return `group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
` + settings + `}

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
` + rule + `}
` + k8sRule
}

const (
	reasonRulePattern = "  reason_pattern = \"[A-Z]+-[0-9]+\"\n  reason_hint = \"Include the Jira ID\"\n"
	reasonRuleNoHint  = "  reason_pattern = \"[A-Z]+-[0-9]+\"\n"
)

type reasonCase struct {
	name string
	// post sends a request with the reason and returns status and body.
	post func(t *testing.T, reason string) (int, map[string]any)
	// audit returns the audit file path.
	audit string
}

func reasonCases(t *testing.T, settings, rule string) []reasonCase {
	sshEnv := refusalServer(t, reasonPolicy(settings, rule, false))
	policyText := reasonPolicy(settings, rule, true)
	sshH := sshEnv.srv.Routes()
	k8sEnv := setupK8sServerWithPolicy(t, t.TempDir(), policyText)
	return []reasonCase{
		{"ssh", func(t *testing.T, reason string) (int, map[string]any) {
			return createRequest(t, sshEnv, sshH, map[string]any{"reason": reason})
		}, sshEnv.auditFile},
		{"k8s", func(t *testing.T, reason string) (int, map[string]any) {
			return refusalPost(t, k8sEnv.h, k8sEnv.token, "/api/k8s/requests", k8sBody(map[string]any{"reason": reason}))
		}, filepath.Join(k8sEnv.dir, "audit.jsonl")},
	}
}

func TestReasonFormatRefusal(t *testing.T) {
	t.Parallel()
	for _, c := range reasonCases(t, "", reasonRulePattern) {
		t.Run(c.name, func(t *testing.T) {
			code, out := c.post(t, "fix OPS-123")
			if code != http.StatusCreated {
				t.Fatalf("matching reason: status = %d, want 201; body %v", code, out)
			}
			code, out = c.post(t, "fix it")
			if code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403; body %v", code, out)
			}
			want := map[string]any{
				"error":   "reason_format",
				"message": "The reason must match [A-Z]+-[0-9]+: Include the Jira ID",
				"pattern": "[A-Z]+-[0-9]+",
				"hint":    "Include the Jira ID",
			}
			if len(out) != len(want) {
				t.Errorf("body = %v, want exactly %v", out, want)
			}
			for k, v := range want {
				if out[k] != v {
					t.Errorf("body[%s] = %v, want %v", k, out[k], v)
				}
			}
		})
	}
}

func TestReasonFormatNoHint(t *testing.T) {
	t.Parallel()
	for _, c := range reasonCases(t, "", reasonRuleNoHint) {
		t.Run(c.name, func(t *testing.T) {
			code, out := c.post(t, "fix it")
			if code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403; body %v", code, out)
			}
			if _, ok := out["hint"]; ok {
				t.Errorf("body has a hint: %v", out)
			}
			if out["message"] != "The reason must match [A-Z]+-[0-9]+" {
				t.Errorf("message = %q", out["message"])
			}
			if out["pattern"] != "[A-Z]+-[0-9]+" || out["error"] != "reason_format" {
				t.Errorf("body = %v", out)
			}
		})
	}
}

func TestReasonFormatAudited(t *testing.T) {
	t.Parallel()
	for _, c := range reasonCases(t, "", reasonRulePattern) {
		t.Run(c.name, func(t *testing.T) {
			if code, out := c.post(t, "fix it"); code != http.StatusForbidden {
				t.Fatalf("status = %d; body %v", code, out)
			}
			events := refusalRefusals(t, c.audit)
			if len(events) != 1 {
				t.Fatalf("refusals = %d, want 1: %v", len(events), events)
			}
			if events[0]["error"] != "reason_format" {
				t.Errorf("audit error = %v, want reason_format", events[0]["error"])
			}
			// Rate limited like no_matching_rule: the same refusal inside the
			// minute is not recorded again.
			if code, _ := c.post(t, "still no"); code != http.StatusForbidden {
				t.Fatalf("status = %d", code)
			}
			if got := len(refusalRefusals(t, c.audit)); got != 1 {
				t.Errorf("refusals = %d after a repeat, want 1", got)
			}
		})
	}
}

func TestReasonRuleOverridesSettings(t *testing.T) {
	t.Parallel()
	settings := "  reason_pattern = \"NEVER-[0-9]+\"\n"
	for _, c := range reasonCases(t, settings, reasonRulePattern) {
		t.Run(c.name, func(t *testing.T) {
			if code, out := c.post(t, "fix OPS-123"); code != http.StatusCreated {
				t.Fatalf("status = %d, want 201; body %v", code, out)
			}
		})
	}
	// With no rule pattern the settings default applies.
	for _, c := range reasonCases(t, settings, "") {
		t.Run(c.name+"-default", func(t *testing.T) {
			code, out := c.post(t, "fix OPS-123")
			if code != http.StatusForbidden || out["error"] != "reason_format" || out["pattern"] != "NEVER-[0-9]+" {
				t.Fatalf("status = %d, body %v", code, out)
			}
		})
	}
}

func TestReasonNoPatternAnyReason(t *testing.T) {
	t.Parallel()
	for _, c := range reasonCases(t, "", "") {
		t.Run(c.name, func(t *testing.T) {
			if code, out := c.post(t, "whatever"); code != http.StatusCreated {
				t.Fatalf("status = %d, want 201; body %v", code, out)
			}
		})
	}
}

// inboxSummaryFor fetches /api/inbox as the signed-in person and returns the
// summary of the request with the given id (from pending or recent).
func inboxSummaryFor(t *testing.T, env *testEnv, h http.Handler, cookie, id string) map[string]any {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/inbox", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /api/inbox: status %d body %s", rec.Code, rec.Body.String())
	}
	var inbox struct {
		Pending []map[string]any `json:"pending"`
		Recent  []map[string]any `json:"recent"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &inbox); err != nil {
		t.Fatal(err)
	}
	for _, s := range append(inbox.Pending, inbox.Recent...) {
		if s["id"] == id {
			return s
		}
	}
	t.Fatalf("request %s not in the inbox", id)
	return nil
}

// setupAutoRuleServer builds a standing-server (gracie's passkey registered)
// whose policy has an allow rule pre-approving "echo hello" on web1 for
// deploy (2: "Approved automatically by rule <rule>").
func setupAutoRuleServer(t *testing.T) (*testEnv, *softPasskey) {
	t.Helper()
	env, gracie, _ := setupTwoPersonServer(t, testPolicyAutoRule)
	return env, gracie
}

// testPolicyAutoRule has an allow rule matching the default test request
// (web1 / deploy / "echo hello") so requests are auto-approved, plus the
// same approval rule as the standing policy for other requests.
const testPolicyAutoRule = `group "ops" {
  members = ["gracie", "alice"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "auto-rule" {
  decision = "allow"
  agents   = ["*"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["echo *"]
  }
  max_ttl = "30m"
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

// TestRequestSummaryAutoRule: a request an allow rule pre-approved carries
// auto_rule in the summary (and no standing fields), so the request page can
// say "Approved automatically by rule <rule>" (2).
func TestRequestSummaryAutoRule(t *testing.T) {
	env, gracie := setupAutoRuleServer(t)
	h := env.srv.Routes()
	cookie := signinSoftPasskey(t, env, h, gracie)

	code, out := createRequest(t, env, h, nil) // "echo hello" matches auto-rule
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	if out["state"] != "approved" {
		t.Fatalf("state = %v, want approved (allow rule)", out["state"])
	}
	id, _ := out["id"].(string)

	sum := inboxSummaryFor(t, env, h, cookie, id)
	if sum["auto_rule"] != "auto-rule" {
		t.Fatalf("auto_rule = %v, want auto-rule", sum["auto_rule"])
	}
	if _, ok := sum["standing_id"]; ok {
		t.Fatalf("standing_id present on a rule auto-approval: %v", sum["standing_id"])
	}
	if _, ok := sum["standing_by"]; ok {
		t.Fatalf("standing_by present on a rule auto-approval: %v", sum["standing_by"])
	}
}

// TestRequestSummaryStanding: a request auto-approved by a standing
// approval carries standing_id and standing_by (the person who set the
// standing up) in the summary (2).
func TestRequestSummaryStanding(t *testing.T) {
	env, gracie := setupStandingServer(t)
	h := env.srv.Routes()
	cookie := signinSoftPasskey(t, env, h, gracie)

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

	// Identical request: auto-approved by the standing.
	code, out = createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create identical: %d %v", code, out)
	}
	id2, _ := out["id"].(string)
	if out["state"] != "approved" {
		t.Fatalf("identical state = %v, want approved", out["state"])
	}
	standingID, _ := out["standing_id"].(string)
	if standingID == "" {
		t.Fatalf("identical response missing standing_id: %v", out)
	}

	sum := inboxSummaryFor(t, env, h, cookie, id2)
	if sum["standing_id"] != standingID {
		t.Fatalf("standing_id = %v, want %s", sum["standing_id"], standingID)
	}
	if sum["standing_by"] != "gracie" {
		t.Fatalf("standing_by = %v, want gracie", sum["standing_by"])
	}
	if _, ok := sum["auto_rule"]; ok {
		t.Fatalf("auto_rule present on a standing auto-approval: %v", sum["auto_rule"])
	}
}

// TestRequestSummaryNoAutoFields: a request approved by a human (no allow
// rule, no standing) carries neither auto_rule nor standing fields, and the
// summary says who approved it.
func TestRequestSummaryNoAutoFields(t *testing.T) {
	env, gracie := setupStandingServer(t)
	h := env.srv.Routes()
	cookie := signinSoftPasskey(t, env, h, gracie)

	code, out := createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	_, gb := getGrantJSON(t, env, h, id)

	// Plain human approval (Off: no standing_seconds).
	assertion := buildAssertion(t, gracie, "cred-gracie-", gb)
	code, out = postAssertion(t, env, h, id, "/approve", assertion)
	if code != 200 {
		t.Fatalf("approve: %d %v", code, out)
	}

	sum := inboxSummaryFor(t, env, h, cookie, id)
	if _, ok := sum["auto_rule"]; ok {
		t.Fatalf("auto_rule present: %v", sum["auto_rule"])
	}
	if _, ok := sum["standing_id"]; ok {
		t.Fatalf("standing_id present: %v", sum["standing_id"])
	}
	if _, ok := sum["standing_by"]; ok {
		t.Fatalf("standing_by present: %v", sum["standing_by"])
	}
	if sum["decided_by"] != "gracie" {
		t.Fatalf("decided_by = %v, want gracie", sum["decided_by"])
	}
}

// TestRequestSummaryFailError: a failed request (approved, then the issue
// failed) carries fail_error in the summary, so the request page can say
// "the access could not be created: <reason>" without the audit log (1).
// A K8s request whose TokenRequest fails issues with "k8s_error".
// testPolicyFailAuto is a policy with an allow rule matching the K8s
// request of TestRequestSummaryFailError (get pods in aja-lab on prod), so
// the request is auto-approved and the failing issue can be observed in
// the summary (1).
const testPolicyFailAuto = `group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "lab-pods" {
  decision = "allow"
  agents   = ["*"]
  k8s {
    cluster    = "prod"
    namespaces = ["aja-lab"]
    resources  = ["pods", "pods/log"]
    verbs      = ["get", "list"]
  }
  max_ttl   = "30m"
}
`

// TestRequestSummaryFailError: a failed request (approved, then the issue
// failed) carries fail_error in the summary, so the request page can say
// "the access could not be created: <reason>" without the audit log (1).
// A K8s request whose TokenRequest fails issues with "k8s_error"; the
// allow rule makes it auto-approve so no approval is needed. The summary
// method is checked both via the public /api/inbox response and directly on
// the stored record (the request page reads the same summary method).
func TestRequestSummaryFailError(t *testing.T) {
	t.Parallel()
	env := setupK8sServerWithPolicy(t, t.TempDir(), testPolicyFailAuto)
	te := &testEnv{srv: env.srv, regToken: env.srv.RegistrationToken(), token: env.token}
	cookie := signinSoftPasskey(t, te, env.h, env.reg)

	// Make the token endpoint fail before the request is created: the
	// allow-rule auto-approval issues synchronously in the create call and
	// the response already carries the failure.
	env.fake.tokenErr = true
	code, out := env.k8sRequest(t, k8sBody(map[string]any{
		"ttl_seconds": 1800,
		"rules":       []map[string]any{{"resource": "pods", "verbs": []string{"get"}}},
	}), env.token)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)
	if out["state"] != "failed" {
		t.Fatalf("state = %v, want failed (issue failed)", out["state"])
	}

	// The summary of the stored record (what /api/inbox returns) carries the
	// failure code.
	rec := env.srv.RequestForTest(id)
	if rec == nil {
		t.Fatalf("request %s not stored", id)
	}
	sumJSON, err := json.Marshal(env.srv.SummaryForTest(rec))
	if err != nil {
		t.Fatal(err)
	}
	var sum map[string]any
	if err := json.Unmarshal(sumJSON, &sum); err != nil {
		t.Fatal(err)
	}
	if sum["state"] != "failed" {
		t.Fatalf("state = %v, want failed", sum["state"])
	}
	if sum["fail_error"] != "k8s_error" {
		t.Fatalf("fail_error = %v, want k8s_error", sum["fail_error"])
	}
	if sum["auto_rule"] != "lab-pods" {
		t.Fatalf("auto_rule = %v, want lab-pods", sum["auto_rule"])
	}

	// And /api/inbox (the endpoint the request page calls) agrees.
	sum2 := inboxSummaryFor(t, te, env.h, cookie, id)
	if sum2["state"] != "failed" {
		t.Fatalf("inbox state = %v, want failed", sum2["state"])
	}
	if sum2["fail_error"] != "k8s_error" {
		t.Fatalf("inbox fail_error = %v, want k8s_error", sum2["fail_error"])
	}
}

// TestRequestSummaryCancelReason: applying a policy cancels every pending
// request, and the inbox request summary exposes why
// ("cancel_reason":"policy_changed") (3/5).

func TestRequestSummaryCancelReason(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	code, out := createRequest(t, env, h, nil)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)

	// A policy apply cancels the pending request.
	applyPolicyText(t, env, h, cookie, testPolicyTwoTeams()+testDenyWeb1Rule)

	// GET /api/inbox: the request summary carries cancel_reason.
	req := httptest.NewRequest("GET", "/api/inbox", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/inbox: %d %s", rec.Code, rec.Body.String())
	}
	var inbox struct {
		Recent []struct {
			ID           string  `json:"id"`
			State        string  `json:"state"`
			CancelReason *string `json:"cancel_reason"`
		} `json:"recent"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &inbox); err != nil {
		t.Fatalf("unmarshal inbox: %v", err)
	}
	for _, s := range inbox.Recent {
		if s.ID != id {
			continue
		}
		if s.State != "cancelled" {
			t.Fatalf("state = %q, want cancelled", s.State)
		}
		if s.CancelReason == nil || *s.CancelReason != "policy_changed" {
			t.Fatalf("cancel_reason = %v, want policy_changed", s.CancelReason)
		}
		return
	}
	t.Fatalf("request %s not in the inbox recent list", id)
}
