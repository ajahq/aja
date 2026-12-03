package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/policy"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// The model the policy forms send must become text without losing a field.
// The hand-written conversion dropped the two-person setting and the reason
// patterns, so a form edit turned a one-approver policy into one nobody
// could change again and dropped the ticket-id requirement.

// formModelPolicyText is a policy that uses every field of the language: every
// setting (the policy approvers, the policy approvals, the approval
// window, the two-person rule, the reason pattern and its hint) and rules
// with every attribute (the description, the three decisions, the agents,
// the max_ttl, the approvers, the approvals, the notify flag, the reason
// pattern and its hint, the ssh block and the k8s block).
//
// The groups are in the order the canonical form writes them (by name), so
// the model the compiler returns has the same group order as the model the
// text built from it compiles to.
const formModelPolicyText = `group "bots" {
  description = "the agents"
  members    = []
  agents     = ["assistant"]
}

group "ops" {
  members = ["gracie", "alice"]
}

roles {
  owners = ["gracie"]
  admins = ["alice"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 2
  approval_window  = "30m"
  two_person       = false
  reason_pattern   = "TICKET-[0-9]+"
  reason_hint      = "the ticket id"
}

rule "web-access" {
  description    = "the web servers"
  decision       = "approve"
  agents         = ["assistant"]
  reason_pattern = "TICKET-[0-9]+"
  reason_hint    = "the ticket id"
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["sudo systemctl restart *"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 2
}

rule "read-only" {
  description = "read only"
  decision    = "allow"
  notify      = true
  ssh {
    hosts    = ["web1"]
    logins   = ["readonly"]
    commands = ["ls"]
  }
  max_ttl = "15m"
}

rule "no-pods" {
  description = "never the pods"
  decision    = "deny"
  agents      = ["assistant"]
  k8s {
    cluster    = "prod"
    namespaces = ["aja-lab"]
    resources  = ["pods"]
    verbs      = ["get", "list"]
    names      = ["web-*"]
  }
}
`

// formModelOneApproverPolicy is the policy of a one-approver install: one
// policy approver and two_person = false written out (the way a one-person
// install writes it), so the policy stays changeable. Its rule carries a
// reason pattern: the ticket id every request must name.
const formModelOneApproverPolicy = `group "ops" {
  members = ["gracie"]
}

roles {
  owners = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
  two_person       = false
}

rule "web-access" {
  agents         = ["assistant"]
  reason_pattern = "TICKET-[0-9]+"
  reason_hint    = "the ticket id"
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
}
`

// formModelCeilings are the connector ceilings of the test policies: the agent
// assistant, the host web1 with its logins and the cluster prod.
func formModelCeilings() policy.Ceilings {
	return policy.Ceilings{
		Agents:         []string{"assistant"},
		ApproverAgents: []string{"assistant"},
		Hosts: []policy.HostCeiling{
			{Name: "web1", Logins: []string{"deploy", "readonly"}},
		},
		Clusters: []policy.ClusterCeiling{
			{Name: "prod", Namespaces: []policy.NSCeiling{
				{Name: "aja-lab", Resources: map[string][]string{
					"pods": {"get", "list", "watch"},
				}},
			}},
		},
		MaxTTL:    3600,
		K8sMaxTTL: 3600,
	}
}

// TestModelRoundTrip: a policy that uses every field of the language
// survives the model -> text -> model round trip. The model the forms send
// is the JSON of the compiled model, and the text the server builds from it
// compiles to the very same model and to the same canonical text: nothing
// of the policy is lost on the way.
func TestModelRoundTrip(t *testing.T) {
	ceil := formModelCeilings()
	opts := policy.CompileOptions{Agents: []string{"assistant"}}

	parsed, perr := policy.Parse([]byte(formModelPolicyText))
	if perr != nil {
		t.Fatalf("parse: %v", perr)
	}
	model, compileErrs := policy.CompileWithOptions(parsed, ceil, opts)
	if len(compileErrs) > 0 {
		t.Fatalf("compile: %v", compileErrs)
	}

	// The model as the forms send it: the JSON of the compiled model.
	raw, err := json.Marshal(model)
	if err != nil {
		t.Fatal(err)
	}

	// The server builds the text from the model.
	text, built, modelErrs := textFromModel(json.RawMessage(raw), ceil, opts)
	if len(modelErrs) > 0 {
		t.Fatalf("model to text: %v", modelErrs)
	}

	// The text is the canonical text of the model.
	if want := string(policy.Format(model)); text != want {
		t.Errorf("the text built from the model is not the canonical text of the model:\ngot:\n%s\nwant:\n%s", text, want)
	}

	// The model the text compiles to is the model the text was built from.
	if !reflect.DeepEqual(model, built) {
		t.Errorf("the model built from the text is not the model the text was built from:\ngot:\n%#v\nwant:\n%#v", built, model)
	}
}

// TestModelOneApproverPolicyKeepsTwoPerson: a one-approver policy that
// writes two_person = false stays changeable when it is posted as a model:
// the text the server builds from the model keeps the setting, so the
// two-person rule is off and the proposer may approve their own change.
func TestModelOneApproverPolicyKeepsTwoPerson(t *testing.T) {
	h, cookie := formModelServer(t, formModelOneApproverPolicy)

	code, out := formModelCheck(t, h, cookie, formModelPolicyModel(t, h, cookie))
	if code != http.StatusOK {
		t.Fatalf("POST /api/policy/check: %d", code)
	}
	if !out.OK {
		t.Fatalf("the check of the model failed: %v", out.Errors)
	}
	for _, e := range out.Errors {
		if strings.Contains(e.Message, "two_person") {
			t.Fatalf("the check reports a two-person error: %v", out.Errors)
		}
	}
	// The two-person rule is in the People text: the Rules text built from
	// the model does not carry it, and the People text in force keeps it off.
	if strings.Contains(out.Text, "two_person") {
		t.Fatalf("the Rules text built from the model carries the two-person setting:\n%s", out.Text)
	}
	preq := httptest.NewRequest("GET", "/api/policy?text=people", nil)
	preq.Header.Set("Cookie", "aja_session="+cookie)
	prec := httptest.NewRecorder()
	h.ServeHTTP(prec, preq)
	var pp struct {
		Canonical string `json:"canonical"`
	}
	if err := json.Unmarshal(prec.Body.Bytes(), &pp); err != nil {
		t.Fatal(err)
	}
	people := pp.Canonical
	if !regexp.MustCompile(`two_person\s*=\s*false`).MatchString(people) {
		t.Fatalf("the People text in force dropped the two-person setting:\n%s", people)
	}
	// A model that turns it on is refused: it is a change to the People text.
	var m map[string]any
	if err := json.Unmarshal(formModelPolicyModel(t, h, cookie), &m); err != nil {
		t.Fatal(err)
	}
	st, _ := m["settings"].(map[string]any)
	st["two_person"] = true
	raw, _ := json.Marshal(m)
	_, bad := formModelCheck(t, h, cookie, raw)
	if bad.OK {
		t.Fatalf("a model that changes two_person was accepted in a Rules check")
	}
}

// TestModelKeepsTheRuleReasonPattern: a model that keeps a rule's reason
// pattern gets a text that keeps it: the ticket-id requirement of the rule
// survives a form edit.
func TestModelKeepsTheRuleReasonPattern(t *testing.T) {
	h, cookie := formModelServer(t, formModelOneApproverPolicy)

	code, out := formModelCheck(t, h, cookie, formModelPolicyModel(t, h, cookie))
	if code != http.StatusOK {
		t.Fatalf("POST /api/policy/check: %d", code)
	}
	if !out.OK {
		t.Fatalf("the check of the model failed: %v", out.Errors)
	}
	if !regexp.MustCompile(`reason_pattern\s*=\s*"TICKET-\[0-9\]\+"`).MatchString(out.Text) {
		t.Fatalf("the text built from the model dropped the reason pattern of the rule:\n%s", out.Text)
	}
	if !regexp.MustCompile(`reason_hint\s*=\s*"the ticket id"`).MatchString(out.Text) {
		t.Fatalf("the text built from the model dropped the reason hint of the rule:\n%s", out.Text)
	}
}

// formModelCheckResult is the answer of POST /api/policy/check.
type formModelCheckResult struct {
	OK     bool   `json:"ok"`
	Text   string `json:"text"`
	Errors []struct {
		Line    int    `json:"line"`
		Col     int    `json:"col"`
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
}

// formModelCheck posts the model to POST /api/policy/check and returns the
// status code and the answer.
func formModelCheck(t *testing.T, h http.Handler, cookie string, model json.RawMessage) (int, formModelCheckResult) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"model": model})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/policy/check", strings.NewReader(string(body)))
	req.Header.Set("Cookie", "aja_session="+cookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out formModelCheckResult
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return rec.Code, out
}

// TestModelFormSetReasonFields: a rule's reason pattern and hint set in the
// form (a model edit, not the policy text) become text and compile back to
// the same model; clearing them leaves them out.
func TestModelFormSetReasonFields(t *testing.T) {
	ceil := formModelCeilings()
	opts := policy.CompileOptions{Agents: []string{"assistant"}}
	parsed, perr := policy.Parse([]byte(formModelPolicyText))
	if perr != nil {
		t.Fatal(perr)
	}
	model, errs := policy.CompileWithOptions(parsed, ceil, opts)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	for _, c := range []struct{ pattern, hint string }{
		{"^[A-Z]+-[0-9]+", "Name the ticket, like OPS-1"},
		{`^a"b\\c$`, ""},
		{"", ""},
	} {
		m := *model
		m.Rules = append([]policy.Rule(nil), model.Rules...)
		i := -1
		for k, r := range m.Rules {
			if r.Decision != "deny" {
				i = k
				break
			}
		}
		if i < 0 {
			t.Fatal("no allow or approve rule")
		}
		m.Rules[i].ReasonPattern, m.Rules[i].ReasonHint = c.pattern, c.hint
		raw, _ := json.Marshal(&m)
		text, built, merrs := textFromModel(json.RawMessage(raw), ceil, opts)
		if len(merrs) > 0 {
			t.Fatalf("pattern %q: %v", c.pattern, merrs)
		}
		if got := built.Rules[i]; got.ReasonPattern != c.pattern || got.ReasonHint != c.hint {
			t.Errorf("pattern %q hint %q came back as %q / %q\n%s", c.pattern, c.hint, got.ReasonPattern, got.ReasonHint, text)
		}
		if !reflect.DeepEqual(&m, built) {
			t.Errorf("pattern %q: the model did not round-trip", c.pattern)
		}
	}
}

// formModelPolicyModel returns the model of the policy in force, as the forms
// receive it.
func formModelPolicyModel(t *testing.T, h http.Handler, cookie string) json.RawMessage {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/policy", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/policy: %d %s", rec.Code, rec.Body.String())
	}
	var pol struct {
		Model json.RawMessage `json:"model"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pol); err != nil {
		t.Fatal(err)
	}
	if len(pol.Model) == 0 {
		t.Fatalf("GET /api/policy has no model: %s", rec.Body.String())
	}
	return pol.Model
}

// formModelServer builds a server whose policy is policyText and returns its
// routes and a session cookie for the person gracie.
func formModelServer(t *testing.T, policyText string) (http.Handler, string) {
	t.Helper()
	dir := t.TempDir()

	// The CA key the server signs the grants with.
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(caPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(dir, "ca_ed25519")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}

	// The host key of the configured host.
	hostPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(hostPub)
	if err != nil {
		t.Fatal(err)
	}
	hostKeyLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))

	histDir := filepath.Join(dir, "policy-history")
	if err := os.MkdirAll(histDir, 0700); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(dir, "policy.aja")
	if err := os.WriteFile(policyPath, []byte(policyText), 0600); err != nil {
		t.Fatal(err)
	}

	token := "agent-token-model1"
	sum := sha256.Sum256([]byte(token))
	cfg := map[string]any{
		"listen":             "127.0.0.1:0",
		"public_url":         "https://aja.example.com",
		"rp_id":              "aja.example.com",
		"ca_key_file":        caPath,
		"passkeys_file":      filepath.Join(dir, "passkeys.json"),
		"audit_file":         filepath.Join(dir, "audit.jsonl"),
		"state_file":         filepath.Join(dir, "state.json"),
		"policy_file":        policyPath,
		"policy_history_dir": histDir,
		"bootstrap_person":   "gracie",
		"agents": map[string]any{
			"assistant": map[string]any{"token_sha256": hex.EncodeToString(sum[:])},
		},
		"hosts": map[string]any{
			"web1": map[string]any{
				"address":   "192.0.2.10:22",
				"host_keys": []string{hostKeyLine},
				"logins":    []string{"deploy", "readonly"},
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
	cfgRaw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "poc.json")
	if err := os.WriteFile(cfgPath, cfgRaw, 0600); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	return s.Routes(), s.InstallSessionForTest("gracie")
}

// textFromModel is the 0.3 conversion of a JSON model to text, kept here for
// the tests of the old single-file language (policy.FormatModel and
// policy.Compile, which the migration still uses).
func textFromModel(model any, ceil policy.Ceilings, opts policy.CompileOptions) (string, *policy.Policy, []policyCheckError) {
	raw, err := json.Marshal(model)
	if err != nil {
		return "", nil, []policyCheckError{{Code: "bad_model", Message: err.Error()}}
	}
	var p policy.Policy
	if err := json.Unmarshal(raw, &p); err != nil {
		return "", nil, []policyCheckError{{Code: "bad_model", Message: err.Error()}}
	}
	text, errs := policy.FormatModel(&p)
	if len(errs) > 0 {
		return "", nil, checkErrors(errs)
	}
	parsed, perr := policy.Parse(text)
	if perr != nil {
		return "", nil, []policyCheckError{{Line: perr.Line, Col: perr.Col, Code: perr.Code, Message: perr.Msg}}
	}
	built, cerrs := policy.CompileWithOptions(parsed, ceil, opts)
	if len(cerrs) > 0 {
		return "", nil, checkErrors(cerrs)
	}
	return string(policy.Format(built)), built, nil
}

// TestAWSRiskIsNeverLow: AWS credentials cannot be revoked, so a
// read-only request is medium and any write or "*" resource is high.
func TestAWSRiskIsNeverLow(t *testing.T) {
	for _, c := range []struct {
		actions, resources []string
		want               string
	}{
		{[]string{"s3:GetObject", "ec2:DescribeInstances"}, []string{"arn:aws:s3:::b/*"}, "medium"},
		{[]string{"s3:PutObject"}, []string{"arn:aws:s3:::b/*"}, "high"},
		{[]string{"s3:GetObject"}, []string{"*"}, "high"},
		{nil, nil, "medium"},
	} {
		if got := awsRisk(c.actions, c.resources); got != c.want {
			t.Errorf("awsRisk(%v, %v) = %q, want %q", c.actions, c.resources, got, c.want)
		}
	}
}
