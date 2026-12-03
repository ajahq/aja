package policy

import (
	"testing"
)

// The reason pattern: a rule (or the policy default) can ask
// for a reason that matches a regular expression, so that every access
// request is tied to a ticket. The evaluator refuses a request whose reason
// does not match, and says which rule asked for it.

// compileReason compiles a policy text with the test ceilings.
func compileReason(t *testing.T, src string) *Policy {
	t.Helper()
	f, perr := Parse([]byte(src))
	if perr != nil {
		t.Fatalf("parse error: %v", perr)
	}
	p, errs := Compile(f, testCeil)
	if len(errs) > 0 {
		t.Fatalf("compile errors: %v", errs)
	}
	return p
}

// reasonErrors compiles a policy text and returns the compile errors (the
// policy is not checked for other errors).
func reasonErrors(t *testing.T, src string) []Error {
	t.Helper()
	f, perr := Parse([]byte(src))
	if perr != nil {
		t.Fatalf("parse error: %v", perr)
	}
	_, errs := Compile(f, testCeil)
	return errs
}

// reasonSSHPolicy is an approve rule that asks for a ticket in the reason.
const reasonSSHPolicy = `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}

rule "web" {
  agents = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl       = "30m"
  approvers     = ["ops"]
  reason_pattern = "[A-Z]+-[0-9]+"
  reason_hint    = "Include the Jira ID"
}
`

// reasonK8sPolicy is the k8s counterpart of reasonSSHPolicy.
const reasonK8sPolicy = `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}

rule "pods" {
  agents = ["assistant"]
  k8s {
    cluster    = "prod"
    namespaces = ["aja-lab"]
    resources  = ["pods"]
    verbs      = ["get"]
  }
  max_ttl       = "30m"
  approvers     = ["ops"]
  reason_pattern = "[A-Z]+-[0-9]+"
  reason_hint    = "Include the Jira ID"
}
`

// TestReasonPatternSSHMatches: a reason with a ticket matches the rule
// that asks for one; a reason without a ticket is refused with
// reason_format, and the refusal names the rule.
func TestReasonPatternSSHMatches(t *testing.T) {
	p := compileReason(t, reasonSSHPolicy)
	req := Request{
		Agent:      "assistant",
		Kind:       "ssh",
		Host:       "web1",
		Login:      "deploy",
		Command:    "uptime",
		HasCommand: true,
		TTLSeconds: 600,
		Reason:     "fix OPS-123",
	}
	res, err := Evaluate(p, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(res.Requirements) != 1 {
		t.Fatalf("requirements = %+v, want one", res.Requirements)
	}
	if res.Requirements[0].Rule != "web" {
		t.Errorf("requirement rule = %q, want %q", res.Requirements[0].Rule, "web")
	}

	// The same request without a ticket.
	req.Reason = "fix it"
	_, err = Evaluate(p, req)
	if err == nil {
		t.Fatal("expected an error for a reason without a ticket")
	}
	ee, ok := err.(*EvaluationError)
	if !ok {
		t.Fatalf("Evaluate error = %T (%v), want *EvaluationError", err, err)
	}
	if ee.Code != ErrReasonFormat {
		t.Errorf("code = %q, want %q", ee.Code, ErrReasonFormat)
	}
	if ee.Rule != "web" {
		t.Errorf("rule = %q, want %q (the rule that asks for the ticket)", ee.Rule, "web")
	}
}

// TestReasonPatternK8sMatches: the same for a k8s rule.
func TestReasonPatternK8sMatches(t *testing.T) {
	p := compileReason(t, reasonK8sPolicy)
	req := Request{
		Agent:      "assistant",
		Kind:       "k8s",
		Cluster:    "prod",
		Namespace:  "aja-lab",
		Rules:      []K8sRule{{Resource: "pods", Verbs: []string{"get"}}},
		TTLSeconds: 600,
		Reason:     "fix OPS-123",
	}
	res, err := Evaluate(p, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(res.Requirements) != 1 || res.Requirements[0].Rule != "pods" {
		t.Fatalf("requirements = %+v, want the rule 'pods'", res.Requirements)
	}

	req.Reason = "fix it"
	_, err = Evaluate(p, req)
	ee, ok := err.(*EvaluationError)
	if !ok {
		t.Fatalf("Evaluate error = %T (%v), want *EvaluationError", err, err)
	}
	if ee.Code != ErrReasonFormat {
		t.Errorf("code = %q, want %q", ee.Code, ErrReasonFormat)
	}
	if ee.Rule != "pods" {
		t.Errorf("rule = %q, want %q", ee.Rule, "pods")
	}
}

// TestReasonPatternSettingsDefault: the settings block sets the default
// pattern for the rules that set none; a rule with a pattern of its own
// overrides the default.
func TestReasonPatternSettingsDefault(t *testing.T) {
	const src = `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  reason_pattern   = "[A-Z]+-[0-9]+"
  reason_hint      = "Include the ticket ID"
}

rule "web" {
  agents = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl   = "30m"
  approvers = ["ops"]
}
`
	p := compileReason(t, src)
	req := Request{
		Agent:      "assistant",
		Kind:       "ssh",
		Host:       "web1",
		Login:      "deploy",
		Command:    "uptime",
		HasCommand: true,
		TTLSeconds: 600,
		Reason:     "fix OPS-123",
	}
	if _, err := Evaluate(p, req); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	req.Reason = "fix it"
	_, err := Evaluate(p, req)
	ee, ok := err.(*EvaluationError)
	if !ok || ee.Code != ErrReasonFormat {
		t.Fatalf("Evaluate error = %v, want reason_format", err)
	}
	if ee.Rule != "web" {
		t.Errorf("rule = %q, want %q", ee.Rule, "web")
	}

	// A rule with a pattern of its own overrides the default: the reason
	// of the default no longer matches it.
	const override = `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  reason_pattern   = "[A-Z]+-[0-9]+"
  reason_hint      = "Include the ticket ID"
}

rule "web" {
  agents = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl       = "30m"
  approvers     = ["ops"]
  reason_pattern = "TICKET-[0-9]+"
  reason_hint    = "Include the ticket ID"
}
`
	p = compileReason(t, override)
	req.Reason = "fix OPS-123"
	_, err = Evaluate(p, req)
	ee, ok = err.(*EvaluationError)
	if !ok || ee.Code != ErrReasonFormat {
		t.Fatalf("Evaluate error = %v, want reason_format (the rule's own pattern wins)", err)
	}
	req.Reason = "fix TICKET-42"
	if _, err := Evaluate(p, req); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestReasonPatternOtherRuleMatches: two rules cover the scope and only
// one asks for a ticket: a reason without a ticket uses the other rule
// (a normal evaluation, not a refusal).
func TestReasonPatternOtherRuleMatches(t *testing.T) {
	const src = `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}

rule "web-ticket" {
  agents = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl        = "30m"
  approvers      = ["ops"]
  reason_pattern = "[A-Z]+-[0-9]+"
}

rule "web-any" {
  agents = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl   = "30m"
  approvers = ["ops"]
}
`
	p := compileReason(t, src)
	req := Request{
		Agent:      "assistant",
		Kind:       "ssh",
		Host:       "web1",
		Login:      "deploy",
		Command:    "uptime",
		HasCommand: true,
		TTLSeconds: 600,
		Reason:     "fix it",
	}
	res, err := Evaluate(p, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(res.Requirements) != 1 {
		t.Fatalf("requirements = %+v, want one (the rule without a pattern)", res.Requirements)
	}
	if res.Requirements[0].Rule != "web-any" {
		t.Errorf("requirement rule = %q, want %q", res.Requirements[0].Rule, "web-any")
	}

	// A reason with a ticket matches both rules.
	req.Reason = "fix OPS-123"
	res, err = Evaluate(p, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(res.Requirements) != 2 {
		t.Errorf("requirements = %+v, want both rules", res.Requirements)
	}
}

// TestReasonPatternDenyUnaffected: a deny rule takes away whatever the
// reason says: it ignores the reason.
func TestReasonPatternDenyUnaffected(t *testing.T) {
	const src = `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}

rule "web" {
  agents = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl        = "30m"
  approvers      = ["ops"]
  reason_pattern = "[A-Z]+-[0-9]+"
}

rule "no-root" {
  decision = "deny"
  agents   = ["assistant"]
  ssh {
    hosts  = ["web1"]
    logins = ["root"]
  }
}
`
	p := compileReason(t, src)
	for _, reason := range []string{"fix OPS-123", "fix it", ""} {
		req := Request{
			Agent:      "assistant",
			Kind:       "ssh",
			Host:       "web1",
			Login:      "root",
			Command:    "uptime",
			HasCommand: true,
			TTLSeconds: 600,
			Reason:     reason,
		}
		_, err := Evaluate(p, req)
		ee, ok := err.(*EvaluationError)
		if !ok {
			t.Fatalf("reason %q: Evaluate error = %T (%v), want *EvaluationError", reason, err, err)
		}
		if ee.Code != ErrDenied {
			t.Errorf("reason %q: code = %q, want %q", reason, ee.Code, ErrDenied)
		}
		if ee.Rule != "no-root" {
			t.Errorf("reason %q: rule = %q, want %q", reason, ee.Rule, "no-root")
		}
	}
}

// TestReasonPatternCompileErrors: a pattern that does not compile, a
// pattern that is too long, and a hint without a pattern are compile
// errors; a deny rule refuses the attributes.
func TestReasonPatternCompileErrors(t *testing.T) {
	longPattern := ""
	for len(longPattern) < 201 {
		longPattern += "a"
	}
	cases := []struct {
		name string
		src  string
		code string
	}{
		{
			name: "a pattern that does not compile",
			src: `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}

rule "web" {
  agents = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl        = "30m"
  approvers      = ["ops"]
  reason_pattern = "[A-Z+"
}
`,
			code: "bad_reason_pattern",
		},
		{
			name: "a pattern that is longer than 200 characters",
			src: `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}

rule "web" {
  agents = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl        = "30m"
  approvers      = ["ops"]
  reason_pattern = "` + longPattern + `"
}
`,
			code: "bad_reason_pattern",
		},
		{
			name: "an empty pattern with a hint",
			src: `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}

rule "web" {
  agents = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl        = "30m"
  approvers      = ["ops"]
  reason_pattern = ""
  reason_hint    = "x"
}
`,
			code: "bad_reason_pattern",
		},
		{
			name: "an empty settings default",
			src: `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  reason_pattern   = ""
}

rule "web" {
  agents = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl   = "30m"
  approvers = ["ops"]
}
`,
			code: "bad_reason_pattern",
		},
		{
			name: "a hint without a pattern",
			src: `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}

rule "web" {
  agents = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl    = "30m"
  approvers  = ["ops"]
  reason_hint = "Include the Jira ID"
}
`,
			code: "reason_hint_without_pattern",
		},
		{
			name: "a settings hint without a settings pattern",
			src: `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  reason_hint      = "Include the Jira ID"
}

rule "web" {
  agents = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl   = "30m"
  approvers = ["ops"]
}
`,
			code: "reason_hint_without_pattern",
		},
		{
			name: "a pattern that does not compile in the settings",
			src: `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  reason_pattern   = "(unclosed"
}

rule "web" {
  agents = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl   = "30m"
  approvers = ["ops"]
}
`,
			code: "bad_reason_pattern",
		},
		{
			name: "a pattern in a deny rule",
			src: `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}

rule "no-root" {
  decision = "deny"
  agents   = ["assistant"]
  ssh {
    hosts  = ["web1"]
    logins = ["root"]
  }
  reason_pattern = "[A-Z]+-[0-9]+"
}
`,
			code: "not_allowed_in_deny",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			errs := reasonErrors(t, c.src)
			if !hasCode(errs, c.code) {
				t.Errorf("compile errors = %v, want one with the code %q", errs, c.code)
			}
		})
	}
}

// TestReasonPatternFormatRoundTrip: the canonical text keeps the reason
// pattern and the hint of a rule and of the settings. Every policy change
// made in the web UI goes through Format, so a lost attribute would
// silently drop the ticket requirement.
func TestReasonPatternFormatRoundTrip(t *testing.T) {
	const src = `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  reason_pattern   = "[A-Z]+-[0-9]+"
  reason_hint      = "Include the ticket ID"
}

rule "web" {
  agents = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl        = "30m"
  approvers      = ["ops"]
  reason_pattern = "[A-Z]+-[0-9]{3}"
  reason_hint    = "Include the Jira ID"
}
`
	p := compileReason(t, src)
	out := Format(p)

	f, perr := Parse(out)
	if perr != nil {
		t.Fatalf("re-parse error: %v\ntext:\n%s", perr, out)
	}
	p2, errs := Compile(f, testCeil)
	if len(errs) > 0 {
		t.Fatalf("re-compile errors: %v\ntext:\n%s", errs, out)
	}

	if p2.Settings == nil {
		t.Fatal("the settings of the compiled policy are missing")
	}
	if p2.Settings.ReasonPattern != p.Settings.ReasonPattern {
		t.Errorf("settings reason_pattern = %q, want %q", p2.Settings.ReasonPattern, p.Settings.ReasonPattern)
	}
	if p2.Settings.ReasonHint != p.Settings.ReasonHint {
		t.Errorf("settings reason_hint = %q, want %q", p2.Settings.ReasonHint, p.Settings.ReasonHint)
	}
	if len(p2.Rules) != 1 {
		t.Fatalf("rules = %d, want 1", len(p2.Rules))
	}
	if p2.Rules[0].ReasonPattern != p.Rules[0].ReasonPattern {
		t.Errorf("rule reason_pattern = %q, want %q", p2.Rules[0].ReasonPattern, p.Rules[0].ReasonPattern)
	}
	if p2.Rules[0].ReasonHint != p.Rules[0].ReasonHint {
		t.Errorf("rule reason_hint = %q, want %q", p2.Rules[0].ReasonHint, p.Rules[0].ReasonHint)
	}
}

// TestReasonPatternExplanation: the explanations report the pattern and
// the hint of the rule the reason blocks, so the refusal can say what to
// write.
func TestReasonPatternExplanation(t *testing.T) {
	p := compileReason(t, reasonSSHPolicy)
	req := Request{
		Agent:      "assistant",
		Kind:       "ssh",
		Host:       "web1",
		Login:      "deploy",
		Command:    "uptime",
		HasCommand: true,
		TTLSeconds: 600,
		Reason:     "fix it",
	}
	ex := ExplainSSH(p, req)
	if ex.ReasonPattern != "[A-Z]+-[0-9]+" {
		t.Errorf("ReasonPattern = %q, want %q", ex.ReasonPattern, "[A-Z]+-[0-9]+")
	}
	if ex.ReasonHint != "Include the Jira ID" {
		t.Errorf("ReasonHint = %q, want %q", ex.ReasonHint, "Include the Jira ID")
	}
	if ex.Matched {
		t.Error("Matched = true, want false (no rule covers the request as it is)")
	}

	// A reason that matches: nothing to report.
	req.Reason = "fix OPS-123"
	ex = ExplainSSH(p, req)
	if ex.ReasonPattern != "" || ex.ReasonHint != "" {
		t.Errorf("the explanation reports the pattern %q for a reason that matches", ex.ReasonPattern)
	}
	if !ex.Matched {
		t.Error("Matched = false, want true")
	}

	// The k8s explanation reports them too.
	pk := compileReason(t, reasonK8sPolicy)
	kreq := Request{
		Agent:      "assistant",
		Kind:       "k8s",
		Cluster:    "prod",
		Namespace:  "aja-lab",
		Rules:      []K8sRule{{Resource: "pods", Verbs: []string{"get"}}},
		TTLSeconds: 600,
		Reason:     "fix it",
	}
	kex := ExplainK8s(pk, kreq)
	if kex.ReasonPattern != "[A-Z]+-[0-9]+" {
		t.Errorf("k8s ReasonPattern = %q, want %q", kex.ReasonPattern, "[A-Z]+-[0-9]+")
	}
	if kex.ReasonHint != "Include the Jira ID" {
		t.Errorf("k8s ReasonHint = %q, want %q", kex.ReasonHint, "Include the Jira ID")
	}
}

// TestReasonPatternUnanchored: the pattern matches the way
// regexp.MatchString does: unanchored, unless the pattern anchors itself.
func TestReasonPatternUnanchored(t *testing.T) {
	p := compileReason(t, reasonSSHPolicy)
	req := Request{
		Agent:      "assistant",
		Kind:       "ssh",
		Host:       "web1",
		Login:      "deploy",
		Command:    "uptime",
		HasCommand: true,
		TTLSeconds: 600,
		Reason:     "please fix OPS-123 today",
	}
	if _, err := Evaluate(p, req); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestReasonPatternBadPatternFailsClosed: a policy that was not compiled
// (a model built by hand) can carry a pattern that does not compile: the
// rule then covers nothing, so the request is refused rather than
// accepted.
func TestReasonPatternBadPatternFailsClosed(t *testing.T) {
	p := &Policy{
		Groups:   []Group{{Name: "ops", Members: []string{"gracie"}}},
		Settings: &Settings{PolicyApprovers: []string{"ops"}, PolicyApprovals: 1},
		Rules: []Rule{
			{
				Name:          "web",
				Decision:      "approve",
				Agents:        []string{"assistant"},
				SSH:           &SSHPolicy{Hosts: []string{"web1"}, Logins: []string{"deploy"}, Commands: []string{"uptime"}},
				MaxTTLSeconds: 1800,
				Approvers:     []string{"ops"},
				Approvals:     1,
				ReasonPattern: "[A-Z+",
			},
		},
	}
	req := Request{
		Agent:      "assistant",
		Kind:       "ssh",
		Host:       "web1",
		Login:      "deploy",
		Command:    "uptime",
		HasCommand: true,
		TTLSeconds: 600,
		Reason:     "fix OPS-123",
	}
	_, err := Evaluate(p, req)
	ee, ok := err.(*EvaluationError)
	if !ok || ee.Code != ErrReasonFormat {
		t.Fatalf("Evaluate error = %v, want reason_format", err)
	}
}
