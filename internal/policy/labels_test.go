package policy

import (
	"strings"
	"testing"
)

const labelRuleText = `
rule "ci-access" {
  agents = ["label:ci"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`

const labelOps = `
group "ops" {
  members = ["gracie"]
}
`

func labelCompile(t *testing.T, text string) *Policy {
	t.Helper()
	p, errs := compileWith(t, labelOps+text, agentCeilings())
	if len(errs) != 0 {
		t.Fatalf("compile: %v", errs)
	}
	return p
}

func labelReq(agent string, labels ...string) Request {
	return Request{Agent: agent, Labels: labels, Kind: "ssh", Host: "web1", Login: "deploy", Command: "ls", HasCommand: true, TTLSeconds: 600}
}

func TestLabelEntryCompilesAndFormats(t *testing.T) {
	p := labelCompile(t, labelRuleText)
	if got := p.Rules[0].Agents; len(got) != 1 || got[0] != "label:ci" {
		t.Fatalf("agents = %v", got)
	}
	out := string(Format(p))
	if !strings.Contains(out, `agents    = ["label:ci"]`) && !strings.Contains(out, `"label:ci"`) {
		t.Fatalf("format lost the label entry:\n%s", out)
	}
	// The canonical text compiles back to the same policy.
	again := labelCompile(t, strings.TrimPrefix(out, strings.TrimSpace(labelOps)))
	if string(Format(again)) != out {
		t.Fatalf("not canonical:\n%s\nvs\n%s", out, Format(again))
	}
}

// A label no agent has is allowed; a malformed one is not.
func TestLabelEntryValidation(t *testing.T) {
	for _, bad := range []string{"label:", "label:Ci", "label:1x", "label:a b", "label:" + strings.Repeat("a", 33), "label:ci/x", "label:*"} {
		src := strings.Replace(labelRuleText, `label:ci`, bad, 1)
		_, errs := compileWith(t, labelOps+src, agentCeilings())
		if len(errs) == 0 {
			t.Errorf("%q compiled, want an error", bad)
		}
	}
	// A label with 32 characters is fine.
	labelCompile(t, strings.Replace(labelRuleText, `label:ci`, "label:a"+strings.Repeat("b", 31), 1))
	// Mixed with names and the worker pattern.
	labelCompile(t, strings.Replace(labelRuleText, `["label:ci"]`, `["assistant", "label:ci", "assistant/*"]`, 1))
}

// A team lists agents by name: a label there is an error, so an approver is
// never "whoever has a label".
func TestLabelRefusedInTeams(t *testing.T) {
	_, errs := compileWith(t, `
group "reviewers" {
  members = ["gracie"]
  agents  = ["label:ci"]
}
`, agentCeilings())
	if len(errs) != 1 || !strings.Contains(errs[0].Msg, "by name, not by label") {
		t.Fatalf("errors = %v", errs)
	}
}

// A rule matches an agent by name OR by any of its labels, at the labels the
// request carries.
func TestLabelMatchingByNameOrLabel(t *testing.T) {
	p := labelCompile(t, strings.Replace(labelRuleText, `["label:ci"]`, `["reviewer", "label:ci"]`, 1))
	cases := []struct {
		name string
		req  Request
		want bool
	}{
		{"label", labelReq("assistant", "ci"), true},
		{"one of several labels", labelReq("assistant", "web", "ci", "db"), true},
		{"name", labelReq("reviewer"), true},
		{"neither", labelReq("assistant", "web"), false},
		{"no labels", labelReq("assistant"), false},
		{"similar label", labelReq("assistant", "ci2", "c"), false},
		{"label as a name", labelReq("ci"), false},
	}
	for _, c := range cases {
		_, err := Evaluate(p, c.req)
		if got := err == nil; got != c.want {
			t.Errorf("%s: matched=%v, want %v (%v)", c.name, got, c.want, err)
		}
	}
}

// A worker never matches a label rule, whatever labels the caller passes:
// workers do not inherit their supervisor's labels.
func TestLabelNeverMatchesWorkers(t *testing.T) {
	p := labelCompile(t, labelRuleText)
	if _, err := Evaluate(p, labelReq("assistant/w1", "ci")); err == nil {
		t.Fatal("a worker matched a label rule")
	}
	// The worker pattern is the way to cover workers.
	p = labelCompile(t, strings.Replace(labelRuleText, `["label:ci"]`, `["label:ci", "assistant/*"]`, 1))
	if _, err := Evaluate(p, labelReq("assistant/w1")); err != nil {
		t.Fatalf("worker pattern: %v", err)
	}
}

// A deny rule by label denies, and the explanation agrees with Evaluate.
func TestLabelDenyRule(t *testing.T) {
	p := labelCompile(t, labelRuleText+`
rule "no-ci-deploy" {
  decision = "deny"
  agents   = ["label:frozen"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
}
`)
	if _, err := Evaluate(p, labelReq("assistant", "ci", "frozen")); err == nil {
		t.Fatal("frozen agent was not denied")
	}
	if ex := ExplainSSH(p, labelReq("assistant", "ci", "frozen")); !ex.Denied {
		t.Fatal("explanation does not say denied")
	}
	if _, err := Evaluate(p, labelReq("assistant", "ci")); err != nil {
		t.Fatalf("unfrozen agent: %v", err)
	}
	if ex := ExplainSSH(p, labelReq("assistant", "ci")); ex.Denied || !ex.Matched {
		t.Fatalf("explanation = %+v", ex)
	}
}

// An allow rule that widens from named agents to a label needs an owner.
func TestLabelWidensAllowRule(t *testing.T) {
	const allow = `
rule "auto" {
  decision = "allow"
  agents   = ["%s"]
  ssh {
    hosts  = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl = "10m"
}
`
	cur := labelCompile(t, strings.Replace(allow, "%s", "assistant", 1))
	same := labelCompile(t, strings.Replace(allow, "%s", "assistant", 1))
	wide := labelCompile(t, strings.Replace(allow, "%s", "label:ci", 1))
	if PreapprovalWidened(cur, same) {
		t.Fatal("unchanged rule counted as widened")
	}
	if !PreapprovalWidened(cur, wide) {
		t.Fatal("adding a label to an allow rule was not a widening")
	}
	star := labelCompile(t, strings.Replace(allow, "%s", "*", 1))
	if PreapprovalWidened(star, wide) {
		t.Fatal("narrowing * to a label counted as widened")
	}
}

func TestLabelSummary(t *testing.T) {
	p := labelCompile(t, strings.Replace(labelRuleText, `["label:ci"]`, `["reviewer", "label:ci"]`, 1)+`
rule "no-frozen" {
  decision = "deny"
  agents   = ["label:frozen"]
  ssh {
    hosts = ["web1"]
  }
}
`)
	plain := strings.Join(Summary(p), "\n")
	if !strings.Contains(plain, "reviewer and agents labelled ci may request SSH") {
		t.Errorf("plain summary:\n%s", plain)
	}
	if !strings.Contains(plain, "for agents labelled frozen") || strings.Contains(plain, "agents agents") {
		t.Errorf("deny summary:\n%s", plain)
	}
	idx := map[string][]string{"ci": {"a", "b", "c"}, "frozen": {"a"}}
	with := strings.Join(SummaryWithLabels(p, func(l string) []string { return idx[l] }), "\n")
	if !strings.Contains(with, "reviewer and agents labelled ci (now: 3 agents: a, b, c) may request SSH") {
		t.Errorf("summary with who:\n%s", with)
	}
	if !strings.Contains(with, "for agents labelled frozen (now: 1 agent: a)") {
		t.Errorf("deny summary with who:\n%s", with)
	}
	// The model is not changed by the summary.
	if p.Rules[0].Agents[1] != "label:ci" {
		t.Errorf("summary changed the rule: %v", p.Rules[0].Agents)
	}
	if got := LabelNow(nil); got != "now: no agents" {
		t.Errorf("none: %q", got)
	}
	many := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"}
	if got := LabelNow(many); got != "now: 10 agents: a, b, c, d, e, f, g, h and 2 more" {
		t.Errorf("many: %q", got)
	}
}

func TestValidLabel(t *testing.T) {
	for l, want := range map[string]bool{"ci": true, "a": true, "a-b9": true, "": false, "A": false, "9a": false, "-a": false, "a_b": false, strings.Repeat("a", 32): true, strings.Repeat("a", 33): false} {
		if ValidLabel(l) != want {
			t.Errorf("ValidLabel(%q) = %v", l, !want)
		}
	}
}
