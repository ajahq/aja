package policy

import (
	"encoding/json"
	"testing"
)

func agentCeilings() Ceilings {
	return Ceilings{
		Agents:         []string{"assistant", "reviewer"},
		ApproverAgents: []string{"reviewer"},
		Hosts: []HostCeiling{
			{Name: "web1", Logins: []string{"deploy", "readonly"}},
		},
		MaxTTL:    3600,
		K8sMaxTTL: 3600,
	}
}

func compileWith(t *testing.T, src string, ceil Ceilings) (*Policy, []Error) {
	t.Helper()
	f, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}
	return Compile(f, ceil)
}

// Compile errors for groups and policy_approvers that name agents: an agent
// without an approver_key (agent_cannot_approve), an unconfigured agent
// (unknown_agent), a duplicate (duplicate_value), a group with neither
// members nor agents (missing), and a policy_approvers group with agents
// (agents_cannot_approve_policy).
func TestGroupAgentErrors(t *testing.T) {
	tests := []struct{ name, src, code string }{
		{"GroupAgentWithoutKey", `
group "reviewers" {
  members = []
  agents  = ["assistant"]
}
`, "agent_cannot_approve"},
		{"GroupUnknownAgent", `
group "reviewers" {
  members = []
  agents  = ["ghost"]
}
`, "unknown_agent"},
		{"GroupDuplicateAgent", `
group "reviewers" {
  members = []
  agents  = ["reviewer", "reviewer"]
}
`, "duplicate_value"},
		{"GroupNeedsMembersOrAgents", `
group "empty" {
  members = []
}
`, "missing"},
		{"PolicyApproversAgents", `
group "admins" {
  members = ["gracie"]
  agents  = ["reviewer"]
}
settings {
  policy_approvers = ["admins"]
}
`, "agents_cannot_approve_policy"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, errs := compileWith(t, tt.src, agentCeilings())
			if !hasCode(errs, tt.code) {
				t.Fatalf("expected %s, got: %v", tt.code, errs)
			}
		})
	}
}

// A policy_approvers group with an empty agents list (as saved by the
// editor) compiles with no errors.
func TestPolicyApproversEmptyAgents(t *testing.T) {
	src := `
group "admins" {
  members = ["gracie"]
  agents  = []
}
settings {
  policy_approvers = ["admins"]
}
`
	_, errs := compileWith(t, src, agentCeilings())
	if len(errs) != 0 {
		t.Fatalf("expected no errors, got: %v", errs)
	}
}

// Satisfiability counts members plus agents.
func TestSatisfiabilityCountsAgents(t *testing.T) {
	src := `
group "reviewers" {
  members = ["gracie"]
  agents  = ["reviewer"]
}
rule "r" {
  agents    = ["assistant"]
  ssh {
    hosts  = ["web*"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["reviewers"]
  approvals = 2
}
`
	_, errs := compileWith(t, src, agentCeilings())
	for _, e := range errs {
		if e.Code == "unsatisfiable" {
			t.Fatalf("expected satisfiable, got: %v", errs)
		}
	}

	// Only one agent, no members: 1 approver, not satisfiable.
	src = `
group "reviewers" {
  members = []
  agents  = ["reviewer"]
}
rule "r" {
  agents    = ["assistant"]
  ssh {
    hosts  = ["web*"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["reviewers"]
  approvals = 2
}
`
	_, errs = compileWith(t, src, agentCeilings())
	if !hasCode(errs, "unsatisfiable") {
		t.Fatalf("expected unsatisfiable, got: %v", errs)
	}
}

// Format writes agents after members; JSON round-trip keeps agents.
func TestFormatAgentsGoldenAndRoundTrip(t *testing.T) {
	src := `
group "reviewers" {
  description = "Agents that may approve lab pod restarts"
  members     = ["gracie"]
  agents      = ["reviewer"]
}
`
	p, errs := compileWith(t, src, agentCeilings())
	if len(errs) != 0 {
		t.Fatalf("expected no errors, got: %v", errs)
	}
	got := Format(p)
	want := `group "reviewers" {
  description = "Agents that may approve lab pod restarts"
  members     = ["gracie"]
  agents      = ["reviewer"]
}
`
	if string(got) != want {
		t.Errorf("format mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}

	jsonBytes, err := json.Marshal(p)
	if err != nil {
		t.Fatal("json marshal:", err)
	}
	var p2 Policy
	if err := json.Unmarshal(jsonBytes, &p2); err != nil {
		t.Fatal("json unmarshal:", err)
	}
	out2 := Format(&p2)
	if string(out2) != want {
		t.Errorf("JSON round-trip changed the format:\nfirst:\n%s\nsecond:\n%s", got, out2)
	}
	if len(p2.Groups[0].Agents) != 1 || p2.Groups[0].Agents[0] != "reviewer" {
		t.Errorf("agents lost in JSON round-trip: %v", p2.Groups[0].Agents)
	}
}

// The summary line for a team names agents as "agent <name>" after the
// people.
func TestSummaryNamesAgents(t *testing.T) {
	p := &Policy{
		Groups: []Group{
			{Name: "reviewers", Description: "Agents that may approve lab pod restarts", Members: []string{"gracie"}, Agents: []string{"reviewer"}},
			{Name: "bot-only", Agents: []string{"reviewer"}},
		},
	}
	lines := Summary(p)
	// Summary sorts groups by name: bot-only first, reviewers second.
	want0 := "Team bot-only has agent reviewer."
	want1 := "Team reviewers (Agents that may approve lab pod restarts) has members gracie and agent reviewer."
	if lines[0] != want0 {
		t.Errorf("group 0 summary:\ngot:  %s\nwant: %s", lines[0], want0)
	}
	if lines[1] != want1 {
		t.Errorf("group 1 summary:\ngot:  %s\nwant: %s", lines[1], want1)
	}
}
