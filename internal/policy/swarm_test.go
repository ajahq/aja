package policy

import (
	"encoding/json"
	"testing"
)

// swarmCeilings has two configured agents (supervisors), no workers.
func swarmCeilings() Ceilings {
	return Ceilings{
		Agents: []string{"architect", "other"},
		Hosts: []HostCeiling{
			{Name: "web1", Logins: []string{"deploy", "readonly"}},
		},
		Clusters: []ClusterCeiling{
			{Name: "prod", Namespaces: []NSCeiling{
				{Name: "aja-lab", Resources: map[string][]string{
					"pods": {"get", "list", "delete"},
				}},
			}},
		},
		MaxTTL:    3600,
		K8sMaxTTL: 3600,
	}
}

// ---------------------------------------------------------------------------
// Schema.

// A rule's agents may name "<supervisor>/*" with a configured supervisor.
func TestSwarmPatternCompiles(t *testing.T) {
	src := `
group "ops" {
  members = ["gracie"]
}
rule "lab-pods" {
  agents = ["architect/*"]
  k8s {
    cluster    = "prod"
    namespaces = ["aja-lab"]
    resources  = ["pods"]
    verbs      = ["get", "list"]
  }
  max_ttl   = "15m"
  approvers = ["ops"]
}
`
	p, errs := compileWith(t, src, swarmCeilings())
	if len(errs) != 0 {
		t.Fatalf("expected no errors, got: %v", errs)
	}
	if len(p.Rules) != 1 || len(p.Rules[0].Agents) != 1 || p.Rules[0].Agents[0] != "architect/*" {
		t.Fatalf("expected rule with agents [architect/*], got %+v", p.Rules)
	}
}

// Compile errors for patterns: an unconfigured supervisor is unknown_agent,
// any other form with a "/" is bad_name, and group.agents may not contain
// patterns (workers never approve).
func TestSwarmPatternCompileErrors(t *testing.T) {
	rule := func(agent string) string {
		return `
group "ops" {
  members = ["gracie"]
}
rule "r" {
  agents = ["` + agent + `"]
  ssh {
    hosts  = ["web*"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
}
`
	}
	tests := []struct{ name, src, code string }{
		{"unknown supervisor", rule("ghost/*"), "unknown_agent"},
		{"a/b/*", rule("a/b/*"), "bad_name"},
		{"a/b", rule("a/b"), "bad_name"},
		{"group.agents pattern", `
group "reviewers" {
  members = []
  agents  = ["architect/*"]
}
`, "bad_name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, errs := compileWith(t, tt.src, swarmCeilings())
			if !hasCode(errs, tt.code) {
				t.Fatalf("expected %s, got: %v", tt.code, errs)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Format, JSON round-trip and summary.

// The pattern is written as-is and survives a JSON round-trip.
func TestSwarmFormatJSONRoundTrip(t *testing.T) {
	src := `
group "ops" {
  members = ["gracie"]
}
rule "lab-pods" {
  agents = ["architect/*"]
  k8s {
    cluster    = "prod"
    namespaces = ["aja-lab"]
    resources  = ["pods"]
    verbs      = ["get", "list"]
  }
  max_ttl   = "15m"
  approvers = ["ops"]
}
`
	p, errs := compileWith(t, src, swarmCeilings())
	if len(errs) != 0 {
		t.Fatalf("expected no errors, got: %v", errs)
	}
	got := Format(p)
	if want := `group "ops" {
  members = ["gracie"]
}


rule "lab-pods" {
  agents    = ["architect/*"]
  k8s {
    cluster    = "prod"
    namespaces = ["aja-lab"]
    resources  = ["pods"]
    verbs      = ["get", "list"]
  }
  max_ttl   = "15m"
  approvers = ["ops"]
}
`; string(got) != want {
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
	if len(p2.Rules[0].Agents) != 1 || p2.Rules[0].Agents[0] != "architect/*" {
		t.Fatalf("pattern lost in JSON round-trip: %v", p2.Rules[0].Agents)
	}
	if got2 := Format(&p2); string(got2) != string(got) {
		t.Errorf("JSON round-trip changed the format:\nfirst:\n%s\nsecond:\n%s", got, got2)
	}
}

// The summary says "workers of architect" for "architect/*".
func TestSwarmSummaryWorkersOf(t *testing.T) {
	p := &Policy{
		Groups:   []Group{{Name: "ops", Members: []string{"gracie"}}},
		Settings: &Settings{PolicyApprovers: []string{"ops"}, PolicyApprovals: 1},
		Rules: []Rule{
			{
				Name:          "lab-pods",
				Decision:      "approve",
				Agents:        []string{"architect/*"},
				K8s:           &K8sPolicy{Cluster: "prod", Namespaces: []string{"aja-lab"}, Resources: []string{"pods"}, Verbs: []string{"get", "list"}},
				MaxTTLSeconds: 900,
				Approvers:     []string{"ops"},
				Approvals:     1,
			},
			{
				Name:     "no-delete",
				Decision: "deny",
				Agents:   []string{"architect/*"},
				K8s:      &K8sPolicy{Cluster: "prod", Namespaces: []string{"aja-lab"}, Resources: []string{"pods"}, Verbs: []string{"delete"}},
			},
		},
	}
	lines := Summary(p)
	want0 := "workers of architect may request Kubernetes access on prod in aja-lab on pods with verbs get and list, for up to 15 min. Needs 1 approval from ops."
	if lines[2] != want0 {
		t.Errorf("approve rule summary:\ngot:  %s\nwant: %s", lines[2], want0)
	}
	want1 := "Never allowed: Kubernetes on prod in aja-lab on pods with verbs delete, for agents workers of architect."
	if lines[3] != want1 {
		t.Errorf("deny rule summary:\ngot:  %s\nwant: %s", lines[3], want1)
	}
}

// ---------------------------------------------------------------------------
// Evaluate.

func swarmPolicy(rules ...Rule) *Policy {
	return &Policy{
		Groups:   []Group{{Name: "ops", Members: []string{"gracie"}}},
		Settings: &Settings{PolicyApprovers: []string{"ops"}, PolicyApprovals: 1},
		Rules:    rules,
	}
}

var swarmReq = Request{
	Agent:      "architect/w1",
	Kind:       "ssh",
	Host:       "web1",
	Login:      "deploy",
	Command:    "ls",
	HasCommand: true,
	TTLSeconds: 600,
}

// A worker matches its supervisor's "<sup>/*" approve rule.
func TestSwarmWorkerMatchesSupervisorPattern(t *testing.T) {
	p := swarmPolicy(Rule{
		Name:          "lab",
		Decision:      "approve",
		Agents:        []string{"architect/*"},
		SSH:           &SSHPolicy{Hosts: []string{"web*"}, Logins: []string{"deploy"}},
		MaxTTLSeconds: 3600,
		Approvers:     []string{"ops"},
		Approvals:     1,
	})
	res, err := Evaluate(p, swarmReq)
	if err != nil {
		t.Fatalf("expected the pattern approve rule to match, got: %v", err)
	}
	if res.Decision != "approve" || len(res.Requirements) != 1 || res.Requirements[0].Rule != "lab" {
		t.Fatalf("expected requirement 'lab', got %+v", res)
	}
}

// A worker does not match an allow rule with "*".
func TestSwarmWorkerDoesNotMatchStarAllow(t *testing.T) {
	p := swarmPolicy(
		Rule{
			Name:          "allow-all",
			Decision:      "allow",
			Agents:        []string{"*"},
			SSH:           &SSHPolicy{Hosts: []string{"web*"}, Logins: []string{"deploy"}, Commands: []string{"ls"}},
			MaxTTLSeconds: 900,
		},
		Rule{
			Name:          "lab",
			Decision:      "approve",
			Agents:        []string{"architect/*"},
			SSH:           &SSHPolicy{Hosts: []string{"web*"}, Logins: []string{"deploy"}},
			MaxTTLSeconds: 3600,
			Approvers:     []string{"ops"},
			Approvals:     1,
		},
	)
	res, err := Evaluate(p, swarmReq)
	if err != nil {
		t.Fatalf("expected the pattern approve rule to match, got: %v", err)
	}
	if res.Decision != "approve" {
		t.Fatalf("expected an approval requirement (the * allow rule must not pre-approve workers), got %+v", res)
	}
}

// A deny rule with "*" covers workers too.
func TestSwarmWorkerDeniedByStarDeny(t *testing.T) {
	p := swarmPolicy(
		Rule{
			Name:          "lab",
			Decision:      "approve",
			Agents:        []string{"architect/*"},
			SSH:           &SSHPolicy{Hosts: []string{"web*"}, Logins: []string{"deploy"}},
			MaxTTLSeconds: 3600,
			Approvers:     []string{"ops"},
			Approvals:     1,
		},
		Rule{
			Name:     "no-shell",
			Decision: "deny",
			Agents:   []string{"*"},
			SSH:      &SSHPolicy{Logins: []string{"deploy"}},
		},
	)
	_, err := Evaluate(p, swarmReq)
	if err == nil {
		t.Fatal("expected the * deny rule to cover the worker")
	}
	de, ok := err.(*EvaluationError)
	if !ok || de.Code != ErrDenied {
		t.Fatalf("expected denied_by_policy, got: %v", err)
	}
	if de.Rule != "no-shell" {
		t.Errorf("expected deny rule 'no-shell', got %q", de.Rule)
	}
}

// A worker does not match a "*" approve rule, nor another supervisor's
// "<sup>/*" rule.
func TestSwarmWorkerDoesNotMatchApprove(t *testing.T) {
	for _, tt := range []struct{ name, pattern, agent string }{
		{"star approve", "*", "architect/w1"},
		{"other supervisor", "architect/*", "other/w1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := swarmPolicy(Rule{
				Name:          "lab",
				Decision:      "approve",
				Agents:        []string{tt.pattern},
				SSH:           &SSHPolicy{Hosts: []string{"web*"}, Logins: []string{"deploy"}},
				MaxTTLSeconds: 3600,
				Approvers:     []string{"ops"},
				Approvals:     1,
			})
			req := swarmReq
			req.Agent = tt.agent
			_, err := Evaluate(p, req)
			if err == nil || err.(*EvaluationError).Code != ErrNoMatch {
				t.Fatalf("expected no_matching_rule for %s, got: %v", tt.agent, err)
			}
		})
	}
}
