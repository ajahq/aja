package policy

import (
	"testing"
)

func TestEvalSSHApprove(t *testing.T) {
	p := &Policy{
		Groups: []Group{
			{Name: "ops", Members: []string{"alice", "bob"}},
		},
		Settings: &Settings{PolicyApprovers: []string{"ops"}, PolicyApprovals: 1},
		Rules: []Rule{
			{
				Name:          "web",
				Decision:      "approve",
				Agents:        []string{"assistant"},
				SSH:           &SSHPolicy{Hosts: []string{"web*"}, Logins: []string{"deploy"}, Commands: []string{"sudo systemctl restart *"}},
				MaxTTLSeconds: 1800,
				Approvers:     []string{"ops"},
				Approvals:     1,
			},
		},
	}
	req := Request{
		Agent:      "assistant",
		Kind:       "ssh",
		Host:       "web1",
		Login:      "deploy",
		Command:    "sudo systemctl restart nginx",
		HasCommand: true,
		TTLSeconds: 600,
	}
	res, err := Evaluate(p, req)
	if err != nil {
		t.Fatal("unexpected error:", err)
	}
	if len(res.Requirements) != 1 {
		t.Fatalf("expected 1 requirement, got %d", len(res.Requirements))
	}
	if res.Requirements[0].Rule != "web" {
		t.Errorf("expected rule 'web', got %q", res.Requirements[0].Rule)
	}
}

func TestEvalSSHDenyOverrides(t *testing.T) {
	p := &Policy{
		Groups: []Group{
			{Name: "ops", Members: []string{"alice"}},
		},
		Settings: &Settings{PolicyApprovers: []string{"ops"}, PolicyApprovals: 1},
		Rules: []Rule{
			{
				Name:          "web",
				Decision:      "approve",
				Agents:        []string{"assistant"},
				SSH:           &SSHPolicy{Hosts: []string{"web*"}, Logins: []string{"deploy"}, Commands: []string{"sudo systemctl restart *"}},
				MaxTTLSeconds: 1800,
				Approvers:     []string{"ops"},
				Approvals:     1,
			},
			{
				Name:     "no-root",
				Decision: "deny",
				Agents:   []string{"*"},
				SSH:      &SSHPolicy{Logins: []string{"root"}},
			},
		},
	}
	req := Request{
		Agent:      "assistant",
		Kind:       "ssh",
		Host:       "web1",
		Login:      "root",
		HasCommand: true,
		Command:    "ls",
		TTLSeconds: 600,
	}
	_, err := Evaluate(p, req)
	if err == nil {
		t.Fatal("expected error for deny")
	}
	de, ok := err.(*EvaluationError)
	if !ok {
		t.Fatalf("expected *EvaluationError, got %T", err)
	}
	if de.Code != ErrDenied {
		t.Errorf("expected code %q, got %q", ErrDenied, de.Code)
	}
	if de.Rule != "no-root" {
		t.Errorf("expected deny rule 'no-root', got %q", de.Rule)
	}
}

// sshApprove builds an approve rule over web* hosts and the deploy login.
func sshApprove(name string, agents []string, fullShell bool, maxTTL int) Rule {
	return Rule{
		Name:          name,
		Decision:      "approve",
		Agents:        agents,
		SSH:           &SSHPolicy{Hosts: []string{"web*"}, Logins: []string{"deploy"}, FullShell: fullShell},
		MaxTTLSeconds: maxTTL,
		Approvers:     []string{"ops"},
		Approvals:     1,
	}
}

func TestEvalSSHRequests(t *testing.T) {
	asst := []string{"assistant"}
	wild := sshApprove("all", []string{"*"}, true, 3600)
	wild.SSH.Hosts, wild.SSH.Logins = []string{"*"}, []string{"*"}
	noAgents := wild
	noAgents.Name, noAgents.Agents = "r", nil
	tests := []struct {
		name     string
		rules    []Rule
		agent    string
		host     string
		ttl      int
		wantErr  bool
		wantCode string // checked when set
	}{
		{"agent does not match", []Rule{sshApprove("web", asst, false, 1800)}, "worker", "web1", 600, true, ErrNoMatch},
		{"ttl over max_ttl", []Rule{sshApprove("web", asst, false, 600)}, "assistant", "web1", 1200, true, ""},
		// The smallest max_ttl of the matching rules is the ceiling.
		{"smallest max_ttl exceeded", []Rule{sshApprove("r1", asst, true, 3600), sshApprove("r2", asst, true, 600)}, "assistant", "web1", 1200, true, ""},
		{"smallest max_ttl ok", []Rule{sshApprove("r1", asst, true, 3600), sshApprove("r2", asst, true, 600)}, "assistant", "web1", 600, false, ""},
		// No command: only a full_shell rule matches.
		{"full_shell matches", []Rule{sshApprove("shell", asst, true, 3600)}, "assistant", "web1", 600, false, ""},
		{"no full_shell no match", []Rule{sshApprove("shell", asst, false, 3600)}, "assistant", "web1", 600, true, ""},
		{"agent wildcard", []Rule{wild}, "anyone", "anything", 600, false, ""},
		{"empty agents match no agent", []Rule{noAgents}, "assistant", "web1", 600, true, ErrNoMatch},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Evaluate(swarmPolicy(tt.rules...), Request{
				Agent: tt.agent, Kind: "ssh", Host: tt.host, Login: "deploy", TTLSeconds: tt.ttl,
			})
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantCode != "" {
				if ne, ok := err.(*EvaluationError); !ok || ne.Code != tt.wantCode {
					t.Fatalf("expected code %q, got %v", tt.wantCode, err)
				}
			}
		})
	}
}

func TestEvalK8sApprove(t *testing.T) {
	p := &Policy{
		Groups:   []Group{{Name: "ops", Members: []string{"alice"}}},
		Settings: &Settings{PolicyApprovers: []string{"ops"}, PolicyApprovals: 1},
		Rules: []Rule{
			{
				Name:          "lab",
				Decision:      "approve",
				Agents:        []string{"assistant"},
				K8s:           &K8sPolicy{Cluster: "prod", Namespaces: []string{"aja-lab"}, Resources: []string{"pods"}, Verbs: []string{"get", "list", "delete"}},
				MaxTTLSeconds: 900,
				Approvers:     []string{"ops"},
				Approvals:     1,
			},
		},
	}
	req := Request{
		Agent:      "assistant",
		Kind:       "k8s",
		Cluster:    "prod",
		Namespace:  "aja-lab",
		Rules:      []K8sRule{{Resource: "pods", Verbs: []string{"get", "list"}}},
		TTLSeconds: 600,
	}
	res, err := Evaluate(p, req)
	if err != nil {
		t.Fatal("unexpected error:", err)
	}
	if len(res.Requirements) != 1 {
		t.Fatalf("expected 1 requirement, got %d", len(res.Requirements))
	}
}

func TestEvalK8sEveryRequestedRule(t *testing.T) {
	p := &Policy{
		Groups:   []Group{{Name: "ops", Members: []string{"alice"}}},
		Settings: &Settings{PolicyApprovers: []string{"ops"}, PolicyApprovals: 1},
		Rules: []Rule{
			{
				Name:          "lab",
				Decision:      "approve",
				Agents:        []string{"assistant"},
				K8s:           &K8sPolicy{Cluster: "prod", Namespaces: []string{"aja-lab"}, Resources: []string{"pods"}, Verbs: []string{"get", "list"}},
				MaxTTLSeconds: 900,
				Approvers:     []string{"ops"},
				Approvals:     1,
			},
		},
	}
	// Request includes "delete" which is not in the rule's verbs.
	req := Request{
		Agent:      "assistant",
		Kind:       "k8s",
		Cluster:    "prod",
		Namespace:  "aja-lab",
		Rules:      []K8sRule{{Resource: "pods", Verbs: []string{"get", "delete"}}},
		TTLSeconds: 600,
	}
	_, err := Evaluate(p, req)
	if err == nil {
		t.Fatal("expected no match (delete not in rule verbs)")
	}
}

func TestEvalK8sDenyOverlap(t *testing.T) {
	p := &Policy{
		Groups:   []Group{{Name: "ops", Members: []string{"alice"}}},
		Settings: &Settings{PolicyApprovers: []string{"ops"}, PolicyApprovals: 1},
		Rules: []Rule{
			{
				Name:          "lab",
				Decision:      "approve",
				Agents:        []string{"assistant"},
				K8s:           &K8sPolicy{Cluster: "prod", Namespaces: []string{"aja-lab"}, Resources: []string{"pods"}, Verbs: []string{"get", "list", "delete"}},
				MaxTTLSeconds: 900,
				Approvers:     []string{"ops"},
				Approvals:     1,
			},
			{
				Name:     "no-delete",
				Decision: "deny",
				Agents:   []string{"*"},
				K8s:      &K8sPolicy{Cluster: "prod", Namespaces: []string{"aja-lab"}, Resources: []string{"pods"}, Verbs: []string{"delete"}},
			},
		},
	}
	req := Request{
		Agent:      "assistant",
		Kind:       "k8s",
		Cluster:    "prod",
		Namespace:  "aja-lab",
		Rules:      []K8sRule{{Resource: "pods", Verbs: []string{"get", "delete"}}},
		TTLSeconds: 600,
	}
	_, err := Evaluate(p, req)
	if err == nil {
		t.Fatal("expected deny error")
	}
	de, ok := err.(*EvaluationError)
	if !ok {
		t.Fatalf("expected *EvaluationError, got %T", err)
	}
	if de.Code != ErrDenied {
		t.Errorf("expected code %q, got %q", ErrDenied, de.Code)
	}
	if de.Rule != "no-delete" {
		t.Errorf("expected deny rule 'no-delete', got %q", de.Rule)
	}
}

func TestEvalK8sNames(t *testing.T) {
	p := &Policy{
		Groups:   []Group{{Name: "ops", Members: []string{"alice"}}},
		Settings: &Settings{PolicyApprovers: []string{"ops"}, PolicyApprovals: 1},
		Rules: []Rule{
			{
				Name:          "lab",
				Decision:      "approve",
				Agents:        []string{"assistant"},
				K8s:           &K8sPolicy{Cluster: "prod", Namespaces: []string{"aja-lab"}, Resources: []string{"pods"}, Verbs: []string{"get"}, Names: []string{"aja-*"}},
				MaxTTLSeconds: 900,
				Approvers:     []string{"ops"},
				Approvals:     1,
			},
		},
	}
	// Name matches the glob.
	req := Request{
		Agent:      "assistant",
		Kind:       "k8s",
		Cluster:    "prod",
		Namespace:  "aja-lab",
		Rules:      []K8sRule{{Resource: "pods", Verbs: []string{"get"}, Names: []string{"aja-pod-1"}}},
		TTLSeconds: 600,
	}
	_, err := Evaluate(p, req)
	if err != nil {
		t.Fatal("expected match, got:", err)
	}

	// Name doesn't match the glob.
	req.Rules = []K8sRule{{Resource: "pods", Verbs: []string{"get"}, Names: []string{"other-pod"}}}
	_, err = Evaluate(p, req)
	if err == nil {
		t.Fatal("expected no match (name doesn't match glob)")
	}
}

func TestEvalDenyBeatsAllow(t *testing.T) {
	p := &Policy{
		Groups:   []Group{{Name: "ops", Members: []string{"alice"}}},
		Settings: &Settings{PolicyApprovers: []string{"ops"}, PolicyApprovals: 1},
		Rules: []Rule{
			{
				Name:          "allow-ssh",
				Decision:      "allow",
				Agents:        []string{"assistant"},
				SSH:           &SSHPolicy{Hosts: []string{"web*"}, Logins: []string{"deploy"}, Commands: []string{"systemctl status *"}},
				MaxTTLSeconds: 900,
			},
			{
				Name:     "deny-ssh",
				Decision: "deny",
				Agents:   []string{"assistant"},
				SSH:      &SSHPolicy{Hosts: []string{"web*"}, Logins: []string{"deploy"}},
			},
		},
	}
	req := Request{
		Agent:      "assistant",
		Kind:       "ssh",
		Host:       "web1",
		Login:      "deploy",
		Command:    "systemctl status nginx",
		HasCommand: true,
		TTLSeconds: 600,
	}
	_, err := Evaluate(p, req)
	if err == nil || err.(*EvaluationError).Code != ErrDenied {
		t.Fatalf("expected denied_by_policy, got: %v", err)
	}
	if err.(*EvaluationError).Rule != "deny-ssh" {
		t.Errorf("expected deny rule 'deny-ssh', got %q", err.(*EvaluationError).Rule)
	}
}

// TestEvalAllowRules: how an allow rule competes with the rules after it.
func TestEvalAllowRules(t *testing.T) {
	statusCmd := []string{"systemctl status *"}
	allow := func(name, agent string) Rule {
		return Rule{Name: name, Decision: "allow", Agents: []string{agent}, MaxTTLSeconds: 900,
			SSH: &SSHPolicy{Hosts: []string{"web*"}, Logins: []string{"deploy"}, Commands: statusCmd}}
	}
	approve := Rule{Name: "approve-ssh", Decision: "approve", Agents: []string{"assistant"}, MaxTTLSeconds: 3600,
		SSH: &SSHPolicy{Hosts: []string{"web*"}, Logins: []string{"deploy"}, Commands: statusCmd}, Approvers: []string{"ops"}, Approvals: 1}
	approveShell := approve
	approveShell.SSH = &SSHPolicy{Hosts: []string{"web*"}, Logins: []string{"deploy"}, FullShell: true}
	for _, tc := range []struct {
		name     string
		rules    []Rule
		ttl      int
		uses     map[string]int
		decision string
		rule     string // the allow rule, or the rule of the one approve requirement
	}{
		{"allow beats approve", []Rule{allow("allow-ssh", "assistant"), approveShell}, 600, nil, "allow", "allow-ssh"},
		// TTL 1800 > allow max_ttl 900: falls through to the approve rule.
		{"ttl above max falls through", []Rule{allow("allow-ssh", "assistant"), approve}, 1800, nil, "approve", "approve-ssh"},
		// Use count 20: the allow rule does not qualify (needs < 20).
		{"usage count falls through", []Rule{allow("allow-ssh", "assistant"), approve}, 600, map[string]int{"allow-ssh": 20}, "approve", "approve-ssh"},
		{"first rule in file order", []Rule{allow("allow-first", "assistant"), allow("allow-second", "assistant")}, 600, nil, "allow", "allow-first"},
		// The allow rule is for agent "worker", not "assistant".
		{"other agent does not apply", []Rule{allow("allow-other", "worker"), approve}, 600, nil, "approve", "approve-ssh"},
		// Rule A has been used 20 times in the last hour, so only rule B qualifies.
		{"used rule falls to the next allow", []Rule{allow("allow-a", "assistant"), allow("allow-b", "assistant")}, 600, map[string]int{"allow-a": 20}, "allow", "allow-b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &Policy{
				Groups:   []Group{{Name: "ops", Members: []string{"alice"}}},
				Settings: &Settings{PolicyApprovers: []string{"ops"}, PolicyApprovals: 1},
				Rules:    tc.rules,
			}
			res, err := Evaluate(p, Request{Agent: "assistant", Kind: "ssh", Host: "web1", Login: "deploy",
				Command: "systemctl status nginx", HasCommand: true, TTLSeconds: tc.ttl, AllowUses: tc.uses})
			if err != nil {
				t.Fatal("unexpected error:", err)
			}
			if res.Decision != tc.decision {
				t.Fatalf("decision %q, want %q", res.Decision, tc.decision)
			}
			got := res.Rule
			if tc.decision == "approve" {
				if len(res.Requirements) != 1 {
					t.Fatalf("requirements %v, want one", res.Requirements)
				}
				got = res.Requirements[0].Rule
			}
			if got != tc.rule {
				t.Errorf("rule %q, want %q", got, tc.rule)
			}
		})
	}
}
