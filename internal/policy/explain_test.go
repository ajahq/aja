package policy

import (
	"testing"
)

// The rule matching that words an agent-facing refusal lives in the
// policy package, so that the words and the decision never disagree.
//
// ExplainSSH is built on the matchers Evaluate uses: for the same inputs,
// the explanation and the decision agree on whether a rule matches.

// explainPolicy is a policy with one rule of each kind: an approve rule
// with commands, an approve rule with a full shell (covering a supervisor's
// workers), an allow rule and a deny rule.
func explainPolicy() *Policy {
	return &Policy{
		Groups:   []Group{{Name: "ops", Members: []string{"alice"}}},
		Settings: &Settings{PolicyApprovers: []string{"ops"}, PolicyApprovals: 1},
		Rules: []Rule{
			{
				Name:          "web-commands",
				Decision:      "approve",
				Agents:        []string{"assistant"},
				SSH:           &SSHPolicy{Hosts: []string{"web*"}, Logins: []string{"deploy"}, Commands: []string{"sudo systemctl restart *"}},
				MaxTTLSeconds: 1800,
				Approvers:     []string{"ops"},
				Approvals:     1,
			},
			{
				Name:          "db-shell",
				Decision:      "approve",
				Agents:        []string{"assistant", "lead/*"},
				SSH:           &SSHPolicy{Hosts: []string{"db1"}, Logins: []string{"deploy"}, FullShell: true},
				MaxTTLSeconds: 900,
				Approvers:     []string{"ops"},
				Approvals:     1,
			},
			{
				Name:          "preapproved",
				Decision:      "allow",
				Agents:        []string{"assistant"},
				SSH:           &SSHPolicy{Hosts: []string{"web1"}, Logins: []string{"deploy"}, Commands: []string{"uptime"}},
				MaxTTLSeconds: 600,
			},
			{
				Name:     "no-root",
				Decision: "deny",
				Agents:   []string{"*"},
				SSH:      &SSHPolicy{Logins: []string{"root"}},
			},
		},
	}
}

// TestExplainSSHMatchesEvaluate: for the same inputs, ExplainSSH and
// Evaluate agree on whether a rule matches the request.
func TestExplainSSHMatchesEvaluate(t *testing.T) {
	p := explainPolicy()
	cases := []struct {
		name string
		req  Request
		// wantCode is the error code Evaluate returns ("" when it
		// accepts the request).
		wantCode string
		// wantMatched is what the explanation reports.
		wantMatched bool
		wantDenied  bool
		// wantNeedsCommand is what the explanation reports.
		wantNeedsCommand bool
		wantMaxTTL       int
	}{
		{
			name: "an approve rule with a command",
			req: Request{
				Agent: "assistant", Kind: "ssh",
				Host: "web1", Login: "deploy",
				Command: "sudo systemctl restart nginx", HasCommand: true,
				TTLSeconds: 600,
			},
			wantMatched: true,
			wantMaxTTL:  1800,
		},
		{
			name: "no command and no rule that allows a full shell",
			req: Request{
				Agent: "assistant", Kind: "ssh",
				Host: "web1", Login: "deploy",
				TTLSeconds: 600,
			},
			wantCode:         ErrNoMatch,
			wantNeedsCommand: true,
		},
		{
			name: "no command and a rule that allows a full shell",
			req: Request{
				Agent: "assistant", Kind: "ssh",
				Host: "db1", Login: "deploy",
				TTLSeconds: 600,
			},
			wantMatched: true,
			wantMaxTTL:  900,
		},
		{
			name: "a supervisor's worker",
			req: Request{
				Agent: "lead/one", Kind: "ssh",
				Host: "db1", Login: "deploy",
				TTLSeconds: 600,
			},
			wantMatched: true,
			wantMaxTTL:  900,
		},
		{
			name: "a worker that no rule covers",
			req: Request{
				Agent: "other/one", Kind: "ssh",
				Host: "db1", Login: "deploy",
				TTLSeconds: 600,
			},
			wantCode: ErrNoMatch,
		},
		{
			name: "a deny rule",
			req: Request{
				Agent: "assistant", Kind: "ssh",
				Host: "web1", Login: "root",
				Command: "ls", HasCommand: true,
				TTLSeconds: 600,
			},
			wantCode:   ErrDenied,
			wantDenied: true,
		},
		{
			name: "a worker and a deny rule that covers every agent",
			req: Request{
				Agent: "worker/one", Kind: "ssh",
				Host: "web1", Login: "root",
				Command: "ls", HasCommand: true,
				TTLSeconds: 600,
			},
			wantCode:   ErrDenied,
			wantDenied: true,
		},
		{
			name: "an allow rule within its max_ttl",
			req: Request{
				Agent: "assistant", Kind: "ssh",
				Host: "web1", Login: "deploy",
				Command: "uptime", HasCommand: true,
				TTLSeconds: 300,
			},
			wantMatched: true,
		},
		{
			name: "an allow rule beyond its max_ttl and no approve rule",
			req: Request{
				Agent: "assistant", Kind: "ssh",
				Host: "web1", Login: "deploy",
				Command: "uptime", HasCommand: true,
				TTLSeconds: 900,
			},
			wantCode: ErrNoMatch,
		},
		{
			name: "a duration beyond the ceiling of the matching rules",
			req: Request{
				Agent: "assistant", Kind: "ssh",
				Host: "web1", Login: "deploy",
				Command: "sudo systemctl restart nginx", HasCommand: true,
				TTLSeconds: 3600,
			},
			wantCode:    ErrBadTTL,
			wantMatched: true,
			wantMaxTTL:  1800,
		},
		{
			name: "another agent",
			req: Request{
				Agent: "stranger", Kind: "ssh",
				Host: "web1", Login: "deploy",
				Command: "sudo systemctl restart nginx", HasCommand: true,
				TTLSeconds: 600,
			},
			wantCode: ErrNoMatch,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Evaluate(p, tc.req)
			code := ""
			if err != nil {
				ee, ok := err.(*EvaluationError)
				if !ok {
					t.Fatalf("Evaluate error = %T, want *EvaluationError", err)
				}
				code = ee.Code
			}
			if code != tc.wantCode {
				t.Fatalf("Evaluate code = %q, want %q", code, tc.wantCode)
			}
			ex := ExplainSSH(p, tc.req)
			if ex.Matched != tc.wantMatched {
				t.Errorf("Matched = %v, want %v", ex.Matched, tc.wantMatched)
			}
			if ex.Denied != tc.wantDenied {
				t.Errorf("Denied = %v, want %v", ex.Denied, tc.wantDenied)
			}
			if ex.NeedsCommand != tc.wantNeedsCommand {
				t.Errorf("NeedsCommand = %v, want %v", ex.NeedsCommand, tc.wantNeedsCommand)
			}
			if ex.MaxTTLSeconds != tc.wantMaxTTL {
				t.Errorf("MaxTTLSeconds = %d, want %d", ex.MaxTTLSeconds, tc.wantMaxTTL)
			}
			// The explanation and the decision agree: the request is
			// matched by a rule exactly when Evaluate does not report
			// no_matching_rule.
			matched := !ex.Denied && ex.Matched
			switch code {
			case ErrNoMatch:
				if matched {
					t.Errorf("Evaluate says no rule matches, the explanation says one does")
				}
			case ErrDenied:
				if !ex.Denied {
					t.Errorf("Evaluate says a deny rule matches, the explanation does not")
				}
			case ErrBadTTL:
				if !matched {
					t.Errorf("Evaluate says a rule matches, the explanation does not")
				}
			default:
				if !matched {
					t.Errorf("Evaluate accepts the request, the explanation says no rule matches")
				}
			}
		})
	}
}

// TestExplainSSHMaxTTLIsSmallest: the duration ceiling of a request is the
// smallest max_ttl of the approve rules that cover it.
func TestExplainSSHMaxTTLIsSmallest(t *testing.T) {
	p := explainPolicy()
	// A second approve rule covers the same request with a longer
	// duration.
	p.Rules = append(p.Rules, Rule{
		Name:          "web-long",
		Decision:      "approve",
		Agents:        []string{"assistant"},
		SSH:           &SSHPolicy{Hosts: []string{"web*"}, Logins: []string{"deploy"}, FullShell: true},
		MaxTTLSeconds: 3600,
		Approvers:     []string{"ops"},
		Approvals:     1,
	})
	req := Request{
		Agent: "assistant", Kind: "ssh",
		Host: "web1", Login: "deploy",
		Command: "sudo systemctl restart nginx", HasCommand: true,
		TTLSeconds: 600,
	}
	ex := ExplainSSH(p, req)
	if ex.MaxTTLSeconds != 1800 {
		t.Errorf("MaxTTLSeconds = %d, want 1800 (the smallest max_ttl)", ex.MaxTTLSeconds)
	}
	// Evaluate uses the same ceiling: a duration beyond it is refused.
	req.TTLSeconds = 3600
	_, err := Evaluate(p, req)
	ee, ok := err.(*EvaluationError)
	if !ok || ee.Code != ErrBadTTL {
		t.Fatalf("Evaluate error = %v, want bad_ttl", err)
	}
}

// TestExplainSSHNeedsCommand: a request without a command that a rule would
// cover with a command says it needs a command.
func TestExplainSSHNeedsCommand(t *testing.T) {
	p := explainPolicy()
	req := Request{
		Agent: "assistant", Kind: "ssh",
		Host: "web1", Login: "deploy",
		TTLSeconds: 600,
	}
	ex := ExplainSSH(p, req)
	if !ex.NeedsCommand {
		t.Fatal("NeedsCommand = false, want true")
	}
	if ex.Matched {
		t.Error("Matched = true, want false (no rule covers the request)")
	}
	// The request with a command the rule allows is covered.
	req.Command = "sudo systemctl restart nginx"
	req.HasCommand = true
	ex = ExplainSSH(p, req)
	if !ex.Matched {
		t.Error("Matched = false, want true")
	}
	if ex.NeedsCommand {
		t.Error("NeedsCommand = true, want false (the request carries a command)")
	}
}

// TestCommandProbeMatches: the probe command of a command glob matches the
// glob, so a rule with command patterns can be probed with it.
func TestCommandProbeMatches(t *testing.T) {
	for _, glob := range []string{"ls", "uptime", "sudo systemctl restart *", "*", "a*b", "git *"} {
		probe := commandProbe(glob)
		if probe == "" {
			t.Fatalf("commandProbe(%q) is empty", glob)
		}
		if !MatchCommand(glob, probe) {
			t.Errorf("MatchCommand(%q, %q) = false, want true", glob, probe)
		}
	}
	if got := commandProbe(""); got != "" {
		t.Errorf("commandProbe(\"\") = %q, want the empty probe", got)
	}
}

// TestExplainSSHNilPolicy: an empty policy explains nothing.
func TestExplainSSHNilPolicy(t *testing.T) {
	ex := ExplainSSH(nil, Request{Agent: "assistant", Kind: "ssh", Host: "web1", Login: "deploy"})
	if ex.Matched || ex.Denied || ex.NeedsCommand || ex.MaxTTLSeconds != 0 {
		t.Errorf("explanation = %+v, want the empty explanation", ex)
	}
}
