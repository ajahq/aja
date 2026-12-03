package mcp_test

import (
	"context"
	"strings"
	"testing"

	"github.com/ajahq/aja/internal/client"
)

// rulesCli is a client that can also read the agent's rules.
type rulesCli struct {
	fakeWaitCli
	rules *client.Rules
	err   error
}

func (r *rulesCli) AgentRules(ctx context.Context) (*client.Rules, error) { return r.rules, r.err }

// aja_my_rules is offered when the client can read the rules, and shows them
// in words.
func TestMCPMyRules(t *testing.T) {
	cli := &rulesCli{rules: &client.Rules{PolicyVersion: 3, Rules: []client.RuleView{
		{Name: "web", Decision: "approve", Kind: "ssh", SSH: &client.SSHView{Hosts: []string{"web1"}, Logins: []string{"deploy"}}, MaxTTLSeconds: 900, MinTTLSeconds: 60, Approvals: 1},
	}}}
	s := newMCPSession(t, cli, nil)
	text := s.callToolText("aja_my_rules", map[string]any{})
	for _, want := range []string{"policy version 3", "web: a person approves, ssh", "hosts: web1", "1m to 15m"} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
}

// A client that cannot read rules does not get the tool.
func TestMCPMyRulesNotOfferedWithoutSupport(t *testing.T) {
	if newMCPSession(t, &fakeWaitCli{}, nil).offers("aja_my_rules") {
		t.Error("aja_my_rules offered without support")
	}
}
