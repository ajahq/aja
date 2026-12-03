package server

import (
	"encoding/json"
	"github.com/ajahq/aja/internal/config"
	"strings"
	"testing"
)

func TestInstTag(t *testing.T) {
	for in, want := range map[string]string{
		"":                           "",
		"config":                     "legacy",
		"enrolled:enr_abcdef3f9k":    "3f9k",
		"config:0123456789abcdef":    "cdef",
		"charter:chr_1":              "chr_1"[1:],
		"enrolled:ab":                "ab",
		"enrolled:":                  "",
		"nonsense":                   "",
		"config:fc331dcb96d0d616xyz": "6xyz",
	} {
		if got := instTag(in); got != want {
			t.Errorf("instTag(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestInstMatchesLegacyConfig(t *testing.T) {
	for _, c := range []struct {
		cur, rec string
		want     bool
	}{
		{"config:aaaa", "config:aaaa", true},
		{"config:aaaa", "config", true}, // a record from before 0.3.12
		{"config:aaaa", "config:bbbb", false},
		{"enrolled:e1", "config", false},
		{"enrolled:e1", "enrolled:e1", true},
		{"enrolled:e1", "enrolled:e2", false},
		{"config:aaaa", "", false},
	} {
		if got := instMatches(c.cur, c.rec); got != c.want {
			t.Errorf("instMatches(%q, %q) = %v, want %v", c.cur, c.rec, got, c.want)
		}
	}
}

func TestConfigAgentInstIsADomainSeparatedFingerprint(t *testing.T) {
	h := strings.Repeat("ab", 32)
	got := configAgentInst(h)
	if len(got) != len("config:")+16 || !strings.HasPrefix(got, "config:") {
		t.Fatalf("configAgentInst = %q", got)
	}
	if strings.Contains(got, h[:16]) {
		t.Errorf("the incarnation shows the start of the token hash: %q", got)
	}
	if configAgentInst(h) != got || configAgentInst(strings.Repeat("cd", 32)) == got {
		t.Error("the fingerprint is not stable per credential")
	}
}

func TestSanitizeClient(t *testing.T) {
	long := strings.Repeat("a", 200)
	for in, want := range map[string]string{
		"":                         "",
		"aja/0.3.12 (linux/amd64)": "aja/0.3.12 (linux/amd64)",
		"a\x00b\x1b[31m\r\nc\x7f":  "ab[31mc",
		"café":                     "caf",
		"  padded  ":               "padded",
		long:                       long[:80],
	} {
		if got := sanitizeClient(in); got != want {
			t.Errorf("sanitizeClient(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestWebhookFormatsCarryTheIncarnation: the JSON and Loki bodies hold
// agent_inst, and the Slack line shows the short tag next to the agent.
func TestWebhookFormatsCarryTheIncarnation(t *testing.T) {
	ev := AuditEvent{Event: "requested", ID: "r1", Agent: "assistant", AgentInst: "enrolled:enr_3f9k", Kind: "ssh", Host: "web1", Login: "deploy"}
	b, err := json.Marshal(ev)
	if err != nil || !strings.Contains(string(b), `"agent_inst":"enrolled:enr_3f9k"`) {
		t.Fatalf("the JSON event lacks agent_inst: %s %v", b, err)
	}
	if got := slackSummary(ev); !strings.Contains(got, "assistant · 3f9k —") {
		t.Errorf("slack request line = %q", got)
	}
	other := AuditEvent{Event: "agent_suspended", Agent: "assistant", AgentInst: "config:0123456789abcdef"}
	if got := slackSummary(other); !strings.Contains(got, "agent assistant · cdef") {
		t.Errorf("slack event line = %q", got)
	}
	bare := AuditEvent{Event: "agent_suspended", Agent: "assistant"}
	if got := slackSummary(bare); strings.Contains(got, "·") {
		t.Errorf("an event with no incarnation shows a tag: %q", got)
	}
}

// TestApproverAgentHooksGetNoSourceInfo: the IP, peer and client of an agent
// call go to the hooks an admin set for people (json, loki), never to a hook
// for approver agents.
func TestApproverAgentHooksGetNoSourceInfo(t *testing.T) {
	ev := AuditEvent{Event: "requested", Agent: "assistant", AgentInst: "enrolled:enr_3f9k", Kind: "ssh",
		IP: strPtr("203.0.113.77"), Peer: strPtr("10.42.1.0"), Client: "aja/1 (linux/amd64)"}
	d := &dispatcher{}
	for _, format := range []string{"json", "loki"} {
		plain := &webhookDelivery{hook: config.Webhook{Name: "p", Format: format}}
		b, err := d.bodyFor(plain, ev)
		if err != nil || !strings.Contains(string(b), "203.0.113.77") || !strings.Contains(string(b), "10.42.1.0") || !strings.Contains(string(b), "aja/1") {
			t.Errorf("%s hook for admins lacks the source info: %s %v", format, b, err)
		}
		agents := &webhookDelivery{hook: config.Webhook{Name: "a", Format: format, ApproverAgents: []string{"reviewer"}}}
		b, err = d.bodyFor(agents, ev)
		if err != nil {
			t.Fatal(err)
		}
		for _, leak := range []string{"203.0.113.77", "10.42.1.0", "aja/1"} {
			if strings.Contains(string(b), leak) {
				t.Errorf("%s hook for approver agents leaks %s: %s", format, leak, b)
			}
		}
		if !strings.Contains(string(b), "enrolled:enr_3f9k") {
			t.Errorf("%s hook for approver agents lost the incarnation: %s", format, b)
		}
	}
}
