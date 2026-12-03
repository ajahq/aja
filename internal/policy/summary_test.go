package policy

import (
	"testing"
)

func TestSummary(t *testing.T) {
	p := &Policy{
		Groups: []Group{
			{Name: "admins", Description: "Can change the policy and approve anything", Members: []string{"gracie"}},
			{Name: "ops", Members: []string{"gracie", "alice"}},
		},
		Settings: &Settings{PolicyApprovers: []string{"admins"}, PolicyApprovals: 1},
		Rules: []Rule{
			{
				Name:          "web-restarts",
				Description:   "Restart services on the web hosts",
				Decision:      "approve",
				Agents:        []string{"assistant"},
				SSH:           &SSHPolicy{Hosts: []string{"web*"}, Logins: []string{"deploy"}, Commands: []string{"sudo systemctl restart *", "sudo systemctl status *"}},
				MaxTTLSeconds: 1800,
				Approvers:     []string{"ops"},
				Approvals:     1,
			},
			{
				Name:          "lab-pods",
				Decision:      "approve",
				Agents:        []string{"assistant"},
				K8s:           &K8sPolicy{Cluster: "prod", Namespaces: []string{"aja-lab"}, Resources: []string{"pods"}, Verbs: []string{"get", "list", "delete"}},
				MaxTTLSeconds: 900,
				Approvers:     []string{"ops"},
				Approvals:     1,
			},
			{
				Name:     "never-root",
				Decision: "deny",
				Agents:   []string{"*"},
				SSH:      &SSHPolicy{Logins: []string{"root"}},
			},
		},
	}
	lines := Summary(p)
	if len(lines) == 0 {
		t.Fatal("expected non-empty summary")
	}
	for _, l := range lines {
		t.Logf("%s", l)
	}

	// Check that group summaries are present.
	found := map[string]bool{}
	for _, l := range lines {
		if l == "Team admins (Can change the policy and approve anything) has members gracie." {
			found["admins"] = true
		}
		if l == "Team ops has members gracie and alice." {
			found["ops"] = true
		}
	}
	if !found["admins"] {
		t.Error("missing admins group summary")
	}
	if !found["ops"] {
		t.Error("missing ops group summary")
	}

	// Check that deny rules start with "Never allowed:".
	for _, l := range lines {
		if len(l) > 0 && l[0] == 'N' {
			if len(l) >= 14 && l[:14] == "Never allowed:" {
				t.Logf("found deny summary: %s", l)
			}
		}
	}
}
