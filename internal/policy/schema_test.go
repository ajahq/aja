package policy

import (
	"strings"
	"testing"
)

func testCeilings() Ceilings {
	return Ceilings{
		Agents: []string{"assistant", "worker"},
		Hosts: []HostCeiling{
			{Name: "web1", Logins: []string{"deploy", "readonly"}},
			{Name: "db1", Logins: []string{"admin"}},
		},
		Clusters: []ClusterCeiling{
			{Name: "prod", Namespaces: []NSCeiling{
				{Name: "aja-lab", Resources: map[string][]string{
					"pods":             {"get", "list", "delete", "watch", "patch"},
					"pods/log":         {"get"},
					"deployments.apps": {"get", "list", "patch"},
				}},
				{Name: "kube-system", Resources: map[string][]string{
					"pods": {"get", "list"},
				}},
			}},
		},
		MaxTTL:    3600,
		K8sMaxTTL: 7200,
	}
}

func mustParse(t *testing.T, src string) *File {
	t.Helper()
	f, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}
	return f
}

func TestSchemaValid(t *testing.T) {
	src := `
group "admins" {
  members = ["gracie"]
}
group "ops" {
  members = ["gracie", "alice"]
}
settings {
  policy_approvers = ["admins"]
}
rule "web" {
  agents = ["assistant"]
  ssh {
    hosts = ["web*"]
    logins = ["deploy"]
  }
  max_ttl = "30m"
  approvers = ["ops"]
}
`
	f := mustParse(t, src)
	p, errs := Compile(f, testCeilings())
	if len(errs) != 0 {
		t.Fatalf("expected no errors, got: %v", errs)
	}
	if p == nil {
		t.Fatal("expected non-nil policy")
	}
	if len(p.Groups) != 2 {
		t.Errorf("expected 2 groups, got %d", len(p.Groups))
	}
	if len(p.Rules) != 1 {
		t.Errorf("expected 1 rule, got %d", len(p.Rules))
	}
}

func TestSchemaGroupAfterRule(t *testing.T) {
	src := `
rule "r" {
  ssh {
    hosts = ["web*"]
    logins = ["deploy"]
  }
  max_ttl = "1h"
  approvers = ["late"]
}
group "late" {
  members = ["alice"]
}
settings {
  policy_approvers = ["late"]
}
`
	f := mustParse(t, src)
	p, errs := Compile(f, testCeilings())
	if len(errs) != 0 {
		t.Fatalf("expected no errors, got: %v", errs)
	}
	if len(p.Groups) != 1 || len(p.Rules) != 1 {
		t.Fatalf("expected 1 group and 1 rule, got %d groups, %d rules", len(p.Groups), len(p.Rules))
	}
}

func TestSchemaDuplicateName(t *testing.T) {
	src := `
group "a" {
  members = ["x"]
}
group "a" {
  members = ["y"]
}
`
	f := mustParse(t, src)
	_, errs := Compile(f, testCeilings())
	if !hasCode(errs, "duplicate_name") {
		t.Errorf("expected duplicate_name error, got: %v", errs)
	}
}

// Each source must fail Compile with the given error code (and, when set,
// a message mentioning msg).
func TestSchemaErrors(t *testing.T) {
	tests := []struct {
		name, src, code, msg string
	}{
		{"UnknownAgent", `
group "ops" {
  members = ["a"]
}
rule "r" {
  agents = ["unknown"]
  ssh {
    hosts = ["web*"]
    logins = ["deploy"]
  }
  max_ttl = "1h"
  approvers = ["ops"]
}
`, "unknown_agent", ""},
		{"UnknownGroup", `
group "ops" {
  members = ["a"]
}
rule "r" {
  ssh {
    hosts = ["web*"]
    logins = ["deploy"]
  }
  max_ttl = "1h"
  approvers = ["nonexistent"]
}
`, "unknown_group", ""},
		{"MissingSSH", `
group "ops" {
  members = ["a"]
}
rule "r" {
  max_ttl = "1h"
  approvers = ["ops"]
}
`, "missing", ""},
		{"MissingMaxTTL", `
group "ops" {
  members = ["a"]
}
rule "r" {
  ssh {
    hosts = ["web*"]
    logins = ["deploy"]
  }
  approvers = ["ops"]
}
`, "missing", "max_ttl"},
		{"MissingApprovers", `
group "ops" {
  members = ["a"]
}
rule "r" {
  ssh {
    hosts = ["web*"]
    logins = ["deploy"]
  }
  max_ttl = "1h"
}
`, "missing", "approvers"},
		{"ExceedsConnector", `
group "ops" {
  members = ["a"]
}
rule "r" {
  k8s {
    cluster = "prod"
    namespaces = ["aja-lab"]
    resources = ["pods"]
    verbs = ["get", "delete", "create"]
  }
  max_ttl = "1h"
  approvers = ["ops"]
}
`, "exceeds_connector", ""},
		{"MatchesNothing", `
group "ops" {
  members = ["a"]
}
rule "r" {
  ssh {
    hosts = ["nonexistent*"]
    logins = ["deploy"]
  }
  max_ttl = "1h"
  approvers = ["ops"]
}
`, "matches_nothing", ""},
		{"Unsatisfiable", `
group "ops" {
  members = ["a"]
}
rule "r" {
  ssh {
    hosts = ["web*"]
    logins = ["deploy"]
  }
  max_ttl = "1h"
  approvers = ["ops"]
  approvals = 2
}
`, "unsatisfiable", ""},
		{"BadName", `
group "Invalid-Name" {
  members = ["a"]
}
`, "bad_name", ""},
		{"DuplicateValue", `
group "a" {
  members = ["x", "x"]
}
`, "duplicate_value", ""},
		{"AllowNotAllowedInAllow", `
rule "r" {
  decision = "allow"
  ssh {
    hosts    = ["web1"]
    logins   = ["readonly"]
    commands = ["systemctl status *"]
  }
  max_ttl   = "15m"
  approvers = ["ops"]
}
`, "not_allowed_in_allow", ""},
		{"AllowExceedsAllowCeiling", `
rule "r" {
  decision = "allow"
  ssh {
    hosts    = ["web1"]
    logins   = ["readonly"]
    commands = ["systemctl status *"]
  }
  max_ttl = "45m"
}
`, "exceeds_allow_ceiling", ""},
		{"AllowTooBroadSSHNoCommands", `
rule "r" {
  decision = "allow"
  ssh {
    hosts  = ["web1"]
    logins = ["readonly"]
  }
  max_ttl = "15m"
}
`, "too_broad", ""},
		{"AllowTooBroadFullShell", `
rule "r" {
  decision = "allow"
  ssh {
    hosts      = ["web1"]
    logins     = ["readonly"]
    full_shell = true
  }
  max_ttl = "15m"
}
`, "too_broad", ""},
		// full_shell is refused even when commands are listed too.
		{"AllowTooBroadFullShellWithCommands", `
rule "r" {
  decision = "allow"
  ssh {
    hosts      = ["web1"]
    logins     = ["readonly"]
    commands   = ["uptime"]
    full_shell = true
  }
  max_ttl = "15m"
}
`, "too_broad", ""},
		{"AllowTooBroadK8sDelete", `
rule "r" {
  decision = "allow"
  k8s {
    cluster    = "prod"
    namespaces = ["aja-lab"]
    resources  = ["pods"]
    verbs      = ["get", "delete"]
  }
  max_ttl = "15m"
}
`, "too_broad", ""},
		{"NotifyOnlyInAllow", `
rule "r" {
  agents   = ["assistant"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
  max_ttl   = "30m"
  approvers = ["ops"]
  notify    = true
}
`, "only_in_allow", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, errs := Compile(mustParse(t, tt.src), testCeilings())
			for _, e := range errs {
				if e.Code == tt.code && strings.Contains(e.Msg, tt.msg) {
					return
				}
			}
			t.Errorf("expected %s error %q, got: %v", tt.code, tt.msg, errs)
		})
	}
}

func TestSchemaDenyRule(t *testing.T) {
	src := `
rule "deny-root" {
  decision = "deny"
  ssh {
    logins = ["root"]
  }
}
`
	f := mustParse(t, src)
	p, errs := Compile(f, testCeilings())
	if len(errs) != 0 {
		t.Fatalf("expected no errors, got: %v", errs)
	}
	if p.Rules[0].Decision != "deny" {
		t.Errorf("expected deny decision, got %q", p.Rules[0].Decision)
	}
}

func TestSchemaDenyRuleWithMaxTTL(t *testing.T) {
	src := `
group "ops" {
  members = ["a"]
}
rule "r" {
  decision = "deny"
  ssh {
    logins = ["root"]
  }
  max_ttl = "1h"
  approvers = ["ops"]
}
`
	f := mustParse(t, src)
	_, errs := Compile(f, testCeilings())
	if !hasCode(errs, "not_allowed_in_deny") {
		t.Errorf("expected not_allowed_in_deny error, got: %v", errs)
	}
}

func TestSchemaMultipleErrors(t *testing.T) {
	src := `
rule "r" {
  agents = ["unknown"]
  ssh {
    hosts = ["nonexistent*"]
    logins = ["deploy"]
  }
  max_ttl = "99h"
  approvers = ["nonexistent"]
}
`
	f := mustParse(t, src)
	_, errs := Compile(f, testCeilings())
	if len(errs) < 3 {
		t.Errorf("expected at least 3 errors, got %d: %v", len(errs), errs)
	}
}

func TestSchemaEmptyAgents(t *testing.T) {
	src := `
group "ops" {
  members = ["a"]
}
rule "r" {
  agents = []
  ssh {
    hosts = ["web1"]
    logins = ["deploy"]
  }
  max_ttl = "1h"
  approvers = ["ops"]
}
`
	f := mustParse(t, src)
	_, errs := Compile(f, testCeilings())
	found := false
	for _, e := range errs {
		if e.Code == "missing" && e.Msg == "agents must not be empty (omit it to mean every agent)" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected missing error for empty agents, got: %v", errs)
	}
}

func TestSchemaErrorSorted(t *testing.T) {
	src := `
group "b" {
  members = ["x", "x"]
}
group "a" {
  members = ["y", "y"]
}
`
	f := mustParse(t, src)
	_, errs := Compile(f, testCeilings())
	for i := 1; i < len(errs); i++ {
		if errs[i].Line < errs[i-1].Line ||
			(errs[i].Line == errs[i-1].Line && errs[i].Col < errs[i-1].Col) {
			t.Errorf("errors not sorted: %v before %v", errs[i-1], errs[i])
		}
	}
}

// TestSchemaTwoConnectorBlocksRejected is the regression test for the
// security issue "second connector block dropped": a rule carrying both
// an ssh and a k8s block compiled without error, and the canonical
// formatter then dropped the second block, so the applied policy could
// differ from what the approver signed. The policy schema says a rule
// has "exactly one connector block, ssh or k8s", so the compiler must
// refuse such a rule; Format is only defined for policies that compile.
func TestSchemaTwoConnectorBlocksRejected(t *testing.T) {
	src := `
group "ops" {
  members = ["a"]
}
rule "both" {
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
    full_shell = true
  }
  k8s {
    cluster    = "prod"
    namespaces = ["aja-lab"]
    resources  = ["pods"]
    verbs      = ["get", "list"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
}
`
	f := mustParse(t, src)
	p, errs := Compile(f, testCeilings())
	found := false
	for _, e := range errs {
		if e.Code == "duplicate" && strings.Contains(e.Msg, "exactly one connector block") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a duplicate error refusing a rule with two connector blocks, got: %v", errs)
	}
	// The rule is not accepted into the policy: nothing is left behind that
	// a canonical formatter could emit (in particular no ssh block that a
	// re-parse would then accept).
	for _, r := range p.Rules {
		if r.Name == "both" {
			if r.SSH != nil || r.K8s != nil {
				t.Fatalf("rule %q was compiled with a connector block: ssh=%v k8s=%v", r.Name, r.SSH, r.K8s)
			}
		}
	}
}
