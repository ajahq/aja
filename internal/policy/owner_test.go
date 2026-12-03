package policy

import (
	"strings"
	"testing"
)

// The owner signature on a policy proposal (docs/policy.md): a proposal that adds an allow
// rule, or widens one, needs the signature of an owner; removing or
// narrowing an allow rule does not. A change of the connections block needs
// an owner too, but the policy language has no connections
// block yet, so that never fires while it is absent.

// ownerCeilings are the connector ceilings of the owner tests: two hosts
// and one cluster.
func ownerCeilings() Ceilings {
	return Ceilings{
		Agents:         []string{"assistant"},
		ApproverAgents: []string{},
		Hosts: []HostCeiling{
			{Name: "web1", Logins: []string{"deploy", "readonly"}},
			{Name: "web2", Logins: []string{"deploy", "readonly"}},
			{Name: "web3", Logins: []string{"deploy", "readonly"}},
		},
		Clusters: []ClusterCeiling{
			{
				Name: "prod",
				Namespaces: []NSCeiling{
					{Name: "default", Resources: map[string][]string{"pods": {"get", "list"}}},
				},
			},
			{
				Name: "staging",
				Namespaces: []NSCeiling{
					{Name: "default", Resources: map[string][]string{"pods": {"get", "list"}}},
				},
			},
		},
		MaxTTL:    3600,
		K8sMaxTTL: 3600,
	}
}

// compileOwner compiles a policy text with the owner ceilings.
func compileOwner(t *testing.T, src string) *Policy {
	t.Helper()
	f := mustParse(t, src)
	p, errs := Compile(f, ownerCeilings())
	if len(errs) != 0 {
		t.Fatalf("compile errors: %v", errs)
	}
	return p
}

// modelOwner parses a policy text into a model without the schema checks.
// The compiler refuses an allow rule whose ssh scope has no commands
// (too_broad), so the comparison of an empty list against a non-empty one
// is made on models that skip that check.
func modelOwner(t *testing.T, src string) *Policy {
	t.Helper()
	return PolicyFromAST(mustParse(t, src))
}

// ownerAllowPolicy is the policy in force: an allow rule that pre-approves
// two commands on two hosts.
const ownerAllowPolicy = `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}

rule "web-allow" {
  decision = "allow"
  agents   = ["assistant"]
  ssh {
    hosts    = ["web1", "web2"]
    logins   = ["deploy"]
    commands = ["uptime", "whoami"]
  }
  max_ttl = "30m"
}
`

// ownerAllowDenyPolicy is a policy with an allow rule and a deny rule. The
// deny rule guards the allow rule: a request it covers is refused whatever
// the allow rule says (eval.go).
const ownerAllowDenyPolicy = `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}

rule "web-allow" {
  decision = "allow"
  agents   = ["assistant"]
  ssh {
    hosts    = ["web1", "web2"]
    logins   = ["deploy"]
    commands = ["uptime", "whoami"]
  }
  max_ttl = "30m"
}

rule "no-delete" {
  decision = "deny"
  agents   = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
  }
}
`

// ownerDenyOnlyPolicy is a policy with a deny rule and no allow rule: the
// deny rule guards nothing.
const ownerDenyOnlyPolicy = `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}

rule "no-delete" {
  decision = "deny"
  agents   = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
  }
}
`

// TestPreapprovalWidened: adding an allow rule, or widening one, needs an
// owner's signature; removing or narrowing one does not.
func TestPreapprovalWidened(t *testing.T) {
	cases := []struct {
		name    string
		current string
		draft   string
		want    bool
	}{
		{
			name:    "unchanged",
			current: ownerAllowPolicy,
			draft:   ownerAllowPolicy,
			want:    false,
		},
		{
			name:    "an allow rule is added",
			current: ownerAllowPolicy,
			draft: ownerAllowPolicy + `
rule "pod-read" {
  decision = "allow"
  k8s {
    cluster    = "prod"
    namespaces = ["default"]
    resources  = ["pods"]
    verbs      = ["get"]
  }
  max_ttl = "10m"
}
`,
			want: true,
		},
		{
			name:    "the commands are widened",
			current: ownerAllowPolicy,
			draft:   strings.Replace(ownerAllowPolicy, `["uptime", "whoami"]`, `["uptime", "whoami", "id"]`, 1),
			want:    true,
		},
		{
			name:    "the commands are narrowed",
			current: ownerAllowPolicy,
			draft:   strings.Replace(ownerAllowPolicy, `["uptime", "whoami"]`, `["uptime"]`, 1),
			want:    false,
		},
		{
			name:    "the hosts are widened",
			current: ownerAllowPolicy,
			draft:   strings.Replace(ownerAllowPolicy, `["web1", "web2"]`, `["web1", "web2", "web3"]`, 1),
			want:    true,
		},
		{
			name:    "the hosts are narrowed",
			current: ownerAllowPolicy,
			draft:   strings.Replace(ownerAllowPolicy, `["web1", "web2"]`, `["web1"]`, 1),
			want:    false,
		},
		{
			name:    "the duration is widened",
			current: strings.Replace(ownerAllowPolicy, `max_ttl = "30m"`, `max_ttl = "20m"`, 1),
			draft:   ownerAllowPolicy,
			want:    true,
		},
		{
			name:    "the duration is narrowed",
			current: ownerAllowPolicy,
			draft:   strings.Replace(ownerAllowPolicy, `max_ttl = "30m"`, `max_ttl = "10m"`, 1),
			want:    false,
		},
		{
			name:    "the agents are widened",
			current: ownerAllowPolicy,
			draft:   strings.Replace(ownerAllowPolicy, `agents   = ["assistant"]`, `agents   = ["*"]`, 1),
			want:    true,
		},
		{
			name:    "the agents are narrowed",
			current: strings.Replace(ownerAllowPolicy, `agents   = ["assistant"]`, "", 1),
			draft:   ownerAllowPolicy,
			want:    false,
		},
		{
			name:    "the allow rule is removed",
			current: ownerAllowPolicy,
			draft: `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}
`,
			want: false,
		},
		{
			name:    "the allow rule becomes an approve rule",
			current: ownerAllowPolicy,
			draft: `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}

rule "web-allow" {
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
  max_ttl   = "30m"
  approvers = ["ops"]
  approvals = 1
}
`,
			want: false,
		},
		{
			name:    "an unrelated change",
			current: ownerAllowPolicy,
			draft:   strings.Replace(ownerAllowPolicy, `members = ["gracie"]`, `members = ["gracie", "alice"]`, 1),
			want:    false,
		},
		{
			name: "the k8s verbs are widened",
			current: `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}

rule "pod-read" {
  decision = "allow"
  k8s {
    cluster    = "prod"
    namespaces = ["default"]
    resources  = ["pods"]
    verbs      = ["get"]
  }
  max_ttl = "10m"
}
`,
			draft: `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}

rule "pod-read" {
  decision = "allow"
  k8s {
    cluster    = "prod"
    namespaces = ["default"]
    resources  = ["pods"]
    verbs      = ["get", "list"]
  }
  max_ttl = "10m"
}
`,
			want: true,
		},
		{
			name: "the k8s namespaces are narrowed",
			current: `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}

rule "pod-read" {
  decision = "allow"
  k8s {
    cluster    = "prod"
    namespaces = ["default"]
    resources  = ["pods"]
    verbs      = ["get"]
  }
  max_ttl = "10m"
}
`,
			draft: `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}

rule "pod-read" {
  decision = "allow"
  k8s {
    cluster    = "prod"
    namespaces = ["default"]
    resources  = ["pods"]
    verbs      = ["get"]
  }
  max_ttl = "5m"
}
`,
			want: false,
		},
		{
			name: "the cluster is changed",
			current: `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}

rule "pod-read" {
  decision = "allow"
  k8s {
    cluster    = "prod"
    namespaces = ["default"]
    resources  = ["pods"]
    verbs      = ["get"]
  }
  max_ttl = "10m"
}
`,
			draft: `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}

rule "pod-read" {
  decision = "allow"
  k8s {
    cluster    = "staging"
    namespaces = ["default"]
    resources  = ["pods"]
    verbs      = ["get"]
  }
  max_ttl = "10m"
}
`,
			want: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			current := compileOwner(t, c.current)
			draft := compileOwner(t, c.draft)
			if got := PreapprovalWidened(current, draft); got != c.want {
				t.Errorf("PreapprovalWidened = %v, want %v", got, c.want)
			}
		})
	}
}

// TestPreapprovalWidenedEmptyMeansAny: an empty list of commands (in an
// ssh scope) or of names (in a k8s scope) matches anything (eval.go), so
// dropping the entries of such a list widens the rule, while filling an
// empty list narrows it.
//
// The models skip the schema checks: the compiler refuses an allow rule
// whose ssh scope has no commands (too_broad).
func TestPreapprovalWidenedEmptyMeansAny(t *testing.T) {
	const allowOneCommand = `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}

rule "web-allow" {
  decision = "allow"
  agents   = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl = "30m"
}
`
	const allowNoCommand = `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}

rule "web-allow" {
  decision = "allow"
  agents   = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = []
  }
  max_ttl = "30m"
}
`
	const allowOneName = `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}

rule "pod-allow" {
  decision = "allow"
  agents   = ["assistant"]
  k8s {
    cluster    = "prod"
    namespaces = ["default"]
    resources  = ["pods"]
    verbs      = ["get"]
    names      = ["web-1"]
  }
  max_ttl = "10m"
}
`
	const allowNoName = `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}

rule "pod-allow" {
  decision = "allow"
  agents   = ["assistant"]
  k8s {
    cluster    = "prod"
    namespaces = ["default"]
    resources  = ["pods"]
    verbs      = ["get"]
    names      = []
  }
  max_ttl = "10m"
}
`
	cases := []struct {
		name    string
		current string
		draft   string
		want    bool
	}{
		{
			name:    "the commands are dropped: the rule matches any command",
			current: allowOneCommand,
			draft:   allowNoCommand,
			want:    true,
		},
		{
			name:    "the commands are filled in: the rule narrows",
			current: allowNoCommand,
			draft:   allowOneCommand,
			want:    false,
		},
		{
			name:    "the names are dropped: the rule matches any name",
			current: allowOneName,
			draft:   allowNoName,
			want:    true,
		},
		{
			name:    "the names are filled in: the rule narrows",
			current: allowNoName,
			draft:   allowOneName,
			want:    false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			current := modelOwner(t, c.current)
			draft := modelOwner(t, c.draft)
			if got := PreapprovalWidened(current, draft); got != c.want {
				t.Errorf("PreapprovalWidened = %v, want %v", got, c.want)
			}
		})
	}
}

// TestDenyRulesWeakened: a deny rule of the policy in force that the draft
// drops or changes in any field needs an owner's signature —
// whether or not the policy has allow rules: a dropped deny rule can turn a
// request from denied into pre-approved (when an allow rule covers it) or
// into approvable (when only an approve rule covers it). A deny rule that
// the draft adds takes away, so it needs no owner.
//
// (The deny cases used to be tested here against PreapprovalWidened, which
// guarded them only while the draft had an allow rule. The check now lives
// in DenyRulesWeakened and no longer depends on allow rules, so this test
// asserts it.)
func TestDenyRulesWeakened(t *testing.T) {
	// The draft without the deny rule.
	withoutDeny := `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}

rule "web-allow" {
  decision = "allow"
  agents   = ["assistant"]
  ssh {
    hosts    = ["web1", "web2"]
    logins   = ["deploy"]
    commands = ["uptime", "whoami"]
  }
  max_ttl = "30m"
}
`
	cases := []struct {
		name    string
		current string
		draft   string
		want    bool
	}{
		{
			name:    "a deny rule is deleted while an allow rule exists",
			current: ownerAllowDenyPolicy,
			draft:   withoutDeny,
			want:    true,
		},
		{
			name:    "a deny rule's hosts are edited",
			current: ownerAllowDenyPolicy,
			draft:   strings.Replace(ownerAllowDenyPolicy, `hosts    = ["web1"]`, `hosts    = ["web2"]`, 1),
			want:    true,
		},
		{
			name:    "a deny rule is renamed",
			current: ownerAllowDenyPolicy,
			draft:   strings.Replace(ownerAllowDenyPolicy, `rule "no-delete"`, `rule "no-delete-2"`, 1),
			want:    true,
		},
		{
			name:    "a deny rule is added",
			current: ownerAllowPolicy,
			draft: ownerAllowPolicy + `
rule "no-delete" {
  decision = "deny"
  agents   = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
  }
}
`,
			want: false,
		},
		{
			name:    "no allow rule at all: a deny rule is deleted",
			current: ownerDenyOnlyPolicy,
			draft: `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}
`,
			want: true,
		},
		{
			name:    "no allow rule at all: a deny rule is edited",
			current: ownerDenyOnlyPolicy,
			draft:   strings.Replace(ownerDenyOnlyPolicy, `hosts    = ["web1"]`, `hosts    = ["web2"]`, 1),
			want:    true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			current := compileOwner(t, c.current)
			draft := compileOwner(t, c.draft)
			if got := DenyRulesWeakened(current, draft); got != c.want {
				t.Errorf("DenyRulesWeakened = %v, want %v", got, c.want)
			}
		})
	}
}

// TestGateMatchesEvaluatorK8sExact: the gate must agree with the evaluator
// (eval.go, k8sApplies): the k8s namespaces, resources and verbs are matched
// by exact equality, so a "*" in the old list is a literal that matches
// nothing and cannot cover a real name. The comparison uses exact set
// inclusion, not globs.
func TestGateMatchesEvaluatorK8sExact(t *testing.T) {
	allowK8s := func(namespaces, resources, verbs, names string) string {
		namesAttr := ""
		if names != "" {
			namesAttr = "\n    names      = " + names
		}
		return `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}

rule "pod-read" {
  decision = "allow"
  agents   = ["assistant"]
  k8s {
    cluster    = "prod"
    namespaces = ` + namespaces + `
    resources  = ` + resources + `
    verbs      = ` + verbs + namesAttr + `
  }
  max_ttl = "10m"
}
`
	}
	cases := []struct {
		name    string
		current string
		draft   string
		want    bool
	}{
		{
			name:    "resources from a wildcard to a concrete name needs an owner",
			current: allowK8s(`["default"]`, `["*"]`, `["get"]`, ""),
			draft:   allowK8s(`["default"]`, `["pods"]`, `["get"]`, ""),
			want:    true,
		},
		{
			name:    "namespaces from a wildcard to a concrete name needs an owner",
			current: allowK8s(`["*"]`, `["pods"]`, `["get"]`, ""),
			draft:   allowK8s(`["ns"]`, `["pods"]`, `["get"]`, ""),
			want:    true,
		},
		{
			name:    "resources narrowed: every new entry is in the old list",
			current: allowK8s(`["default"]`, `["pods", "deployments"]`, `["get"]`, ""),
			draft:   allowK8s(`["default"]`, `["pods"]`, `["get"]`, ""),
			want:    false,
		},
		{
			name:    "verbs narrowed: every new entry is in the old list",
			current: allowK8s(`["default"]`, `["pods"]`, `["get", "list"]`, ""),
			draft:   allowK8s(`["default"]`, `["pods"]`, `["get"]`, ""),
			want:    false,
		},
		{
			name:    "verbs widened: a verb not in the old list",
			current: allowK8s(`["default"]`, `["pods"]`, `["get"]`, ""),
			draft:   allowK8s(`["default"]`, `["pods"]`, `["get", "list"]`, ""),
			want:    true,
		},
		{
			name:    `the k8s names stay glob-narrowed: a concrete name a "*" glob covers`,
			current: allowK8s(`["default"]`, `["pods"]`, `["get"]`, `["*"]`),
			draft:   allowK8s(`["default"]`, `["pods"]`, `["get"]`, `["web-1"]`),
			want:    false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// The models skip the schema checks: the compiler refuses a
			// wildcard in the namespaces or the resources of an allow rule
			// (exceeds_connector), so the wildcard-to-concrete comparison is
			// made on models.
			current := modelOwner(t, c.current)
			draft := modelOwner(t, c.draft)
			if got := PreapprovalWidened(current, draft); got != c.want {
				t.Errorf("PreapprovalWidened = %v, want %v", got, c.want)
			}
		})
	}
}

// TestGateKeepsGlobNarrowing: the evaluator globs the ssh hosts (eval.go,
// sshApplies), so the gate's glob narrowing stays for the hosts: a concrete
// host in the new list that a glob of the old list matches is not a
// widening.
func TestGateKeepsGlobNarrowing(t *testing.T) {
	sshAllow := func(hosts string) string {
		return `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}

rule "web-allow" {
  decision = "allow"
  agents   = ["assistant"]
  ssh {
    hosts    = ` + hosts + `
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl = "30m"
}
`
	}
	current := compileOwner(t, sshAllow(`["web*"]`))
	draft := compileOwner(t, sshAllow(`["web1"]`))
	if got := PreapprovalWidened(current, draft); got {
		t.Errorf("PreapprovalWidened = true, want false (the glob web* covers web1: the evaluator globs the hosts)")
	}
}

// TestDenyWeakenedWithApproveOnly: with only approve rules and a deny rule
// (no allow rule), dropping the deny rule or changing its scope needs an
// owner's signature: it turns a denied request into one that is approvable
// with one approval. Adding a second deny rule takes away,
// so it needs no owner.
//
// The models skip the schema checks: the compiler refuses an agent that is
// not configured (unknown_agent), so the "*" to "bot" narrowing of the deny
// rule's agents is made on a model.
func TestDenyWeakenedWithApproveOnly(t *testing.T) {
	approveOnly := `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}

rule "web-approve" {
  agents  = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl   = "30m"
  approvers = ["ops"]
  approvals = 1
}

rule "no-delete" {
  decision = "deny"
  agents   = ["*"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
  }
}
`
	withoutDeny := `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
}

rule "web-approve" {
  agents  = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl   = "30m"
  approvers = ["ops"]
  approvals = 1
}
`
	cases := []struct {
		name       string
		currentSrc string
		draftSrc   string
		useModels  bool
		want       bool
	}{
		{
			name:       "the deny rule is removed: only approve rules left",
			currentSrc: approveOnly,
			draftSrc:   withoutDeny,
			want:       true,
		},
		{
			name:       "the deny rule's agents are narrowed",
			currentSrc: approveOnly,
			draftSrc:   strings.Replace(approveOnly, `agents   = ["*"]`, `agents   = ["bot"]`, 1),
			useModels:  true,
			want:       true,
		},
		{
			name:       "a second deny rule is added",
			currentSrc: approveOnly,
			draftSrc: approveOnly + `
rule "no-rm" {
  decision = "deny"
  agents   = ["*"]
  ssh {
    logins   = ["deploy"]
  }
}
`,
			want: false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var current, draft *Policy
			if c.useModels {
				current = modelOwner(t, c.currentSrc)
				draft = modelOwner(t, c.draftSrc)
			} else {
				current = compileOwner(t, c.currentSrc)
				draft = compileOwner(t, c.draftSrc)
			}
			if got := DenyRulesWeakened(current, draft); got != c.want {
				t.Errorf("DenyRulesWeakened = %v, want %v", got, c.want)
			}
			// The owner gate must agree: PreapprovalWidened alone no longer
			// covers the deny rules, DenyRulesWeakened does.
			needOwner := PreapprovalWidened(current, draft) || DenyRulesWeakened(current, draft)
			if needOwner != c.want {
				t.Errorf("owner needed = %v, want %v", needOwner, c.want)
			}
		})
	}
}

// TestApproveMaxTTLGate: an approve rule's max_ttl is part of the bar: a
// longer max_ttl lets a longer-lived grant through (eval.go, Evaluate
// refuses a TTL above the smallest max_ttl of the applying approve rules),
// so raising it needs an owner's signature; lowering it does not.
func TestApproveMaxTTLGate(t *testing.T) {
	approve := func(maxTTL int) *Policy {
		return &Policy{
			Groups:   []Group{{Name: "ops", Members: []string{"gracie"}}},
			Settings: &Settings{PolicyApprovers: []string{"ops"}, PolicyApprovals: 1},
			Rules: []Rule{
				{
					Name:          "web-approve",
					Agents:        []string{"assistant"},
					SSH:           &SSHPolicy{Hosts: []string{"web1"}, Logins: []string{"deploy"}, Commands: []string{"uptime"}},
					MaxTTLSeconds: maxTTL,
					Approvers:     []string{"ops"},
					Approvals:     1,
				},
			},
		}
	}
	t.Run("raised from 10m to 24h: needs an owner", func(t *testing.T) {
		current := approve(600)
		draft := approve(86400)
		if !ApproverAuthorityWeakened(current, draft) {
			t.Error("ApproverAuthorityWeakened = false, want true (the max_ttl is raised)")
		}
	})
	t.Run("lowered from 24h to 10m: no owner", func(t *testing.T) {
		current := approve(86400)
		draft := approve(600)
		if ApproverAuthorityWeakened(current, draft) {
			t.Error("ApproverAuthorityWeakened = true, want false (the max_ttl is lowered)")
		}
	})
}

// TestReasonPatternOwnerGate: changing or removing the effective reason
// pattern of a rule (or of the settings default) needs an owner: the rule
// then accepts reasons the policy in force did not accept (eval.go,
// matchRules). Adding a pattern where there was none narrows the rule, so
// it does not need one.
func TestReasonPatternOwnerGate(t *testing.T) {
	// allowPolicy builds a policy with an allow rule and the given
	// reason attributes on the rule and in the settings.
	allowPolicy := func(ruleAttrs, settingsAttrs string) string {
		return `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
` + settingsAttrs + `
}

rule "web-allow" {
  decision = "allow"
  agents   = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl = "30m"
` + ruleAttrs + `
}
`
	}
	// approvePolicy builds the same policy with an approve rule.
	approvePolicy := func(ruleAttrs, settingsAttrs string) string {
		return `
group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
` + settingsAttrs + `
}

rule "web-approve" {
  agents = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl   = "30m"
  approvers = ["ops"]
` + ruleAttrs + `
}
`
	}

	const (
		patternA = `  reason_pattern = "[A-Z]+-[0-9]+"`
		patternB = `  reason_pattern = "TICKET-[0-9]+"`
		none     = ``
	)

	cases := []struct {
		name string
		// allow is true when the rules of the policies are allow rules
		// (the gate is PreapprovalWidened), false when they are approve
		// rules (the gate is ApproverAuthorityWeakened).
		allow bool
		// current and draft are the reason attributes of the rule and
		// of the settings.
		currentRule, currentSettings string
		draftRule, draftSettings     string
		wantOwner                    bool
	}{
		{
			name:        "an allow rule loses its pattern",
			allow:       true,
			currentRule: patternA,
			draftRule:   none,
			wantOwner:   true,
		},
		{
			name:        "an allow rule changes its pattern",
			allow:       true,
			currentRule: patternA,
			draftRule:   patternB,
			wantOwner:   true,
		},
		{
			name:        "an allow rule gains a pattern",
			allow:       true,
			currentRule: none,
			draftRule:   patternA,
			wantOwner:   false,
		},
		{
			name:            "the settings default changes",
			allow:           true,
			currentRule:     none,
			currentSettings: patternA,
			draftSettings:   patternB,
			wantOwner:       true,
		},
		{
			name:            "the settings default is removed",
			allow:           true,
			currentRule:     none,
			currentSettings: patternA,
			draftSettings:   none,
			wantOwner:       true,
		},
		{
			name:            "the settings default is added",
			allow:           true,
			currentRule:     none,
			currentSettings: none,
			draftSettings:   patternA,
			wantOwner:       false,
		},
		{
			name:        "an approve rule loses its pattern",
			allow:       false,
			currentRule: patternA,
			draftRule:   none,
			wantOwner:   true,
		},
		{
			name:        "an approve rule changes its pattern",
			allow:       false,
			currentRule: patternA,
			draftRule:   patternB,
			wantOwner:   true,
		},
		{
			name:        "an approve rule gains a pattern",
			allow:       false,
			currentRule: none,
			draftRule:   patternA,
			wantOwner:   false,
		},
		{
			name:            "the settings default changes (approve rule)",
			allow:           false,
			currentRule:     none,
			currentSettings: patternA,
			draftSettings:   patternB,
			wantOwner:       true,
		},
		{
			name:            "the settings default is removed (approve rule)",
			allow:           false,
			currentRule:     none,
			currentSettings: patternA,
			draftSettings:   none,
			wantOwner:       true,
		},
		{
			name:            "the settings default is added (approve rule)",
			allow:           false,
			currentRule:     none,
			currentSettings: none,
			draftSettings:   patternA,
			wantOwner:       false,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			build := allowPolicy
			gate := PreapprovalWidened
			if !c.allow {
				build = approvePolicy
				gate = ApproverAuthorityWeakened
			}
			current := compileOwner(t, build(c.currentRule, c.currentSettings))
			draft := compileOwner(t, build(c.draftRule, c.draftSettings))
			if got := gate(current, draft); got != c.wantOwner {
				t.Errorf("owner needed = %v, want %v", got, c.wantOwner)
			}
		})
	}
}
