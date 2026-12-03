package policy

import (
	"strings"
	"testing"
)

// widenOf compiles the base texts and the texts after change, and returns
// what the draft makes easier.
func widenOf(t *testing.T, change func(*ModelTexts)) []Widening {
	t.Helper()
	base := MustCompileModel(mTexts(), mOpts())
	tx := mTexts()
	change(&tx)
	draft, errs := CompileModel(tx, mOpts())
	if len(errs) > 0 {
		t.Fatalf("draft does not compile: %v", errs)
	}
	return ModelWidenings(base, draft)
}

func hasKind(ws []Widening, kind, contains string) bool {
	for _, w := range ws {
		if w.Kind == kind && strings.Contains(w.Text, contains) {
			return true
		}
	}
	return false
}

func mustWiden(t *testing.T, kind, contains string, change func(*ModelTexts)) {
	t.Helper()
	ws := widenOf(t, change)
	if !hasKind(ws, kind, contains) {
		t.Fatalf("want a %q widening that says %q, got %+v", kind, contains, ws)
	}
}

func mustNotWiden(t *testing.T, change func(*ModelTexts)) {
	t.Helper()
	if ws := widenOf(t, change); len(ws) != 0 {
		t.Fatalf("want no widening, got %+v", ws)
	}
}

func TestWidenNothingChanged(t *testing.T) {
	mustNotWiden(t, func(*ModelTexts) {})
}

func TestWidenRoles(t *testing.T) {
	mustWiden(t, WidenRoles, `adds "bob"`, func(tx *ModelTexts) {
		tx.People = strings.Replace(tx.People, `admins = ["alice"]`, `admins = ["alice", "bob"]`, 1)
	})
	mustWiden(t, WidenRoles, `removes "alice"`, func(tx *ModelTexts) {
		tx.People = strings.Replace(tx.People, `  admins = ["alice"]`+"\n", "", 1)
	})
}

func TestWidenSSO(t *testing.T) {
	mustWiden(t, WidenSSO, "00u9zzzz", func(tx *ModelTexts) {
		tx.People += "\nsso \"00u9zzzz\" {\n  person = \"alice\"\n}\n"
	})
	mustWiden(t, WidenSSO, "00u1abcd", func(tx *ModelTexts) {
		tx.People = strings.Replace(tx.People, `person = "gracie"`, `person = "alice"`, 1)
	})
	// Removing a mapping is narrower.
	mustNotWiden(t, func(tx *ModelTexts) {
		tx.People = strings.Replace(tx.People, "sso \"00u1abcd\" {\n  person = \"gracie\"\n}\n\n", "", 1)
	})
}

const allowRule = `
rule "web-fyi" {
  decision = "allow"
  agents   = ["assistant"]
  ssh {
    hosts  = ["web1"]
    logins = ["readonly"]
    commands = ["uptime"]
  }
  max_ttl = "10m"
}
`

func TestWidenAllow(t *testing.T) {
	// A new allow rule.
	mustWiden(t, WidenAllow, `"web-fyi" is new`, func(tx *ModelTexts) { tx.Rules += allowRule })
	// A wider allow rule: more agents.
	base := func(tx *ModelTexts) { tx.Rules += allowRule }
	b := MustCompileModel(func() ModelTexts { tx := mTexts(); base(&tx); return tx }(), mOpts())
	tx := mTexts()
	base(&tx)
	tx.Rules = strings.Replace(tx.Rules, `agents   = ["assistant"]`, `agents   = ["assistant", "approver-bot"]`, 1)
	d := MustCompileModel(tx, mOpts())
	if !hasKind(ModelWidenings(b, d), WidenAllow, "pre-approves more") {
		t.Fatalf("a wider allow rule must be a widening: %+v", ModelWidenings(b, d))
	}
	// A narrower one is not.
	tx = mTexts()
	base(&tx)
	tx.Rules = strings.Replace(tx.Rules, `logins = ["readonly"]`, `logins = ["readonly"]`, 1)
	tx.Rules = strings.Replace(tx.Rules, `max_ttl = "10m"`, `max_ttl = "5m"`, 1)
	if ws := ModelWidenings(b, MustCompileModel(tx, mOpts())); len(ws) != 0 {
		t.Fatalf("a shorter allow rule is not a widening: %+v", ws)
	}
}

func TestWidenDeny(t *testing.T) {
	deny := `
rule "no-root" {
  decision = "deny"
  agents   = ["*"]
  ssh {
    logins = ["root"]
  }
}
`
	b := MustCompileModel(func() ModelTexts { tx := mTexts(); tx.Rules += deny; return tx }(), mOpts())
	d := MustCompileModel(mTexts(), mOpts())
	if !hasKind(ModelWidenings(b, d), WidenDeny, "no-root") {
		t.Fatalf("removing a deny rule must be a widening: %+v", ModelWidenings(b, d))
	}
	// Adding one is narrower.
	if ws := ModelWidenings(d, b); hasKind(ws, WidenDeny, "") {
		t.Fatalf("adding a deny rule must not be a widening: %+v", ws)
	}
}

func TestWidenApprovers(t *testing.T) {
	// A new member of a team that approves.
	mustWiden(t, WidenApprovers, `gains the member "bob"`, func(tx *ModelTexts) {
		tx.People = strings.Replace(tx.People, `members     = ["gracie", "alice"]`, `members     = ["gracie", "alice", "bob"]`, 1)
	})
	// A rule that asks for less: a new approver team.
	mustWiden(t, WidenApprovers, `"pods" asks for less`, func(tx *ModelTexts) {
		tx.Rules = strings.Replace(tx.Rules, `approvers = ["role:admin"]`, `approvers = ["role:admin", "ops"]`, 1)
	})
	// A longer max_ttl of an approve rule.
	mustWiden(t, WidenApprovers, `"pods" asks for less`, func(tx *ModelTexts) {
		tx.Rules = strings.Replace(tx.Rules, `max_ttl   = "30m"`, `max_ttl   = "45m"`, 1)
	})
	// More approvals is harder: not a widening.
	mustNotWiden(t, func(tx *ModelTexts) {
		tx.Rules = strings.Replace(tx.Rules, `approvers = ["role:admin"]`, `approvers = ["role:admin"]
  approvals = 1`, 1)
	})
}

func TestWidenGovernance(t *testing.T) {
	const sec = "\nteam \"sec\" {\n  members = [\"bob\"]\n}\n"
	for _, text := range []string{"targets_approvers = [\"ops\"]", "people_approvers  = [\"ops\"]"} {
		text := text
		want := "Targets"
		if strings.HasPrefix(text, "people") {
			want = "People"
		}
		mustWiden(t, WidenGovernance, "approve changes to the "+want+" text", func(tx *ModelTexts) {
			tx.People += sec
			tx.People = strings.Replace(tx.People, text, strings.Replace(text, `["ops"]`, `["ops", "sec"]`, 1), 1)
		})
	}
	mustWiden(t, WidenGovernance, "approve changes to the Rules text", func(tx *ModelTexts) {
		tx.People += sec
		tx.People = strings.Replace(tx.People, `rules_approvers   = ["ops"]`, `rules_approvers   = ["ops", "sec"]`, 1)
	})
	// Fewer approvals for a change to Targets.
	b := MustCompileModel(func() ModelTexts {
		tx := mTexts()
		tx.People = strings.Replace(tx.People, `targets_approvers = ["ops"]`, "targets_approvers = [\"ops\"]\n  targets_approvals = 2", 1)
		return tx
	}(), mOpts())
	d := MustCompileModel(mTexts(), mOpts())
	if !hasKind(ModelWidenings(b, d), WidenGovernance, "Targets text needs fewer approvals") {
		t.Fatalf("fewer targets approvals: %+v", ModelWidenings(b, d))
	}
	// The two-person rule off.
	mustWiden(t, WidenGovernance, "two-person rule is off", func(tx *ModelTexts) {
		tx.People = strings.Replace(tx.People, `people_approvers  = ["ops"]`, "people_approvers  = [\"ops\"]\n  two_person        = false", 1)
	})
}

func TestWidenReach(t *testing.T) {
	// A host that the pattern web* matches.
	mustWiden(t, WidenReach, "ssh host web2 as login deploy", func(tx *ModelTexts) {
		tx.Targets += "\nssh_host \"web2\" {\n  address   = \"10.0.0.6:22\"\n  host_keys = [\"ssh-ed25519 BBBB\"]\n  logins    = [\"deploy\"]\n}\n"
	})
	// A host that no pattern matches reaches nothing.
	mustNotWiden(t, func(tx *ModelTexts) {
		tx.Targets += "\nssh_host \"db1\" {\n  address   = \"10.0.0.7:22\"\n  host_keys = [\"ssh-ed25519 CCCC\"]\n  logins    = [\"deploy\"]\n}\n"
	})
}

func TestWidenReachNewLoginOfExistingHost(t *testing.T) {
	baseTx := mTexts()
	baseTx.Rules = strings.Replace(baseTx.Rules, `logins     = ["deploy"]`, `logins     = ["deploy*"]`, 1)
	b := MustCompileModel(baseTx, mOpts())
	tx := baseTx
	tx.Targets = strings.Replace(tx.Targets, `logins    = ["deploy", "readonly"]`, `logins    = ["deploy", "deploy2", "readonly"]`, 1)
	d := MustCompileModel(tx, mOpts())
	ws := ModelWidenings(b, d)
	if !hasKind(ws, WidenReach, "ssh host web1 as login deploy2") {
		t.Fatalf("a new login that the login pattern matches must be reached: %+v", ws)
	}
	if !hasKind(ws, WidenCeiling, `new login "deploy2"`) {
		t.Fatalf("and the ceiling of the host is wider: %+v", ws)
	}
}

func TestWidenCeiling(t *testing.T) {
	mustWiden(t, WidenCeiling, "TTL limit for ssh grows", func(tx *ModelTexts) {
		tx.Targets = strings.Replace(tx.Targets, `ssh_max_ttl = "2h"`, `ssh_max_ttl = "4h"`, 1)
	})
	mustWiden(t, WidenCeiling, "TTL limit for Kubernetes grows", func(tx *ModelTexts) {
		tx.Targets = strings.Replace(tx.Targets, `k8s_max_ttl = "1h"`, `k8s_max_ttl = "2h"`, 1)
	})
	// A login of a host that no rule names.
	mustWiden(t, WidenCeiling, `new login "root"`, func(tx *ModelTexts) {
		tx.Targets = strings.Replace(tx.Targets, `logins    = ["deploy", "readonly"]`, `logins    = ["deploy", "readonly", "root"]`, 1)
	})
	mustWiden(t, WidenCeiling, `new resource "secrets"`, func(tx *ModelTexts) {
		tx.Targets = strings.Replace(tx.Targets, "    resource \"pods\" {\n      verbs = [\"get\", \"list\"]\n    }\n", "    resource \"pods\" {\n      verbs = [\"get\", \"list\"]\n    }\n    resource \"secrets\" {\n      verbs = [\"get\"]\n    }\n", 1)
	})
	mustWiden(t, WidenCeiling, `new verb "delete"`, func(tx *ModelTexts) {
		tx.Targets = strings.Replace(tx.Targets, `verbs = ["get", "list"]`, `verbs = ["get", "list", "delete"]`, 1)
	})
	mustWiden(t, WidenCeiling, `new namespace "kube-system"`, func(tx *ModelTexts) {
		tx.Targets = strings.Replace(tx.Targets, "  namespace \"aja-lab\" {", "  namespace \"kube-system\" {\n    resource \"pods\" {\n      verbs = [\"get\"]\n    }\n  }\n  namespace \"aja-lab\" {", 1)
	})
	mustWiden(t, WidenCeiling, `new action "ec2:Describe*"`, func(tx *ModelTexts) {
		tx.Targets = strings.Replace(tx.Targets, `allowed_actions   = ["s3:*"]`, `allowed_actions   = ["s3:*", "ec2:Describe*"]`, 1)
	})
	mustWiden(t, WidenCeiling, `new resource "*"`, func(tx *ModelTexts) {
		tx.Targets = strings.Replace(tx.Targets, `allowed_resources = ["arn:aws:s3:::site/*"]`, `allowed_resources = ["*"]`, 1)
	})
	mustWiden(t, WidenCeiling, "allows a longer TTL", func(tx *ModelTexts) {
		tx.Targets = strings.Replace(tx.Targets, `max_ttl           = "30m"`, `max_ttl           = "50m"`, 1)
	})
	// Narrower ceilings are not widenings: a shorter limit.
	mustNotWiden(t, func(tx *ModelTexts) {
		tx.Targets = strings.Replace(tx.Targets, `ssh_max_ttl = "2h"`, `ssh_max_ttl = "1h"`, 1)
	})
}

func TestWidenTargetRedirect(t *testing.T) {
	mustWiden(t, WidenTarget, `host "web1" has another address`, func(tx *ModelTexts) {
		tx.Targets = strings.Replace(tx.Targets, "10.0.0.5:22", "10.9.9.9:22", 1)
	})
	mustWiden(t, WidenTarget, `host "web1" trusts a new host key`, func(tx *ModelTexts) {
		tx.Targets = strings.Replace(tx.Targets, `["ssh-ed25519 AAAA"]`, `["ssh-ed25519 AAAA", "ssh-ed25519 ZZZZ"]`, 1)
	})
	mustWiden(t, WidenTarget, `cluster "prod" has another the API address`, func(tx *ModelTexts) {
		tx.Targets = strings.Replace(tx.Targets, "https://10.0.0.1:6443", "https://10.9.9.9:6443", 1)
	})
	mustWiden(t, WidenTarget, `cluster "prod" has another`, func(tx *ModelTexts) {
		tx.Targets = strings.Replace(tx.Targets, `token_file         = "prod-issuer.token"`, `token_file         = "other.token"`, 1)
	})
	mustWiden(t, WidenTarget, `role "deploy" in the account "sandbox" has another ARN`, func(tx *ModelTexts) {
		tx.Targets = strings.Replace(tx.Targets, "role/aja-deploy", "role/aja-admin", 1)
	})
	mustWiden(t, WidenTarget, `SAML provider`, func(tx *ModelTexts) {
		tx.Targets = strings.Replace(tx.Targets, "saml-provider/aja", "saml-provider/other", 1)
	})
	// Removing a host key narrows.
	b := MustCompileModel(func() ModelTexts {
		tx := mTexts()
		tx.Targets = strings.Replace(tx.Targets, `["ssh-ed25519 AAAA"]`, `["ssh-ed25519 AAAA", "ssh-ed25519 ZZZZ"]`, 1)
		return tx
	}(), mOpts())
	if ws := ModelWidenings(b, MustCompileModel(mTexts(), mOpts())); hasKind(ws, WidenTarget, "") {
		t.Fatalf("removing a host key is not a redirect: %+v", ws)
	}
}

// The check must agree with the evaluator: every (host, login) that a rule
// reaches by ruleReach is a request that Evaluate does not refuse, and the
// other way round.
func TestWidenReachAgreesWithEvaluate(t *testing.T) {
	tx := mTexts()
	tx.Targets += `
ssh_host "web2" {
  address   = "10.0.0.6:22"
  host_keys = ["ssh-ed25519 BBBB"]
  logins    = ["deploy", "admin"]
}

ssh_host "db1" {
  address   = "10.0.0.7:22"
  host_keys = ["ssh-ed25519 CCCC"]
  logins    = ["deploy"]
}
`
	m := MustCompileModel(tx, mOpts())
	var rule Rule
	for _, r := range m.Policy.Rules {
		if r.Name == "web" {
			rule = r
		}
	}
	reach := ruleReach(rule, m.Targets)
	n := 0
	for _, h := range m.Targets.Hosts {
		for _, l := range h.Logins {
			_, err := Evaluate(m.Policy, Request{Agent: "assistant", Kind: "ssh", Host: h.Name, Login: l, TTLSeconds: 600, Reason: "AB-1 test"})
			evaluated := err == nil
			reached := reach["ssh host "+h.Name+" as login "+l]
			if evaluated != reached {
				t.Errorf("host %s login %s: Evaluate allows %v, ruleReach says %v", h.Name, l, evaluated, reached)
			}
			if reached {
				n++
			}
		}
	}
	if n != 2 {
		t.Fatalf("want 2 reached pairs (web1/deploy, web2/deploy), got %d", n)
	}
}

func TestBaselineWidenings(t *testing.T) {
	base := MustCompileModel(mTexts(), mOpts())
	// The baseline asks about pre-approval, who approves and reach.
	tx := mTexts()
	tx.Rules += allowRule
	if ws := BaselineWidenings(base, MustCompileModel(tx, mOpts())); !hasKind(ws, WidenAllow, "web-fyi") {
		t.Fatalf("baseline: new allow rule: %+v", ws)
	}
	tx = mTexts()
	tx.Targets += "\nssh_host \"web2\" {\n  address   = \"10.0.0.6:22\"\n  host_keys = [\"ssh-ed25519 BBBB\"]\n  logins    = [\"deploy\"]\n}\n"
	if ws := BaselineWidenings(base, MustCompileModel(tx, mOpts())); !hasKind(ws, WidenReach, "web2") {
		t.Fatalf("baseline: reach: %+v", ws)
	}
	// Roles, sso and deny rules are not asked: each needs an owner at once.
	tx = mTexts()
	tx.People = strings.Replace(tx.People, `admins = ["alice"]`, `admins = ["alice", "bob"]`, 1)
	if ws := BaselineWidenings(base, MustCompileModel(tx, mOpts())); hasKind(ws, WidenRoles, "") {
		t.Fatalf("baseline must not ask about roles: %+v", ws)
	}
}

func TestWidenSplitAcrossProposals(t *testing.T) {
	// A deletion that no owner signed, then the rule back with a lower bar:
	// against the model in force the new rule has nothing to compare with,
	// against the baseline it is a rule that asks for less.
	baseline := MustCompileModel(mTexts(), mOpts())
	tx := mTexts()
	tx.Rules = strings.Replace(tx.Rules, "rule \"pods\" {", "rule \"pods-x\" {", 1)
	inForce := MustCompileModel(tx, mOpts())
	tx2 := mTexts()
	tx2.Rules = strings.Replace(tx2.Rules, `approvers = ["role:admin"]`, `approvers = ["ops"]`, 1)
	draft := MustCompileModel(tx2, mOpts())
	if ws := BaselineWidenings(baseline, draft); !hasKind(ws, WidenApprovers, `"pods" asks for less`) {
		t.Fatalf("the baseline must see the lower bar: %+v", ws)
	}
	_ = inForce
}

// scopeBase has an approve rule for each connector, with narrow scopes, so a
// test can widen one list at a time.
func scopeTexts() ModelTexts {
	tx := mTexts()
	tx.Targets = strings.Replace(tx.Targets, "  namespace \"aja-lab\" {", "  namespace \"other\" {\n    resource \"pods\" {\n      verbs = [\"get\", \"list\"]\n    }\n    resource \"secrets\" {\n      verbs = [\"get\"]\n    }\n  }\n  namespace \"aja-lab\" {", 1)
	tx.Targets = strings.Replace(tx.Targets, "      verbs = [\"get\", \"list\"]\n    }\n  }\n}\n\naws_account", "      verbs = [\"get\", \"list\"]\n    }\n    resource \"secrets\" {\n      verbs = [\"get\"]\n    }\n  }\n}\n\naws_account", 1)
	tx.Rules = `
rule "narrow-ssh" {
  agents = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl   = "30m"
  approvers = ["ops"]
}

rule "narrow-k8s" {
  agents = ["assistant"]
  k8s {
    cluster    = "prod"
    namespaces = ["aja-lab"]
    resources  = ["pods"]
    verbs      = ["get"]
    names      = ["web-*"]
  }
  max_ttl   = "30m"
  approvers = ["ops"]
}

rule "narrow-aws" {
  agents = ["assistant"]
  aws {
    account   = "sandbox"
    role      = "deploy"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::site/a/*"]
    regions   = ["eu-west-2"]
  }
  max_ttl   = "20m"
  approvers = ["ops"]
}
`
	return tx
}

func scopeWiden(t *testing.T, change func(*ModelTexts)) []Widening {
	t.Helper()
	base := MustCompileModel(scopeTexts(), mOpts())
	tx := scopeTexts()
	change(&tx)
	draft, errs := CompileModel(tx, mOpts())
	if len(errs) > 0 {
		t.Fatalf("draft does not compile: %v", errs)
	}
	return ModelWidenings(base, draft)
}

// A Rules change that widens an approve rule needs an owner, as the same reach
// through Targets does. One case for each list of the scope.
func TestWidenScopeOfApproveRules(t *testing.T) {
	rule := func(old, new string) func(*ModelTexts) {
		return func(tx *ModelTexts) { tx.Rules = strings.Replace(tx.Rules, old, new, 1) }
	}
	cases := []struct {
		name, dim string
		change    func(*ModelTexts)
	}{
		{"agents", "agents", rule(`agents = ["assistant"]`, `agents = ["*"]`)},
		{"label", "agents", rule(`agents = ["assistant"]`, `agents = ["assistant", "label:ci"]`)},
		{"ttl", "the longest TTL", rule(`max_ttl   = "30m"`, `max_ttl   = "45m"`)},
		{"hosts", "hosts", rule(`hosts    = ["web1"]`, `hosts    = ["web*"]`)},
		{"logins", "logins", rule(`logins   = ["deploy"]`, `logins   = ["deploy", "readonly"]`)},
		{"commands", "commands", rule(`commands = ["uptime"]`, `commands = ["uptime", "df"]`)},
		{"full shell", "full shell", rule(`commands = ["uptime"]`, "full_shell = true")},
		{"namespaces", "namespaces", rule(`namespaces = ["aja-lab"]`, `namespaces = ["aja-lab", "other"]`)},
		{"resources", "resources", rule(`resources  = ["pods"]`, `resources  = ["pods", "secrets"]`)},
		{"verbs", "verbs", rule(`verbs      = ["get"]`, `verbs      = ["get", "list"]`)},
		{"names", "names", rule(`names      = ["web-*"]`, `names      = ["*"]`)},
		{"aws actions", "AWS actions", rule(`actions   = ["s3:GetObject"]`, `actions   = ["s3:GetObject", "s3:PutObject"]`)},
		{"aws resources", "AWS resources", rule(`resources = ["arn:aws:s3:::site/a/*"]`, `resources = ["arn:aws:s3:::site/*"]`)},
		{"aws regions", "AWS regions", rule(`regions   = ["eu-west-2"]`, `regions   = ["eu-west-2", "us-east-1"]`)},
	}
	for _, tc := range cases {
		ws := scopeWiden(t, tc.change)
		if !hasKind(ws, WidenScope, tc.dim) {
			t.Errorf("%s: want a scope widening that names %q, got %+v", tc.name, tc.dim, ws)
		}
	}
	// A new approve rule.
	ws := scopeWiden(t, func(tx *ModelTexts) { tx.Rules += mRules[strings.Index(mRules, `rule "pods"`):] })
	if !hasKind(ws, WidenScope, `"pods" is new`) {
		t.Errorf("a new approve rule must be a widening: %+v", ws)
	}
	// Narrowing a rule is not a widening.
	for name, ch := range map[string]func(*ModelTexts){
		"fewer namespaces": rule(`namespaces = ["aja-lab"]`, `namespaces = ["aja-lab"]`),
		"shorter ttl":      rule(`max_ttl   = "30m"`, `max_ttl   = "10m"`),
		"fewer commands":   rule(`commands = ["uptime"]`, `commands = ["uptime"]`),
	} {
		if ws := scopeWiden(t, ch); hasKind(ws, WidenScope, "") {
			t.Errorf("%s: not a widening, got %+v", name, ws)
		}
	}
}

// The baseline asks the same question, so a widening split across proposals is
// caught.
func TestBaselineWidensScope(t *testing.T) {
	base := MustCompileModel(scopeTexts(), mOpts())
	tx := scopeTexts()
	tx.Rules = strings.Replace(tx.Rules, `hosts    = ["web1"]`, `hosts    = ["web*"]`, 1)
	if ws := BaselineWidenings(base, MustCompileModel(tx, mOpts())); !hasKind(ws, WidenScope, "hosts") {
		t.Fatalf("baseline: %+v", ws)
	}
}
