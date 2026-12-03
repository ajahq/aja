package policy

import (
	"strings"
	"testing"
)

// A quorum of policy approvers may not lower the bar of every later
// decision without an owner. A proposal needs the signature of an owner when
// it weakens who approves, compared with the policy in force:
//
//   - it adds a member or an agent to a group that is an approver group
//     (used as approvers by an approve rule, or listed in
//     settings.policy_approvers);
//   - it lowers the approvals of an approve rule, or adds a group to the
//     rule's approvers;
//   - it adds a group to settings.policy_approvers, lowers
//     policy_approvals, or changes two_person from true (explicit or the
//     default of a policy with a roles block) to false.
//
// Raising the bar never needs an owner. The deny rules are the other half
// of the same rule (a deny rule that is removed or narrowed needs an owner
// too): that part is PreapprovalWidened, and owner_test.go covers it.

// quorumPolicy is the policy in force: gracie owns it, the quorum is one
// member of ops (gracie, alice, bob), and web-access needs one approval of
// ops.
const quorumPolicy = `
group "ops" {
  members = ["gracie", "alice", "bob"]
}

group "auditors" {
  members = ["carol"]
}

roles {
  owners = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-access" {
  agents    = ["*"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`

// quorumPolicyRuleApprover is a policy whose rule is approved by the
// "reviewers" group alone: the group is an approver group of a rule, but
// it is not listed in settings.policy_approvers.
const quorumPolicyRuleApprover = `
group "ops" {
  members = ["gracie", "alice", "bob"]
}

group "reviewers" {
  members = ["carol", "dave"]
}

roles {
  owners = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-access" {
  agents    = ["*"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl   = "1h"
  approvers = ["reviewers"]
  approvals = 1
}
`

// quorumPolicyNoRoles is the same policy without a roles block: there is no
// owner at all, and the two-person rule is off by
// default.
const quorumPolicyNoRoles = `
group "ops" {
  members = ["gracie", "alice", "bob"]
}

group "auditors" {
  members = ["carol"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-access" {
  agents    = ["*"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`

// quorumWideRule is the policy in force with an approve rule that governs
// every web host and asks for two approvals: the requests it governs need
// two approvals.
const quorumWideRule = `
group "ops" {
  members = ["gracie", "alice", "bob"]
}

roles {
  owners = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-access" {
  agents    = ["*"]
  ssh {
    hosts    = ["web*"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 2
}
`

// quorumWideAndNarrowRules is the policy in force with two approve rules:
// one that governs every web host (two approvals) and one that governs the
// host web2 alone (one approval). A request for web2 matches both rules,
// and the evaluator asks for every rule that matches (eval.go), so it needs
// two approvals.
const quorumWideAndNarrowRules = `
group "ops" {
  members = ["gracie", "alice", "bob"]
}

roles {
  owners = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-access" {
  agents    = ["*"]
  ssh {
    hosts    = ["web*"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 2
}

rule "web-access-2" {
  agents    = ["*"]
  ssh {
    hosts    = ["web2"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`

// quorumNarrowRule is the draft that keeps only the narrow rule of
// quorumWideAndNarrowRules: the requests the wide rule governed and the
// narrow rule does not cover are no longer governed at all, and the
// requests of web2 need one approval instead of two.
const quorumNarrowRule = `
group "ops" {
  members = ["gracie", "alice", "bob"]
}

roles {
  owners = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-access-2" {
  agents    = ["*"]
  ssh {
    hosts    = ["web2"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`

// quorumWideRuleSplit returns the policy in force with the wide rule split
// in two: the first rule keeps the name of the wide rule and the host web1,
// the second rule is a new rule for the host web2 that asks for the given
// number of approvals.
func quorumWideRuleSplit(name string, approvals int) string {
	out := strings.Replace(quorumWideRule, `hosts    = ["web*"]`, `hosts    = ["web1"]`, 1)
	return out + `
rule "` + name + `" {
  agents    = ["*"]
  ssh {
    hosts    = ["web2"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = ` + itoa(approvals) + `
}
`
}

func TestApproverAuthorityWeakened(t *testing.T) {
	cases := []struct {
		name    string
		current string
		draft   string
		want    bool
		// approverAgent compiles the texts with the agent "assistant" as an
		// approver agent: an agent may be a member of a rule approver
		// group (only the teams of settings.policy_approvers refuse them).
		approverAgent bool
	}{
		// Bullet 1: a member or an agent is added to an approver group.
		// The policy language forbids agents in the teams of
		// settings.policy_approvers (schema.go, agents_cannot_approve_policy),
		// so the agent case is tested on a rule-approver group: the policy in
		// force has no settings block at all (quorumPolicyNoApprovers), and
		// the draft adds the agent to the rule-approver group (withAgent).
		// The code checks the agents list of the approver groups of the
		// draft too, so the untestable case is covered as well (fail closed).
		{
			name:    "a member is added to the policy_approvers group",
			current: quorumPolicy,
			draft:   addMember(quorumPolicy, "ops", "dave"),
			want:    true,
		},
		{
			name:    "an agent is added to a group used as rule approvers",
			current: quorumPolicyNoApprovers,
			draft:   withAgent(quorumPolicy, "ops", "assistant"),
			want:    true,

			approverAgent: true,
		},
		{
			name:    "a member is added to a group used as rule approvers only",
			current: quorumPolicyRuleApprover,
			draft:   addMember(quorumPolicyRuleApprover, "reviewers", "erin"),
			want:    true,
		},
		{
			name:    "a group added to settings.policy_approvers in the draft gains a member",
			current: quorumPolicy,
			draft:   addMember(withSetting(quorumPolicy, "policy_approvers", `["ops", "auditors"]`), "auditors", "dave"),
			want:    true,
		},

		// A group that is not an approver group.
		{
			name:    "a member is added to a group that is not an approver group",
			current: quorumPolicy,
			draft:   addMember(quorumPolicy, "auditors", "dave"),
			want:    false,
		},
		{
			name:    "a member is removed from the policy_approvers group",
			current: quorumPolicy,
			draft: `
group "ops" {
  members = ["gracie", "alice"]
}

group "auditors" {
  members = ["carol"]
}

roles {
  owners = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-access" {
  agents    = ["*"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`,
			want: false,
		},
		{
			name:    "a member is removed from a group used as rule approvers only",
			current: quorumPolicyRuleApprover,
			draft:   removeMember(quorumPolicyRuleApprover, "reviewers", "dave"),
			want:    false,
		},

		// Bullet 2: the rule approvals are lowered, or the rule's approvers
		// gain a group.
		{
			name:    "the rule approvals are lowered",
			current: withRuleApprovals(quorumPolicy, 2),
			draft:   quorumPolicy,
			want:    true,
		},
		{
			name:    "a group is added to the rule's approvers",
			current: quorumPolicy,
			draft:   withRuleApprovers(quorumPolicy, `["ops", "auditors"]`),
			want:    true,
		},

		// A rule that is split in two: the rule of the policy in force
		// governs requests that the draft covers with two rules, and the
		// one that asks for less lowers the bar for the requests it still
		// governs. The name of a rule is a label, so the name the first
		// part keeps must not hide it.
		{
			name:    "the rule is split in two and the second part asks for less",
			current: quorumWideRule,
			draft:   quorumWideRuleSplit("web-access-2", 1),
			want:    true,
		},
		{
			name:    "the rule is split in two and the second part is renamed too",
			current: quorumWideRule,
			draft:   quorumWideRuleSplit("web-other", 1),
			want:    true,
		},
		{
			name:    "the rule is split in two and the second part asks for the same",
			current: quorumWideRule,
			draft:   quorumWideRuleSplit("web-access-2", 2),
			want:    false,
		},
		{
			name:    "the rule is split in two and the second part asks for more",
			current: quorumWideRule,
			draft:   quorumWideRuleSplit("web-access-2", 3),
			want:    false,
		},
		{
			name:    "two rules are merged into one that asks for less",
			current: quorumWideAndNarrowRules,
			draft:   quorumNarrowRule,
			want:    true,
		},

		// Strengthening the rule.
		{
			name:    "a group is removed from the rule's approvers",
			current: withRuleApprovers(quorumPolicy, `["ops", "auditors"]`),
			draft:   quorumPolicy,
			want:    false,
		},
		{
			name:    "the rule approvals are raised",
			current: quorumPolicy,
			draft:   withRuleApprovals(quorumPolicy, 2),
			want:    false,
		},

		// A renamed rule is the same rule: the name of a rule is a label
		// (the evaluator picks the rules by scope and copies the
		// approvals into the requirement), so a rename must not hide a
		// lowering of the bar.
		{
			name:    "the approve rule is renamed and its approvals are lowered",
			current: withRuleApprovals(quorumPolicy, 2),
			draft:   renameRule(quorumPolicy, "web-access", "web-access-2"),
			want:    true,
		},
		{
			name:    "the approve rule is renamed and a group is added to its approvers",
			current: quorumPolicy,
			draft:   renameRule(withRuleApprovers(quorumPolicy, `["ops", "auditors"]`), "web-access", "web-access-2"),
			want:    true,
		},
		{
			name:    "the approve rule is renamed with another scope and its approvals are lowered",
			current: withRuleApprovals(quorumPolicy, 2),
			draft:   renameRule(withRuleHosts(withRuleApprovals(quorumPolicy, 1), `["web2"]`), "web-access", "web-access-2"),
			want:    true,
		},
		{
			name:    "the approve rule is renamed and its bar is kept",
			current: quorumPolicy,
			draft:   renameRule(quorumPolicy, "web-access", "web-access-2"),
			want:    false,
		},
		{
			name:    "a new approve rule for requests no rule governs",
			current: quorumPolicy,
			draft:   addRule(quorumPolicy, quorumNewRule),
			want:    false,
		},

		// Bullet 3: the settings of the policy approval are weakened.
		{
			name:    "a new group is added to settings.policy_approvers",
			current: quorumPolicy,
			draft:   withSetting(quorumPolicy, "policy_approvers", `["ops", "auditors"]`),
			want:    true,
		},
		{
			name:    "policy_approvals is lowered",
			current: withSetting(quorumPolicy, "policy_approvals", "2"),
			draft:   quorumPolicy,
			want:    true,
		},
		{
			name:    "two_person is turned off explicitly (it was true by default)",
			current: quorumPolicy,
			draft:   withSetting(quorumPolicy, "two_person", "false"),
			want:    true,
		},
		{
			name:    "two_person is turned off explicitly (it was true explicitly)",
			current: withSetting(quorumPolicy, "two_person", "true"),
			draft:   withSetting(quorumPolicy, "two_person", "false"),
			want:    true,
		},

		// Strengthening the settings.
		{
			name:    "a group is removed from settings.policy_approvers",
			current: withSetting(quorumPolicy, "policy_approvers", `["ops", "auditors"]`),
			draft:   quorumPolicy,
			want:    false,
		},
		{
			name:    "policy_approvals is raised",
			current: quorumPolicy,
			draft:   withSetting(quorumPolicy, "policy_approvals", "2"),
			want:    false,
		},
		{
			name:    "two_person is turned on (it was false by default)",
			current: quorumPolicyNoRoles,
			draft:   withSetting(quorumPolicyNoRoles, "two_person", "true"),
			want:    false,
		},
		{
			name:    "two_person is turned on (it was false explicitly)",
			current: withSetting(quorumPolicy, "two_person", "false"),
			draft:   withSetting(quorumPolicy, "two_person", "true"),
			want:    false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			compile := compileOwner
			if c.approverAgent {
				// The texts name an agent in an approver group; the ceilings
				// of that case allow it (the agent has an approver key).
				compile = func(t *testing.T, src string) *Policy {
					t.Helper()
					f := mustParse(t, src)
					ceil := ownerCeilings()
					ceil.ApproverAgents = []string{"assistant"}
					p, errs := Compile(f, ceil)
					if len(errs) != 0 {
						t.Fatalf("compile errors: %v", errs)
					}
					return p
				}
			}
			current := compile(t, c.current)
			draft := compile(t, c.draft)
			if got := ApproverAuthorityWeakened(current, draft); got != c.want {
				t.Errorf("ApproverAuthorityWeakened = %v, want %v", got, c.want)
			}
		})
	}
}

// TestApproverAuthorityWeakenedUnchanged: the same policy is not a
// weakening.
func TestApproverAuthorityWeakenedUnchanged(t *testing.T) {
	for _, c := range []struct{ name, src string }{
		{name: "with roles", src: quorumPolicy},
		{name: "without roles", src: quorumPolicyNoRoles},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := compileOwner(t, c.src)
			if ApproverAuthorityWeakened(p, p) {
				t.Error("ApproverAuthorityWeakened = true, want false (unchanged)")
			}
		})
	}
}

// addMember adds who to the member list of the named group in src.
func addMember(src, group, who string) string {
	open := "group \"" + group + "\" {\n"
	j := indexOfFrom(src, "]", indexOfFrom(src, "members = [", indexOfFrom(src, open, 0)))
	return src[:j] + `, "` + who + `"` + src[j:]
}

// removeMember removes who from the member list of the named group in src.
func removeMember(src, group, who string) string {
	open := "group \"" + group + "\" {\n"
	i := indexOfFrom(src, "members = [", indexOfFrom(src, open, 0))
	j := indexOfFrom(src, "]", i)
	list := src[i+len("members = [") : j]
	names := strings.Split(list, ", ")
	kept := make([]string, 0, len(names))
	for _, n := range names {
		if n != `"`+who+`"` {
			kept = append(kept, n)
		}
	}
	return src[:i+len("members = [")] + strings.Join(kept, ", ") + src[j:]
}

// withAgent adds an agents list to the named group in src (the group must
// have no agents list yet), and removes the whole settings block when it
// names the group in policy_approvers: the policy language forbids
// agent-bearing groups there, and the draft of the agent case must compile
// (the policy in force, quorumPolicyNoApprovers, has no settings block).
func withAgent(src, group, agent string) string {
	open := "group \"" + group + "\" {\n"
	start := indexOfFrom(src, open, 0)
	start += len(open)
	close := "\n}"
	end := indexOfFrom(src, close, start)
	if end < 0 {
		panic("group not found: " + group)
	}
	if strings.Contains(src[start:end], "agents = ") {
		panic("group already has an agents list: " + group)
	}
	out := src[:end] + "\n  agents = [\"" + agent + "\"]" + src[end:]
	return removeSettingsIfNamesGroup(out, group)
}

// removeSettingsIfNamesGroup removes the whole settings block of src when
// its policy_approvers list names exactly g.
func removeSettingsIfNamesGroup(src, group string) string {
	list := "  policy_approvers = [\"" + group + "\"]\n"
	if i := indexOfFrom(src, list, 0); i < 0 {
		return src
	}
	start := indexOfFrom(src, "\nsettings {\n", 0)
	if start < 0 {
		return src
	}
	end := indexOfFrom(src, "\n}", start+len("\nsettings {\n"))
	return src[:start] + src[end+len("\n}"):]
}

// quorumPolicyNoApprovers is quorumPolicy with the settings block left
// out: it has no policy-approval quorum at all, so any group can carry an
// agent. It is the policy in force for the agent case of bullet 1.
const quorumPolicyNoApprovers = `
group "ops" {
  members = ["gracie", "alice", "bob"]
}

group "auditors" {
  members = ["carol"]
}

roles {
  owners = ["gracie"]
}

rule "web-access" {
  agents    = ["*"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`

// withSetting replaces the named setting line of the settings block of src
// (when it has one) or, for a new setting, replaces the
// "policy_approvers" line with the new line plus the original one.
func withSetting(src, name, value string) string {
	old := "  " + name + " = "
	j := indexOfFrom(src, old, 0)
	if j < 0 {
		anchor := "  policy_approvers = [\"ops\"]\n"
		k := indexOfFrom(src, anchor, 0)
		return src[:k] + "  " + name + " = " + value + "\n" + src[k:]
	}
	k := indexOfFrom(src, "\n", j)
	return src[:j] + "  " + name + " = " + value + src[k:]
}

// withRuleApprovals replaces the approvals of the (single) approve rule in
// src. The search starts at the rule block: the settings block writes
// "policy_approvals", whose line ends with "approvals = " too.
func withRuleApprovals(src string, n int) string {
	i := indexOfFrom(src, "approvals = ", ruleStart(src))
	j := indexOfFrom(src, "\n", i)
	return src[:i+len("approvals = ")] + itoa(n) + src[j:]
}

// withRuleApprovers replaces the approvers of the (single) approve rule in
// src. The search starts at the rule block: the settings block writes
// "policy_approvers", whose line ends with "approvers = " too.
func withRuleApprovers(src, list string) string {
	i := indexOfFrom(src, "approvers = ", ruleStart(src))
	j := indexOfFrom(src, "\n", i)
	return src[:i+len("approvers = ")] + list + src[j:]
}

// renameRule renames the rule of src: the name of a rule is a label, so a
// rename must not hide a change of the bar.
func renameRule(src, old, new string) string {
	out := strings.Replace(src, `rule "`+old+`"`, `rule "`+new+`"`, 1)
	if out == src {
		panic("rule not found: " + old)
	}
	return out
}

// withRuleHosts replaces the hosts of the (single) approve rule of src.
func withRuleHosts(src, hosts string) string {
	i := indexOfFrom(src, `["web1"]`, ruleStart(src))
	if i < 0 {
		panic("no hosts list in the rule")
	}
	j := indexOfFrom(src, "]", i)
	return src[:i] + hosts + src[j+1:]
}

// addRule appends a rule block to src.
func addRule(src, rule string) string {
	return src + "\n" + rule
}

// quorumNewRule is an approve rule for requests that no rule of
// quorumPolicy governs: web-access covers web1 only.
const quorumNewRule = `rule "web2-access" {
  agents    = ["*"]
  ssh {
    hosts    = ["web2"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`

// ruleStart returns the index of the first rule block of src.
func ruleStart(src string) int {
	return indexOfFrom(src, "rule \"", 0)
}

func indexOfFrom(src, sub string, from int) int {
	for i := from; i+len(sub) <= len(src); i++ {
		if src[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
