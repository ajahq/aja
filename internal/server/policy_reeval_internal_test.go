package server

import (
	"github.com/ajahq/aja/internal/policy"
	"strings"
	"testing"
)

// The comparison of an apply (design 3): every test of a "differs" category
// asserts a non-empty reason, every test of an unaffected item asserts "".
// A comparison that is weakened (a field no longer compared) makes the
// matching differs test fail.

const rePeople = `team "ops" {
  members = ["gracie", "alice"]
}

team "sec" {
  members = ["bob"]
}

team "other" {
  members = ["carol"]
}

governance {
  rules_approvers   = ["ops"]
  targets_approvers = ["ops"]
  people_approvers  = ["ops"]
}
`

const reTargets = `limits {
  ssh_max_ttl = "2h"
  k8s_max_ttl = "1h"
}

ssh_host "web1" {
  address   = "10.0.0.5:22"
  host_keys = ["ssh-ed25519 AAAA"]
  logins    = ["deploy"]
}

ssh_host "web2" {
  address   = "10.0.0.6:22"
  host_keys = ["ssh-ed25519 AAAA"]
  logins    = ["deploy"]
}

ssh_host "db1" {
  address   = "10.0.0.7:22"
  host_keys = ["ssh-ed25519 AAAA"]
  logins    = ["deploy"]
}
`

const reRules = `rule "web" {
  agents = ["assistant"]
  ssh {
    hosts      = ["web*"]
    logins     = ["deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
}

rule "db" {
  agents = ["assistant"]
  ssh {
    hosts      = ["db1"]
    logins     = ["deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["sec"]
}
`

func reModel(t *testing.T, change func(*policy.ModelTexts)) *policy.Model {
	t.Helper()
	tx := policy.ModelTexts{People: rePeople, Targets: reTargets, Rules: reRules}
	if change != nil {
		change(&tx)
	}
	m, errs := policy.CompileModel(tx, policy.ModelOptions{Agents: []string{"assistant"}, AWSMaxTTL: 3600})
	if len(errs) > 0 {
		t.Fatalf("compile: %v", errs)
	}
	return m
}

func reSSH(host string) policy.Request {
	return policy.Request{Agent: "assistant", Kind: "ssh", Host: host, Login: "deploy", TTLSeconds: 600, Reason: "x"}
}

func reDiff(t *testing.T, host string, change func(*policy.ModelTexts)) string {
	t.Helper()
	rm := reevalModels{old: reModel(t, nil), new: reModel(t, change)}
	name := "web"
	if host == "db1" {
		name = "db"
	}
	_, why := rm.reevalApproval(reSSH(host), []string{name}, false, true, "ssh", host)
	return why
}

func replaceIn(t *testing.T, text, from, to string) string {
	t.Helper()
	if !strings.Contains(text, from) {
		t.Fatalf("test text has no %q", from)
	}
	return strings.Replace(text, from, to, 1)
}

func TestReevalKeepsWhenIdentical(t *testing.T) {
	for _, host := range []string{"web1", "web2", "db1"} {
		if why := reDiff(t, host, nil); why != "" {
			t.Errorf("%s: unchanged model differs: %s", host, why)
		}
	}
	// A comment-like change of the description does not matter.
	if why := reDiff(t, "web1", func(x *policy.ModelTexts) {
		x.Rules = replaceIn(t, x.Rules, `rule "web" {`, "rule \"web\" {\n  description = \"web access\"")
	}); why != "" {
		t.Errorf("description change differs: %s", why)
	}
}

func TestReevalPersonAddedToUnrelatedTeamKeepsEverything(t *testing.T) {
	add := func(x *policy.ModelTexts) {
		x.People = replaceIn(t, x.People, `members = ["carol"]`, `members = ["carol", "dave"]`)
	}
	for _, host := range []string{"web1", "web2", "db1"} {
		if why := reDiff(t, host, add); why != "" {
			t.Errorf("%s: %s", host, why)
		}
	}
	rm := reevalModels{old: reModel(t, nil), new: reModel(t, add)}
	if why := rm.charterDiff([]string{"web", "db"}); why != "" {
		t.Errorf("charter: %s", why)
	}
}

func TestReevalApproverTeamMembershipChangeCancels(t *testing.T) {
	// A person added to the approver team of rule web: web differs, db does not.
	add := func(x *policy.ModelTexts) {
		x.People = replaceIn(t, x.People, `members = ["gracie", "alice"]`, `members = ["gracie", "alice", "erin"]`)
	}
	if why := reDiff(t, "web1", add); why == "" {
		t.Error("a new approver of rule web did not differ")
	}
	if why := reDiff(t, "db1", add); why != "" {
		t.Errorf("rule db changed by the ops team: %s", why)
	}
	rm := reevalModels{old: reModel(t, nil), new: reModel(t, add)}
	if rm.charterDiff([]string{"web"}) == "" {
		t.Error("charter under rule web kept after its approver team changed")
	}
	if why := rm.charterDiff([]string{"db"}); why != "" {
		t.Errorf("charter under rule db: %s", why)
	}
	// A member removed: the request stays (the caller drops the approval of
	// the person who left), but a standing approval or charter does not.
	rem := func(x *policy.ModelTexts) {
		x.People = replaceIn(t, x.People, `members = ["gracie", "alice"]`, `members = ["gracie"]`)
	}
	if why := reDiff(t, "web1", rem); why != "" {
		t.Errorf("a removed approver cancelled the request: %s", why)
	}
	rmm := reevalModels{old: reModel(t, nil), new: reModel(t, rem)}
	if _, why := rmm.reevalApproval(reSSH("web1"), []string{"web"}, false, false, "ssh", "web1"); why == "" {
		t.Error("a removed approver kept a standing approval")
	}
	if rmm.charterDiff([]string{"web"}) == "" {
		t.Error("a removed approver kept a charter")
	}
	// A swap (one leaves, another joins) is not a shrink.
	swap := func(x *policy.ModelTexts) {
		x.People = replaceIn(t, x.People, `members = ["gracie", "alice"]`, `members = ["gracie", "erin"]`)
	}
	if why := reDiff(t, "web1", swap); why == "" {
		t.Error("a swapped approver did not differ")
	}
}

func TestReevalRuleApproversChangeCancelsOnlyThatRule(t *testing.T) {
	change := func(x *policy.ModelTexts) {
		x.Rules = replaceIn(t, x.Rules, `approvers = ["ops"]`, `approvers = ["sec"]`)
	}
	if why := reDiff(t, "web1", change); why == "" {
		t.Error("changed approvers of rule web did not differ")
	}
	if why := reDiff(t, "db1", change); why != "" {
		t.Errorf("rule db: %s", why)
	}
	// Another team with the same people is another approver entry: a different
	// requirement (the request is cancelled).
	same := func(x *policy.ModelTexts) {
		x.People = x.People + "\nteam \"ops2\" {\n  members = [\"gracie\", \"alice\"]\n}\n"
		x.Rules = replaceIn(t, x.Rules, `approvers = ["ops"]`, `approvers = ["ops2"]`)
	}
	if why := reDiff(t, "web1", same); why == "" {
		t.Error("changed approver entries did not differ")
	}
	// Fewer entries (a subset of the people) is still a different requirement.
	fewer := func(x *policy.ModelTexts) {
		x.Rules = replaceIn(t, x.Rules, `approvers = ["sec"]`, `approvers = ["sec", "ops"]`)
	}
	if why := reDiff(t, "db1", fewer); why == "" {
		t.Error("more approver entries did not differ")
	}
}

func TestReevalApprovalsCountChangeCancels(t *testing.T) {
	change := func(x *policy.ModelTexts) {
		x.Rules = replaceIn(t, x.Rules, `approvers = ["ops"]`, "approvers = [\"ops\"]\n  approvals = 2")
	}
	if why := reDiff(t, "web1", change); why == "" {
		t.Error("approvals count change did not differ")
	}
}

func TestReevalMaxTTLChangeCancels(t *testing.T) {
	for _, to := range []string{"30m", "2h"} {
		change := func(x *policy.ModelTexts) {
			x.Rules = replaceIn(t, x.Rules, `max_ttl   = "1h"`, `max_ttl   = "`+to+`"`)
		}
		if why := reDiff(t, "web1", change); why == "" {
			t.Errorf("max_ttl 1h -> %s did not differ", to)
		}
	}
	// Lowered below the request's own ttl: no longer allowed.
	rm := reevalModels{old: reModel(t, nil), new: reModel(t, func(x *policy.ModelTexts) {
		x.Rules = replaceIn(t, x.Rules, `max_ttl   = "1h"`, `max_ttl   = "5m"`)
	})}
	if _, why := rm.reevalApproval(reSSH("web1"), []string{"web"}, false, false, "ssh", "web1"); why == "" {
		t.Error("ttl above the new bound did not differ")
	}
	// A connector limit change differs for that kind.
	if why := reDiff(t, "web1", func(x *policy.ModelTexts) {
		x.Targets = replaceIn(t, x.Targets, `ssh_max_ttl = "2h"`, `ssh_max_ttl = "3h"`)
	}); why == "" {
		t.Error("ssh_max_ttl change did not differ")
	}
}

func TestReevalTargetRemovedOrChanged(t *testing.T) {
	rmWeb2 := func(x *policy.ModelTexts) {
		x.Targets = replaceIn(t, x.Targets, "ssh_host \"web2\" {\n  address   = \"10.0.0.6:22\"\n  host_keys = [\"ssh-ed25519 AAAA\"]\n  logins    = [\"deploy\"]\n}\n", "")
	}
	if why := reDiff(t, "web2", rmWeb2); why == "" {
		t.Error("a removed target did not differ")
	}
	// The set of hosts rule web reaches changed, so web1 differs too.
	if why := reDiff(t, "web1", rmWeb2); why == "" {
		t.Error("web1 kept although the set of hosts of its rule changed")
	}
	if why := reDiff(t, "db1", rmWeb2); why != "" {
		t.Errorf("db1 changed by the removal of web2: %s", why)
	}
	chg := func(x *policy.ModelTexts) {
		x.Targets = replaceIn(t, x.Targets, `10.0.0.5:22`, `10.0.0.9:22`)
	}
	if why := reDiff(t, "web1", chg); why == "" {
		t.Error("a changed target did not differ")
	}
	// web2 is under the same rule as web1 (the rule reaches a changed target).
	if why := reDiff(t, "web2", chg); why == "" {
		t.Error("web2 kept although a target its rule reaches changed")
	}
	if why := reDiff(t, "db1", chg); why != "" {
		t.Errorf("db1: %s", why)
	}
	// Narrowed logins of the target is a changed ceiling.
	login := func(x *policy.ModelTexts) {
		x.Targets = replaceIn(t, x.Targets, `address   = "10.0.0.7:22"
  host_keys = ["ssh-ed25519 AAAA"]
  logins    = ["deploy"]`, `address   = "10.0.0.7:22"
  host_keys = ["ssh-ed25519 AAAA"]
  logins    = ["deploy", "readonly"]`)
	}
	if why := reDiff(t, "db1", login); why == "" {
		t.Error("a changed ceiling did not differ")
	}
}

func TestReevalRuleRemovedOrAddedOrDeniedCancels(t *testing.T) {
	if why := reDiff(t, "web1", func(x *policy.ModelTexts) {
		x.Rules = x.Rules[strings.Index(x.Rules, `rule "db"`):]
		x.Rules = strings.Replace(x.Rules, `hosts      = ["db1"]`, `hosts      = ["db1", "web*"]`, 1)
	}); why == "" {
		t.Error("the rule of the requirement removed did not differ")
	}
	// A new approve rule that also covers the request adds a requirement.
	if why := reDiff(t, "web1", func(x *policy.ModelTexts) {
		x.Rules = replaceIn(t, x.Rules, `hosts      = ["db1"]`, `hosts      = ["db1", "web1"]`)
	}); why == "" {
		t.Error("an added requirement did not differ")
	}
	// A deny rule.
	if why := reDiff(t, "web1", func(x *policy.ModelTexts) {
		x.Rules += "\nrule \"no-web1\" {\n  decision = \"deny\"\n  agents   = [\"*\"]\n  ssh {\n    hosts = [\"web1\"]\n  }\n}\n"
	}); why == "" {
		t.Error("a deny rule did not differ")
	}
	// An allow rule that now pre-approves.
	rmAllow := reevalModels{old: reModel(t, nil), new: reModel(t, func(x *policy.ModelTexts) {
		x.Rules = "rule \"web-allow\" {\n  decision = \"allow\"\n  agents   = [\"assistant\"]\n  ssh {\n    hosts    = [\"web1\"]\n    logins   = [\"deploy\"]\n    commands = [\"uptime\"]\n  }\n  max_ttl = \"10m\"\n}\n\n" + x.Rules
	})}
	cmd := reSSH("web1")
	cmd.Command, cmd.HasCommand = "uptime", true
	if _, why := rmAllow.reevalApproval(cmd, []string{"web"}, false, false, "ssh", "web1"); why == "" {
		t.Error("an allow rule did not differ")
	}
	// The reason pattern of the request no longer matches.
	if why := reDiff(t, "web1", func(x *policy.ModelTexts) {
		x.Rules = "settings {\n  reason_pattern = \"^TICKET-\"\n}\n\n" + x.Rules
	}); why == "" {
		t.Error("a reason pattern the reason fails did not differ")
	}
}

func TestReevalStandingReasonAndRuleChanges(t *testing.T) {
	pattern := func(x *policy.ModelTexts) {
		x.Rules = "settings {\n  reason_pattern = \"^TICKET-\"\n}\n\n" + x.Rules
	}
	rm := reevalModels{old: reModel(t, nil), new: reModel(t, pattern)}
	req := reSSH("web1")
	req.Reason = ""
	if _, why := rm.reevalApproval(req, []string{"web"}, true, false, "ssh", "web1"); why == "" {
		t.Error("standing approval kept after a reason pattern was added")
	}
	rm = reevalModels{old: reModel(t, nil), new: reModel(t, func(x *policy.ModelTexts) {
		x.Rules = replaceIn(t, x.Rules, `approvers = ["ops"]`, `approvers = ["sec"]`)
	})}
	if _, why := rm.reevalApproval(req, []string{"web"}, true, false, "ssh", "web1"); why == "" {
		t.Error("standing approval kept after its approvers changed")
	}
	// A rule that is not in the old model cannot be compared.
	if _, why := rm.reevalApproval(req, []string{"gone"}, true, false, "ssh", "web1"); why == "" {
		t.Error("unknown rule name compared")
	}
	if _, why := rm.reevalApproval(req, nil, true, false, "ssh", "web1"); why == "" {
		t.Error("no rule names compared")
	}
	if _, why := (reevalModels{}).reevalApproval(req, []string{"web"}, true, false, "ssh", "web1"); why == "" {
		t.Error("nil models compared")
	}
}

func TestReevalCharter(t *testing.T) {
	old := reModel(t, nil)
	diff := func(change func(*policy.ModelTexts), rules ...string) string {
		return reevalModels{old: old, new: reModel(t, change)}.charterDiff(rules)
	}
	if why := diff(nil, "web", "db"); why != "" {
		t.Errorf("unchanged: %s", why)
	}
	if diff(nil) == "" {
		t.Error("charter with no rules kept")
	}
	if diff(nil, "gone") == "" {
		t.Error("charter of an unknown rule kept")
	}
	// Rule definition: ttl and hosts each cancel only the charter of that rule.
	ttl := func(x *policy.ModelTexts) { x.Rules = replaceIn(t, x.Rules, `max_ttl   = "1h"`, `max_ttl   = "30m"`) }
	if diff(ttl, "web") == "" {
		t.Error("lowered max_ttl kept the charter")
	}
	if diff(ttl, "db") != "" {
		t.Error("max_ttl of web cancelled the charter of db")
	}
	hosts := func(x *policy.ModelTexts) {
		x.Rules = replaceIn(t, x.Rules, `hosts      = ["web*"]`, `hosts      = ["web1"]`)
	}
	if diff(hosts, "web") == "" {
		t.Error("changed hosts kept the charter")
	}
	// Targets: the removal of web2 revokes the charter whose rule reaches it.
	rm := func(x *policy.ModelTexts) {
		x.Targets = replaceIn(t, x.Targets, "ssh_host \"web2\" {\n  address   = \"10.0.0.6:22\"\n  host_keys = [\"ssh-ed25519 AAAA\"]\n  logins    = [\"deploy\"]\n}\n", "")
	}
	if diff(rm, "web") == "" {
		t.Error("charter kept after a target its rule reaches was removed")
	}
	if why := diff(rm, "db"); why != "" {
		t.Errorf("charter of db: %s", why)
	}
	// Reason pattern.
	pat := func(x *policy.ModelTexts) { x.Rules = "settings {\n  reason_pattern = \"^T-\"\n}\n\n" + x.Rules }
	if diff(pat, "web") == "" {
		t.Error("reason pattern change kept the charter")
	}
	// Approver team resolves to different people.
	team := func(x *policy.ModelTexts) {
		x.People = replaceIn(t, x.People, `members = ["bob"]`, `members = ["bob", "frank"]`)
	}
	if diff(team, "db") == "" {
		t.Error("approver team change kept the charter")
	}
	if why := diff(team, "web"); why != "" {
		t.Errorf("charter of web: %s", why)
	}
	if (reevalModels{}).charterDiff([]string{"web"}) == "" {
		t.Error("nil models compared")
	}
}

const reNewHost = "\nssh_host \"web9\" {\n  address   = \"10.0.0.9:22\"\n  host_keys = [\"ssh-ed25519 AAAA\"]\n  logins    = [\"deploy\"]\n}\n"

func TestReevalTargetAddedToGlobDiffers(t *testing.T) {
	add := func(x *policy.ModelTexts) { x.Targets += reNewHost }
	old := reModel(t, nil)
	rm := reevalModels{old: old, new: reModel(t, add)}
	if rm.charterDiff([]string{"web"}) == "" {
		t.Error("charter kept although a host joined the glob of its rule")
	}
	if why := rm.charterDiff([]string{"db"}); why != "" {
		t.Errorf("charter of db: %s", why)
	}
	if _, why := rm.reevalApproval(reSSH("web1"), []string{"web"}, true, false, "ssh", "web1"); why == "" {
		t.Error("standing approval kept although a host joined the glob of its rule")
	}
	if why := reDiff(t, "web1", add); why == "" {
		t.Error("request kept although a host joined the glob of its rule")
	}
	if why := reDiff(t, "db1", add); why != "" {
		t.Errorf("db1: %s", why)
	}
}

func TestReevalReasonAndSettingsChanges(t *testing.T) {
	withPattern := func(pat string) func(*policy.ModelTexts) {
		return func(x *policy.ModelTexts) {
			if pat != "" {
				x.Rules = "settings {\n  reason_pattern = \"" + pat + "\"\n}\n\n" + x.Rules
			}
		}
	}
	oldM := reModel(t, withPattern("^INC-"))
	req := reSSH("web1")
	req.Reason = ""
	for name, change := range map[string]func(*policy.ModelTexts){
		"removed": withPattern(""),
		"changed": withPattern("^T-"),
		"rule": func(x *policy.ModelTexts) {
			x.Rules = replaceIn(t, withPatternText(x.Rules, "^INC-"), `rule "web" {`, "rule \"web\" {\n  reason_pattern = \".*\"")
		},
	} {
		rm := reevalModels{old: oldM, new: reModel(t, change)}
		if _, why := rm.reevalApproval(req, []string{"web"}, true, false, "ssh", "web1"); why == "" {
			t.Errorf("standing approval kept after the reason pattern was %s", name)
		}
	}
	same := reevalModels{old: oldM, new: reModel(t, withPattern("^INC-"))}
	if _, why := same.reevalApproval(req, []string{"web"}, true, false, "ssh", "web1"); why != "" {
		t.Errorf("unchanged pattern: %s", why)
	}
	// Approval window and two-person rule: any change differs.
	win := reevalModels{old: reModel(t, nil), new: reModel(t, func(x *policy.ModelTexts) {
		x.Rules = "settings {\n  approval_window = \"5m\"\n}\n\n" + x.Rules
	})}
	if _, why := win.reevalApproval(reSSH("web1"), []string{"web"}, false, true, "ssh", "web1"); why == "" {
		t.Error("request kept after approval_window changed")
	}
	if win.charterDiff([]string{"web"}) == "" {
		t.Error("charter kept after approval_window changed")
	}
	two := reevalModels{old: reModel(t, nil), new: reModel(t, func(x *policy.ModelTexts) {
		x.People = "roles {\n  owners = [\"gracie\"]\n}\n\n" + x.People
	})}
	if _, why := two.reevalApproval(reSSH("web1"), []string{"web"}, true, false, "ssh", "web1"); why == "" {
		t.Error("standing approval kept after two_person changed")
	}
}

func withPatternText(rules, pat string) string {
	return "settings {\n  reason_pattern = \"" + pat + "\"\n}\n\n" + rules
}

func TestDropApprovalsTakesAssertionsAlong(t *testing.T) {
	ap := []requestApproval{{Person: "alice"}, {Person: "bob"}, {Person: "carol"}}
	as := []stateAssertion{{CredentialID: "A"}, {CredentialID: "B"}, {CredentialID: "C"}}
	keep := func(a requestApproval) bool { return a.Person != "alice" }
	gotA, gotS, n := dropApprovals(ap, as, keep)
	if n != 1 || len(gotA) != 2 || len(gotS) != 2 || gotS[0].CredentialID != "B" || gotS[1].CredentialID != "C" {
		t.Errorf("lockstep: %v %v %d", gotA, gotS, n)
	}
	// Nothing dropped: untouched.
	if a2, s2, n := dropApprovals(ap, as, func(requestApproval) bool { return true }); n != 0 || len(a2) != 3 || len(s2) != 3 {
		t.Error("nothing dropped changed something")
	}
	// Not parallel: no assertion survives a drop.
	if _, s3, _ := dropApprovals(ap, as[:2], keep); len(s3) != 0 {
		t.Errorf("assertions of a request that is not parallel survived: %v", s3)
	}
}

func TestReevalRenamedApproverEntriesDifferEverywhere(t *testing.T) {
	same := func(x *policy.ModelTexts) {
		x.People = x.People + "\nteam \"ops2\" {\n  members = [\"gracie\", \"alice\"]\n}\n"
		x.Rules = replaceIn(t, x.Rules, `approvers = ["ops"]`, `approvers = ["ops2"]`)
	}
	rm := reevalModels{old: reModel(t, nil), new: reModel(t, same)}
	if _, why := rm.reevalApproval(reSSH("web1"), []string{"web"}, true, false, "ssh", "web1"); why == "" {
		t.Error("standing kept with renamed approver entries")
	}
	if _, why := rm.reevalApproval(reSSH("web1"), []string{"web"}, false, true, "ssh", "web1"); why == "" {
		t.Error("request kept with renamed approver entries")
	}
	if rm.charterDiff([]string{"web"}) == "" {
		t.Error("charter kept with renamed approver entries")
	}
}
