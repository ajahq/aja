package policy

import (
	"slices"
	"strings"
)

// The owner signature on a policy proposal (docs/policy.md):
//
//   - a change of the connections block needs the signature of
//     an owner. The policy language has no connections block yet, so while
//     neither text has one, this never fires.
//   - a proposal that adds an allow rule, or widens one that
//     the policy already has, needs the signature of an owner. Removing or
//     narrowing an allow rule does not.
//
// The empty list does not mean the same thing everywhere, and the
// comparison follows the evaluator (eval.go):
//
//   - in an allow or approve rule, an empty ssh.commands list matches any
//     command (eval.go, sshApplies), and an empty k8s.names list matches
//     any resource name (eval.go, k8sApplies): an empty list is the
//     widest;
//   - in an allow or approve rule, the other lists (hosts, logins,
//     namespaces, resources, verbs, agents) match nothing when they are
//     empty: an empty list is the narrowest;
//   - in a deny rule, an omitted list matches anything.
//
// The gate must agree with the evaluator exactly: a change that the gate
// says "not widening" must not let Evaluate newly allow anything. So the
// comparison of every list uses the same matching the evaluator uses for
// it: exact equality where the evaluator uses exact equality (k8s
// namespaces, resources and verbs: eval.go, k8sApplies), globs where the
// evaluator uses globs (ssh hosts and logins: eval.go, sshApplies; k8s
// names: eval.go, k8sApplies), command globs for ssh commands (eval.go,
// sshApplies) and agent matching for the agents (eval.go, agentMatches).

// PreapprovalWidened reports whether the draft widens what the policy
// pre-approves: it adds an allow rule, or widens one that the
// current policy already has. The deny rules are checked by
// DenyRulesWeakened instead: their check does not depend on the presence of
// allow rules.
//
// An allow rule is widened when the draft
//
//   - adds an allow rule (or turns another rule into one);
//   - names a host, a login, a command, a namespace, a resource, a verb or
//     a name that the current rule does not name;
//   - names an agent that the current rule does not name;
//   - allows a longer duration;
//   - adds an ssh or a k8s scope the current rule does not have.
//
// Removing an allow rule, or only removing entries from it, is not a
// widening: the draft is then narrower than the current policy.
//
// A change that cannot be read is a widening, and the caller decides that
// on its own: the server refuses a proposal whose text does not compile
// before it gets here. A nil draft is not a widening here (there is
// nothing to compare), so the answer is false.
func PreapprovalWidened(current, draft *Policy) bool {
	if draft == nil {
		return false
	}
	currentRules := map[string]Rule{}
	if current != nil {
		for _, r := range current.Rules {
			currentRules[r.Name] = r
		}
	}
	// The allow rules of the draft.
	for _, d := range draft.Rules {
		if d.Decision != "allow" {
			continue
		}
		c, ok := currentRules[d.Name]
		if !ok || c.Decision != "allow" {
			// The draft has an allow rule the current policy does not have.
			return true
		}
		if allowRuleWidened(c, d, effectiveReasonPattern(current, c), effectiveReasonPattern(draft, d)) {
			return true
		}
	}
	return false
}

// DenyRulesWeakened reports whether the draft weakens the deny rules of the
// current policy (the second half of the owner rule for allow rules): a deny rule of the
// current policy that the draft drops, or changes in any field, needs an
// owner's signature — whether or not the policy has allow rules.
//
// A deny rule takes away: a request it covers is refused whatever the allow
// rules say (eval.go, Evaluate), and an approve rule's approvals are
// unreachable while the deny covers the request (it is refused outright).
// So dropping it can turn a request from denied into pre-approved (when an
// allow rule covers it) or into approvable with one approval (when only an
// approve rule covers it), and changing it can do the same for the part of
// its scope it no longer covers. Adding a new deny rule takes away, so it
// never needs an owner; the server cannot tell a dropped rule from a
// renamed one (a change it cannot read is a
// widening), so a deny rule of the current policy whose name the draft does
// not keep is a dropped rule. A nil draft is not a weakening (there is
// nothing to compare), so the answer is false.
func DenyRulesWeakened(current, draft *Policy) bool {
	if draft == nil {
		return false
	}
	draftRules := map[string]Rule{}
	for _, d := range draft.Rules {
		draftRules[d.Name] = d
	}
	if current != nil {
		for _, c := range current.Rules {
			if c.Decision != "deny" {
				continue
			}
			d, ok := draftRules[c.Name]
			if !ok || !sameRule(c, d) {
				// The deny rule is gone, or it changed in any way.
				return true
			}
		}
	}
	return false
}

// allowRuleWidened reports whether the draft rule d widens the allow rule c.
//
// cPattern and dPattern are the effective reason patterns of the two rules
// (the rule's own pattern, else the settings default): a rule whose
// effective pattern changed or went away accepts reasons it did not accept
// before, so it needs an owner.
func allowRuleWidened(c, d Rule, cPattern, dPattern string) bool {
	// The agents: the draft may only name agents the current rule names.
	if !agentsNarrow(c.Agents, d.Agents) {
		return true
	}
	// The duration: a longer max_ttl widens the rule.
	if d.MaxTTLSeconds > c.MaxTTLSeconds {
		return true
	}
	// The reason pattern: changing it or removing it widens what the rule
	// accepts.
	if reasonPatternWidened(cPattern, dPattern) {
		return true
	}
	// The ssh scope.
	switch {
	case c.SSH == nil && d.SSH != nil:
		return true
	case c.SSH != nil && d.SSH == nil:
		// The ssh scope is gone: narrower.
	case c.SSH != nil && d.SSH != nil:
		if !namesNarrow(c.SSH.Hosts, d.SSH.Hosts) {
			return true
		}
		if !namesNarrow(c.SSH.Logins, d.SSH.Logins) {
			return true
		}
		// The commands: an empty list matches any command.
		if !anyIfEmptyNarrows(c.SSH.Commands, d.SSH.Commands, MatchCommand) {
			return true
		}
		if d.SSH.FullShell && !c.SSH.FullShell {
			return true
		}
	}
	// The k8s scope.
	switch {
	case c.K8s == nil && d.K8s != nil:
		return true
	case c.K8s != nil && d.K8s == nil:
		// The k8s scope is gone: narrower.
	case c.K8s != nil && d.K8s != nil:
		if d.K8s.Cluster != c.K8s.Cluster {
			return true
		}
		// The namespaces: k8sApplies (eval.go) matches a namespace by exact
		// equality, so a "*" in the old list is a literal that matches
		// nothing and cannot cover a real namespace: exact set inclusion.
		if !setNarrows(c.K8s.Namespaces, d.K8s.Namespaces) {
			return true
		}
		// The resources: k8sApplies (eval.go) matches a resource by exact
		// equality, the same way: exact set inclusion.
		if !setNarrows(c.K8s.Resources, d.K8s.Resources) {
			return true
		}
		// The verbs: k8sApplies (eval.go) matches a verb by exact equality,
		// the same way: exact set inclusion.
		if !setNarrows(c.K8s.Verbs, d.K8s.Verbs) {
			return true
		}
		// The names: k8sApplies (eval.go) globs them, and an empty list
		// matches any name.
		if !anyIfEmptyNarrows(c.K8s.Names, d.K8s.Names, MatchName) {
			return true
		}
	}
	// The aws scope: allow rules cannot carry one (the compiler refuses
	// it), so a draft allow rule with one is always a widening.
	if d.AWS != nil {
		return true
	}
	return false
}

// setNarrows reports whether the new list only removes entries from the old
// one, with exact set inclusion: every entry of the new list must be
// literally present in the old list. No globs: the evaluator function the
// comparison must agree with matches the entries by exact equality (eval.go,
// k8sApplies for the k8s namespaces, resources and verbs of an allow rule).
//
// An empty list matches nothing, so it is the narrowest.
func setNarrows(old, new []string) bool {
	for _, n := range new {
		if !slices.Contains(old, n) {
			return false
		}
	}
	return true
}

// namesNarrow reports whether the new list of names only removes names from
// the old one: every name of the new list must already be covered by the
// old list (an old name that is a glob covers the names it matches).
//
// An empty list of names matches nothing, so it is the narrowest: this is
// the rule for the hosts, the logins and the agents of an allow rule (the
// k8s namespaces, resources and verbs are compared with setNarrows: the
// evaluator matches them exactly).
func namesNarrow(old, new []string) bool {
	return listNarrows(old, new, MatchName)
}

// agentsNarrow is namesNarrow for the agents of a rule: a "label:<x>" entry is
// covered by the same entry or by "*" (every agent has some labels or none, so
// the agents that carry x are among all agents), and by nothing else, because
// a name says nothing about the labels an agent carries.
func agentsNarrow(old, new []string) bool {
	for _, n := range new {
		if _, isLabel := EntryLabel(n); isLabel {
			if !slices.Contains(old, n) && !slices.Contains(old, "*") {
				return false
			}
			continue
		}
		if !listCovers(old, n, MatchName) {
			return false
		}
	}
	return true
}

// anyIfEmptyNarrows reports whether the new list narrows the old one, for a
// list whose empty value means "any": the commands of an ssh scope and the
// names of a k8s scope of an allow rule (eval.go).
//
//   - an empty new list matches everything, so it widens the old list
//     unless the old list was empty too;
//   - an empty old list already matches everything, so any new list
//     narrows it;
//   - otherwise the new list must only remove entries from the old one.
func anyIfEmptyNarrows(old, new []string, match func(glob, name string) bool) bool {
	if len(old) == 0 {
		// The old list already matches anything.
		return true
	}
	if len(new) == 0 {
		// The new list matches anything: it widens the old list.
		return false
	}
	return listNarrows(old, new, match)
}

// listNarrows reports whether the new list only removes entries from the old
// one: every entry of the new list must already be covered by the old list.
func listNarrows(old, new []string, match func(glob, name string) bool) bool {
	for _, n := range new {
		if !listCovers(old, n, match) {
			return false
		}
	}
	return true
}

// listCovers reports whether one of the entries of the list covers the given
// name: the same name, or a glob that matches it.
func listCovers(list []string, name string, match func(glob, name string) bool) bool {
	for _, o := range list {
		if o == name {
			return true
		}
		if strings.Contains(o, "*") && match(o, name) {
			return true
		}
	}
	return false
}

// sameRule reports whether two rules are the same in every field that
// decides what they allow: the decision, the agents, the ssh and the k8s
// scope, the duration, the approvers and the notification flag. The
// description is not compared: it says nothing about what the rule
// allows.
//
// The comparison is deliberately strict: a deny rule that changed in any
// way is treated as changed.
func sameRule(a, b Rule) bool {
	if a.Name != b.Name || a.Decision != b.Decision {
		return false
	}
	if a.Description != b.Description {
		return false
	}
	if !sameStringList(a.Agents, b.Agents) {
		return false
	}
	if a.MaxTTLSeconds != b.MaxTTLSeconds {
		return false
	}
	if !sameStringList(a.Approvers, b.Approvers) || a.Approvals != b.Approvals {
		return false
	}
	if (a.Notify == nil) != (b.Notify == nil) {
		return false
	}
	if a.Notify != nil && *a.Notify != *b.Notify {
		return false
	}
	if a.ReasonPattern != b.ReasonPattern || a.ReasonHint != b.ReasonHint {
		return false
	}
	if (a.SSH == nil) != (b.SSH == nil) {
		return false
	}
	if a.SSH != nil {
		if !sameStringList(a.SSH.Hosts, b.SSH.Hosts) ||
			!sameStringList(a.SSH.Logins, b.SSH.Logins) ||
			!sameStringList(a.SSH.Commands, b.SSH.Commands) ||
			a.SSH.FullShell != b.SSH.FullShell {
			return false
		}
	}
	if (a.K8s == nil) != (b.K8s == nil) {
		return false
	}
	if a.K8s != nil {
		if a.K8s.Cluster != b.K8s.Cluster ||
			!sameStringList(a.K8s.Namespaces, b.K8s.Namespaces) ||
			!sameStringList(a.K8s.Resources, b.K8s.Resources) ||
			!sameStringList(a.K8s.Verbs, b.K8s.Verbs) ||
			!sameStringList(a.K8s.Names, b.K8s.Names) {
			return false
		}
	}
	if (a.AWS == nil) != (b.AWS == nil) {
		return false
	}
	if a.AWS != nil {
		if a.AWS.Account != b.AWS.Account || a.AWS.Role != b.AWS.Role ||
			!sameStringList(a.AWS.Actions, b.AWS.Actions) ||
			!sameStringList(a.AWS.Resources, b.AWS.Resources) ||
			!sameStringList(a.AWS.Regions, b.AWS.Regions) {
			return false
		}
	}
	return true
}

// sameStringList reports whether two lists of strings are the same, in the
// same order.
func sameStringList(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ApproverAuthorityWeakened reports whether the draft weakens who may
// approve, compared with the policy in force: the quorum of
// policy approvers may otherwise lower the bar of every later decision
// without an owner.
//
// The draft weakens who approves when it, compared with the current policy:
//
//   - adds a member or an agent to a group that is used as approvers by
//     an approve rule or listed in settings.policy_approvers (a group of
//     the current policy or of the draft: a new rule may name a new
//     group, and that group is an approver group from the moment the
//     draft is applied).
//     Removing a member, or touching a group that is not an approver
//     group, does not. An agent in such a group is checked the same way
//     (an agent is an approver too when the rule names it: the compiler
//     refuses it only in the teams of settings.policy_approvers,
//     agents_cannot_approve_policy), so the check keeps the agents list of
//     the approver groups of the draft in scope;
//   - lowers the approvals of an approve rule, or changes the rule's
//     approvers to include a group that was not there. Two rules that
//     govern the same requests are the same rule, whatever their name:
//     the name of a rule is a label, the evaluator picks the rules by
//     scope and copies the approvals into the requirement (eval.go), so a
//     renamed rule is the same rule and a rename must not hide a lowering
//     of the bar. The rules are paired by the requests they govern, so a
//     rule that keeps its name but governs other requests is not the rule
//     of the policy in force: the rule of the policy in force is then a
//     dropped rule, and every rule of the draft is compared with it (the
//     server cannot tell a dropped rule from a renamed one: a change it cannot read is a widening). That is what
//     catches a rule that is split in two: the rule of the policy in force
//     governs requests that the draft covers with two rules, and the one
//     that asks for less lowers the bar for the requests it still governs;
//   - changes settings.policy_approvers to include a new group, lowers
//     policy_approvals, or changes two_person from true (explicit or the
//     default of a policy with a roles block) to false.
//
// Raising the bar never needs an owner: more approvals, removing approvers
// or groups, and two_person on (explicitly, or by removing the explicit
// false of a policy with a roles block). A nil draft is not a weakening
// (there is nothing to compare), so the answer is false. The policy is
// compiled before this is called, so every group a rule names exists.
func ApproverAuthorityWeakened(current, draft *Policy) bool {
	if draft == nil {
		return false
	}
	return len(approverGroupsWeakenings(current, draft)) > 0 ||
		len(approvalsWeakenings(current, draft)) > 0 ||
		len(settingsWeakenings(current, draft)) > 0 ||
		len(governanceWeakenings(current, draft)) > 0
}

// approverGroupsWeakened reports whether the draft adds a member or an
// agent to an approver group: a group used as approvers by an approve rule
// of either text, or listed in settings.policy_approvers of either text.
func approverGroupsWeakenings(current, draft *Policy) []string {
	var out []string
	approver := map[string]bool{}
	mark := func(p *Policy) {
		if p == nil {
			return
		}
		for _, r := range p.Rules {
			if r.Decision == "deny" || r.Decision == "allow" {
				continue
			}
			for _, g := range r.Approvers {
				approver[g] = true
			}
		}
		if p.Settings != nil {
			for _, g := range p.Settings.PolicyApprovers {
				approver[g] = true
			}
		}
		// The teams that approve a change to any of the three texts.
		if g := p.Governance; g != nil {
			for _, l := range [][]string{g.RulesApprovers, g.TargetsApprovers, g.PeopleApprovers} {
				for _, t := range l {
					approver[t] = true
				}
			}
		}
	}
	mark(current)
	mark(draft)
	for _, d := range draft.Groups {
		if !approver[d.Name] {
			continue
		}
		for _, m := range d.Members {
			if !groupHas(current, d.Name, m) {
				out = append(out, "Team \""+d.Name+"\" gains the member \""+m+"\", and the team approves.")
			}
		}
		for _, a := range d.Agents {
			if !groupHas(current, d.Name, a) {
				out = append(out, "Team \""+d.Name+"\" gains the agent \""+a+"\", and the team approves.")
			}
		}
	}
	return out
}

// groupHas reports whether the group named in the policy has the member or
// agent.
func groupHas(p *Policy, name, who string) bool {
	if p == nil {
		return false
	}
	for _, g := range p.Groups {
		if g.Name != name {
			continue
		}
		for _, m := range g.Members {
			if m == who {
				return true
			}
		}
		for _, a := range g.Agents {
			if a == who {
				return true
			}
		}
	}
	return false
}

// approvalsWeakened reports whether the draft lowers the approvals of an
// approve rule, or adds a group to its approvers.
//
// The approve rules of the two texts are paired first (pairApproveRules):
// two rules that govern the same requests are the same rule, whatever
// their name (the name of a rule is a label), so a rename is not a new
// rule. The bar of a rule of the draft is compared with the bar of the
// rule of the policy in force it is the same rule as.
//
// A rule of the policy in force that no rule of the draft governs the same
// requests as is a dropped rule: the server cannot tell such a rule from a
// renamed one (a change it cannot read is a
// widening), so every rule of the draft is compared with it too. This is
// what catches a rule that is split in two: the rule of the policy in
// force governs requests that the draft covers with two rules, and the one
// that asks for less lowers the bar for the requests it still governs.
func approvalsWeakenings(current, draft *Policy) []string {
	var out []string
	seen := map[string]bool{}
	add := func(name string) {
		if !seen[name] {
			seen[name] = true
			out = append(out, "Rule \""+name+"\" asks for less than before: fewer approvals, a new approver, a longer max_ttl or a reason pattern that accepts more.")
		}
	}
	currentRules := approveRules(current)
	draftRules := approveRules(draft)
	paired, dropped := pairApproveRules(currentRules, draftRules)
	for i, d := range draftRules {
		if j, ok := paired[i]; ok {
			if ruleBarLowered(d, currentRules[j], effectiveReasonPattern(draft, d), effectiveReasonPattern(current, currentRules[j])) {
				add(d.Name)
			}
		}
		for _, j := range dropped {
			if ruleBarLowered(d, currentRules[j], effectiveReasonPattern(draft, d), effectiveReasonPattern(current, currentRules[j])) {
				add(d.Name)
			}
		}
	}
	return out
}

// approveRules returns the rules of the policy that ask for approvals: the
// approve rules. A deny rule and an allow rule have no approvers and no
// approvals (the compiler refuses both), so they say nothing about who
// approves.
func approveRules(p *Policy) []Rule {
	if p == nil {
		return nil
	}
	var out []Rule
	for _, r := range p.Rules {
		if r.Decision == "deny" || r.Decision == "allow" {
			continue
		}
		out = append(out, r)
	}
	return out
}

// pairApproveRules pairs the approve rules of the draft with the approve
// rules of the policy in force: two rules that govern the same requests
// are the same rule (the name of a rule is a label). A rule that keeps its
// name is paired with the rule of the policy in force that has the same
// name when the two govern the same requests; the other rules are paired
// by the requests they govern.
//
// A rule of the policy in force that no rule of the draft governs the same
// requests as is left unpaired: it is a dropped rule (a rule that was
// renamed with another scope, or split in two, is a dropped rule too).
//
// It returns the pairs (for every rule of the draft, the index of the rule
// of the policy in force it is the same rule as) and the rules of the
// policy in force that no rule of the draft paired with.
func pairApproveRules(current, draft []Rule) (map[int]int, []int) {
	paired := map[int]int{}
	taken := make([]bool, len(current))
	byName := map[string]int{}
	for i, c := range current {
		if _, ok := byName[c.Name]; !ok {
			byName[c.Name] = i
		}
	}
	for i, d := range draft {
		j, ok := byName[d.Name]
		if !ok || taken[j] || !sameScope(current[j], d) {
			continue
		}
		paired[i] = j
		taken[j] = true
	}
	for i, d := range draft {
		if _, ok := paired[i]; ok {
			continue
		}
		for j, c := range current {
			if taken[j] || !sameScope(c, d) {
				continue
			}
			paired[i] = j
			taken[j] = true
			break
		}
	}
	var dropped []int
	for j := range current {
		if !taken[j] {
			dropped = append(dropped, j)
		}
	}
	return paired, dropped
}

// ruleBarLowered reports whether the draft rule d asks for less than the
// rule c of the policy in force: fewer approvals, an approver group that c
// did not have, a longer max_ttl, or a reason pattern that accepts more
// reasons.
//
// The duration is part of the bar: Evaluate (eval.go) refuses a request
// whose TTL exceeds the smallest max_ttl of the approve rules that apply, so
// a draft that raises the max_ttl of the rule a request needs allows a
// longer TTL than the policy in force did.
//
// dPattern and cPattern are the effective reason patterns of the two rules
// (the rule's own pattern, else the settings default). The reason pattern
// is part of the bar too: a rule whose pattern changed or went away
// accepts reasons it did not accept before (eval.go, matchRules).
func ruleBarLowered(d, c Rule, dPattern, cPattern string) bool {
	if d.Approvals < c.Approvals {
		return true
	}
	for _, g := range d.Approvers {
		if !slices.Contains(c.Approvers, g) {
			return true
		}
	}
	if d.MaxTTLSeconds > c.MaxTTLSeconds {
		return true
	}
	if reasonPatternWidened(cPattern, dPattern) {
		return true
	}
	return false
}

// reasonPatternWidened reports whether the draft's reason pattern widens
// the current one: the current pattern is not empty and the draft's is a
// different one (changed or removed). A rule without a pattern accepts every
// reason, so dropping the pattern accepts more reasons than the pattern
// did.
//
// Adding a pattern where there was none narrows the rule (it asks for
// more), so it does not need an owner.
func reasonPatternWidened(cPattern, dPattern string) bool {
	if cPattern == "" {
		return false
	}
	return cPattern != dPattern
}

// sameScope reports whether two rules govern the same requests: the same
// agents and the same ssh or k8s scope. The name of a rule is not compared
// (it is a label), and neither are the approvers, the approvals, the
// duration and the description (they say who approves and for how long, not
// which requests the rule governs).
func sameScope(a, b Rule) bool {
	if !sameNameSet(a.Agents, b.Agents) {
		return false
	}
	switch {
	case a.SSH == nil && b.SSH == nil:
	case a.SSH == nil || b.SSH == nil:
		return false
	default:
		if !sameNameSet(a.SSH.Hosts, b.SSH.Hosts) ||
			!sameNameSet(a.SSH.Logins, b.SSH.Logins) ||
			!sameNameSet(a.SSH.Commands, b.SSH.Commands) ||
			a.SSH.FullShell != b.SSH.FullShell {
			return false
		}
	}
	switch {
	case a.K8s == nil && b.K8s == nil:
	case a.K8s == nil || b.K8s == nil:
		return false
	default:
		if a.K8s.Cluster != b.K8s.Cluster ||
			!sameNameSet(a.K8s.Namespaces, b.K8s.Namespaces) ||
			!sameNameSet(a.K8s.Resources, b.K8s.Resources) ||
			!sameNameSet(a.K8s.Verbs, b.K8s.Verbs) ||
			!sameNameSet(a.K8s.Names, b.K8s.Names) {
			return false
		}
	}
	switch {
	case a.AWS == nil && b.AWS == nil:
	case a.AWS == nil || b.AWS == nil:
		return false
	default:
		if a.AWS.Account != b.AWS.Account || a.AWS.Role != b.AWS.Role ||
			!sameNameSet(a.AWS.Actions, b.AWS.Actions) ||
			!sameNameSet(a.AWS.Resources, b.AWS.Resources) ||
			!sameNameSet(a.AWS.Regions, b.AWS.Regions) {
			return false
		}
	}
	return true
}

// sameNameSet reports whether two lists of names hold the same names, in
// any order.
func sameNameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	for _, x := range b {
		if !slices.Contains(a, x) {
			return false
		}
	}
	return true
}

// policySettingsWeakened reports whether the draft weakens the settings of
// the policy approval: a new group in policy_approvers, a lower
// policy_approvals, two_person from true to false, or a reason pattern that
// accepts more reasons than the pattern in force.
func settingsWeakenings(current, draft *Policy) []string {
	var out []string
	c := currentSettings(current)
	d := currentSettings(draft)
	for _, g := range d.PolicyApprovers {
		if !slices.Contains(c.PolicyApprovers, g) {
			out = append(out, "Team \""+g+"\" may now approve changes to the Rules text.")
		}
	}
	if d.PolicyApprovals < c.PolicyApprovals {
		out = append(out, "A change to the Rules text needs fewer approvals.")
	}
	// The default reason pattern: every approve and allow rule that sets
	// no pattern of its own must match it (eval.go, matchRules), so
	// changing it or dropping it accepts reasons the policy in force did
	// not accept.
	if reasonPatternWidened(c.ReasonPattern, d.ReasonPattern) {
		out = append(out, "The default reason pattern accepts more reasons than before.")
	}
	// The two-person rule: from true (the explicit value, or the default
	// of a policy with a roles block) to false. A proposed policy is in
	// force from the moment it is applied, so the draft has its own
	// default (see Policy.TwoPerson).
	if current.TwoPerson() && !draft.TwoPerson() {
		out = append(out, "The two-person rule is off: the person who proposes a change may approve it.")
	}
	return out
}

// governanceWeakenings reports how the draft weakens who approves a change to
// the Targets and the People text (the Rules text is settingsWeakenings): a
// new approver team, fewer approvals. A policy without a governance block
// has no approver and one approval.
func governanceWeakenings(current, draft *Policy) []string {
	var out []string
	var c, d Governance
	if current != nil && current.Governance != nil {
		c = *current.Governance
	}
	if draft != nil && draft.Governance != nil {
		d = *draft.Governance
	}
	check := func(text string, cTeams, dTeams []string, cN, dN int) {
		for _, t := range dTeams {
			if !slices.Contains(cTeams, t) {
				out = append(out, "Team \""+t+"\" may now approve changes to the "+text+" text.")
			}
		}
		if cN < 1 {
			cN = 1
		}
		if dN < 1 {
			dN = 1
		}
		if dN < cN {
			out = append(out, "A change to the "+text+" text needs fewer approvals.")
		}
	}
	check("Targets", c.TargetsApprovers, d.TargetsApprovers, c.TargetsApprovals, d.TargetsApprovals)
	check("People", c.PeopleApprovers, d.PeopleApprovers, c.PeopleApprovals, d.PeopleApprovals)
	return out
}

// currentSettings returns the settings of the policy, with the compiled
// defaults filled in (policy_approvals is 1 without a settings block).
func currentSettings(p *Policy) Settings {
	if p == nil || p.Settings == nil {
		return Settings{PolicyApprovals: 1}
	}
	s := *p.Settings
	if s.PolicyApprovals < 1 {
		s.PolicyApprovals = 1
	}
	return s
}
