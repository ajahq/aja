package policy

// The two-person rule (docs/policy.md) and
// the satisfiability of a policy that is proposed.
//
// While the rule is on, the person who proposed a policy change cannot
// approve it (the server answers 403 own_proposal), so the policy
// approvers have to reach the quorum without the proposer: they need one
// more distinct member than the number of approvals the policy asks for.
// A policy that nobody can change again is refused where it is proposed
// (internal/server/roles.go, checkRoles) and not in the compiler:
// the compiler must keep accepting the policies that are stored and the
// ones the server runs on (the operator's way out of such an installation
// is the policy file).

// TwoPersonShortfall reports whether a policy is a policy nobody can
// change: with the two-person rule on, the policy approvers must be at
// least policy_approvals + 1 distinct members, because the proposer of a
// change cannot approve their own change.
//
// It returns the number of approvers needed (need), the number of
// distinct members of the policy_approvers teams (have) and whether the
// policy falls short of it (short). With the two-person rule off, short
// is false: the proposer may approve their own change then.
//
// The rule is on when the file writes two_person = true and when the
// policy has a roles block and writes nothing (the default,
// Policy.TwoPerson).
func TwoPersonShortfall(p *Policy) (need, have int, short bool) {
	if p == nil {
		return 0, 0, false
	}
	// policy_approvals defaults to 1 (the compiler sets it that way when
	// the file does not write it).
	approvals := 1
	if p.Settings != nil && p.Settings.PolicyApprovals > 0 {
		approvals = p.Settings.PolicyApprovals
	}
	need = approvals + 1
	if p.Settings != nil {
		have = distinctMembers(p, p.Settings.PolicyApprovers)
	}
	if !p.TwoPerson() {
		return need, have, false
	}
	return need, have, have < need
}

// distinctMembers counts the distinct people of the named teams: the
// members of the groups. An agent is not a person and cannot approve a
// policy change, so it does not count towards the quorum.
func distinctMembers(p *Policy, teams []string) int {
	seen := map[string]bool{}
	for _, t := range teams {
		for _, g := range p.Groups {
			if g.Name != t {
				continue
			}
			for _, m := range g.Members {
				seen[m] = true
			}
		}
	}
	return len(seen)
}

// GovernanceShortfall is TwoPersonShortfall for the approvers of one text of
// the model: "people", "targets" or "rules". With the two-person rule on, the
// teams that approve a change to the text must hold at least approvals + 1
// distinct people. A policy without a governance block falls back to the
// settings block for the Rules text.
func GovernanceShortfall(p *Policy, text string) (need, have int, short bool) {
	if p == nil {
		return 0, 0, false
	}
	approvals := 1
	var teams []string
	if g := p.Governance; g != nil {
		switch text {
		case TextPeople:
			approvals, teams = g.PeopleApprovals, g.PeopleApprovers
		case TextTargets:
			approvals, teams = g.TargetsApprovals, g.TargetsApprovers
		default:
			approvals, teams = g.RulesApprovals, g.RulesApprovers
		}
	} else if text == TextRules && p.Settings != nil {
		approvals, teams = p.Settings.PolicyApprovals, p.Settings.PolicyApprovers
	}
	if approvals < 1 {
		approvals = 1
	}
	need = approvals + 1
	have = distinctMembers(p, teams)
	if !p.TwoPerson() {
		return need, have, false
	}
	return need, have, have < need
}
