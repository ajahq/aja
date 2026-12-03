package policy

import (
	"encoding/json"
	"fmt"
	"sort"
)

// SplitLegacy turns the policy of the single 0.3 file into the three 0.4
// texts: People (roles, groups as teams, the SSO subjects, settings as
// governance), Targets (the document the caller built from the config) and
// Rules (the rules and the reason settings). Every approver list of the old
// settings block becomes the three approver lists of the governance block, with
// the same number of approvals, so who may approve a change does not change.
func SplitLegacy(old *Policy, sso []SSOEntry, targets *TargetsDoc) ModelTexts {
	people := &PeopleDoc{Teams: append([]Group{}, old.Groups...), Roles: old.Roles, SSO: sso}
	if s := old.Settings; s != nil {
		people.Governance = &Governance{
			RulesApprovers:   append([]string(nil), s.PolicyApprovers...),
			RulesApprovals:   s.PolicyApprovals,
			TargetsApprovers: append([]string(nil), s.PolicyApprovers...),
			TargetsApprovals: s.PolicyApprovals,
			PeopleApprovers:  append([]string(nil), s.PolicyApprovers...),
			PeopleApprovals:  s.PolicyApprovals,
			TwoPerson:        s.TwoPerson,
		}
	}
	return ModelTexts{
		People:  string(FormatPeople(people)),
		Targets: string(FormatTargets(targets)),
		Rules:   string(FormatRules(old)),
	}
}

// EquivalentPolicies reports why two compiled policies differ, or nil when
// they are the same policy: same teams (any order), roles, settings and
// rules. The migration uses it to refuse writing texts that do not compile
// back to the policy that ran before.
func EquivalentPolicies(a, b *Policy) error {
	norm := func(p *Policy) ([]byte, error) {
		c := *p
		c.Groups = append([]Group(nil), p.Groups...)
		sort.Slice(c.Groups, func(i, j int) bool { return c.Groups[i].Name < c.Groups[j].Name })
		c.Governance = nil // new in 0.4: compared through Settings
		return json.Marshal(&c)
	}
	ja, err := norm(a)
	if err != nil {
		return err
	}
	jb, err := norm(b)
	if err != nil {
		return err
	}
	if string(ja) != string(jb) {
		return fmt.Errorf("the policies differ:\n  old: %s\n  new: %s", ja, jb)
	}
	return nil
}

// EquivalentCeilings reports whether two sets of ceilings are the same.
func EquivalentCeilings(a, b Ceilings) bool {
	norm := func(c Ceilings) string {
		c.Agents = append([]string(nil), c.Agents...)
		c.ApproverAgents = append([]string(nil), c.ApproverAgents...)
		sort.Strings(c.Agents)
		sort.Strings(c.ApproverAgents)
		return fmt.Sprintf("%+v", c)
	}
	return norm(a) == norm(b)
}
