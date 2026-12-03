package server

// The meaning of a pattern or a label. A rule names agents
// by name, by "*" or by "label:<x>", and hosts by a pattern. The pages of the
// rules and of the proposals do not show only the pattern: they say what it
// covers now, and what it will cover later without a change to the text.

import (
	"sort"
	"strconv"
	"strings"

	"github.com/ajahq/aja/internal/policy"
)

// plural returns "1 agent" or "3 agents".
func plural(n int, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + one + "s"
}

// nameList joins names for a sentence, at most eight, then "and N more".
func nameList(names []string) string {
	names = append([]string(nil), names...)
	sort.Strings(names)
	if len(names) > 8 {
		return strings.Join(names[:8], ", ") + " and " + strconv.Itoa(len(names)-8) + " more"
	}
	return strings.Join(names, ", ")
}

// meaningLocked words what the rules of a model cover. For each rule that
// names agents it says how many agents the rule covers now and what will make
// it cover another agent later; for each rule with a host pattern it says how
// many hosts of the Targets text the pattern matches now. Which agent carries
// which label is visible only to a person who may see it (canSeeLabelsLocked);
// for everybody else the "now" part of a label is left out. Caller holds
// s.mu.
func (s *Server) meaningLocked(m *policy.Model, person string) []string {
	if m == nil || m.Policy == nil {
		return []string{}
	}
	seeLabels := s.canSeeLabelsLocked(person)
	idx := s.labelIndexLocked()
	labelsOf := map[string][]string{}
	for l, names := range idx {
		for _, n := range names {
			labelsOf[n] = append(labelsOf[n], l)
		}
	}
	// The agents that exist now, not the ones the model was compiled with: an
	// agent enrolled since still falls under a rule that names its label.
	agents := s.allAgentNamesLocked()
	out := []string{}
	for _, r := range m.Policy.Rules {
		if line := ruleAgentsMeaning(m.Policy, r, agents, labelsOf, seeLabels); line != "" {
			out = append(out, line)
		}
		if line := ruleHostsMeaning(r, m.Targets); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// ruleAgentsMeaning is the sentence for the agents of one rule. It uses the
// matcher of the evaluator (policy.RulesFor), so the count agrees with what
// the rule covers.
func ruleAgentsMeaning(p *policy.Policy, r policy.Rule, agents []string, labelsOf map[string][]string, seeLabels bool) string {
	if len(r.Agents) == 0 {
		return ""
	}
	var covered []string
	for _, a := range agents {
		var labels []string
		if seeLabels {
			labels = labelsOf[a]
		}
		for _, cr := range policy.RulesFor(p, a, labels) {
			if cr.Name == r.Name {
				covered = append(covered, a)
				break
			}
		}
	}
	var later []string
	hasStar := false
	for _, e := range r.Agents {
		if l, ok := policy.EntryLabel(e); ok {
			later = append(later, "any agent that gets the label "+l)
		} else if e == "*" {
			hasStar = true
		}
	}
	if hasStar {
		later = append([]string{"any agent that you add"}, later...)
	}
	b := `Rule "` + r.Name + `" covers `
	switch {
	case !seeLabels && len(policy.RuleLabels(r)) > 0:
		b += "agents by label"
	case len(covered) == 0:
		b += "no agent"
	default:
		b += plural(len(covered), "agent") + " now (" + nameList(covered) + ")"
	}
	if len(later) > 0 {
		b += "; it will also cover " + strings.Join(later, " and ") + " later"
	}
	return b + "."
}

// ruleHostsMeaning is the sentence for the host patterns of one rule: how
// many hosts of the Targets text the patterns match now, and, when a pattern
// holds a "*", that hosts added to the Targets text later will match too.
func ruleHostsMeaning(r policy.Rule, t *policy.TargetsDoc) string {
	if r.SSH == nil || len(r.SSH.Hosts) == 0 {
		return ""
	}
	var hit []string
	if t != nil {
		for _, h := range t.Hosts {
			for _, g := range r.SSH.Hosts {
				if policy.MatchName(g, h.Name) {
					hit = append(hit, h.Name)
					break
				}
			}
		}
	}
	glob := false
	for _, g := range r.SSH.Hosts {
		if strings.Contains(g, "*") {
			glob = true
		}
	}
	b := `Rule "` + r.Name + `" matches `
	if len(hit) == 0 {
		b += "no host now"
	} else {
		b += plural(len(hit), "host") + " now (" + nameList(hit) + ")"
	}
	if glob {
		b += "; it will also match hosts that you add to Targets later"
	}
	return b + "."
}
