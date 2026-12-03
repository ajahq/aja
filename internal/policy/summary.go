package policy

import (
	"fmt"
	"sort"
	"strings"
)

// Summary returns one plain-English sentence per team and rule, in the
// style of the policy summary. Deny rules start with "Never
// allowed:". The same sentences are the API summary lines.
func Summary(p *Policy) []string { return SummaryWithLabels(p, nil) }

// labelledWords starts the words that stand for a label entry in a sentence.
const labelledWords = "agents labelled "

// maxNowAgents is how many agent names a label's "now" note lists before it
// says "and N more".
const maxNowAgents = 8

// LabelNow words who a label covers now: "now: 3 agents: a, b, c".
func LabelNow(agents []string) string {
	switch len(agents) {
	case 0:
		return "now: no agents"
	case 1:
		return "now: 1 agent: " + agents[0]
	}
	shown := agents
	more := 0
	if len(shown) > maxNowAgents {
		shown, more = shown[:maxNowAgents], len(shown)-maxNowAgents
	}
	list := strings.Join(shown, ", ")
	if more > 0 {
		list += fmt.Sprintf(" and %d more", more)
	}
	return fmt.Sprintf("now: %d agents: %s", len(agents), list)
}

// SummaryWithLabels is Summary where every label entry of a rule says who
// carries the label now: "agents labelled ci (now: 3 agents: a, b, c)".
// labelAgents returns the (sorted) names of the agents that carry a label;
// nil leaves the note out. An approver reading a proposal sees who a label
// rule covers at that moment.
func SummaryWithLabels(p *Policy, labelAgents func(label string) []string) []string {
	var out []string

	groups := make([]Group, len(p.Groups))
	copy(groups, p.Groups)
	sort.Slice(groups, func(i, j int) bool { return groups[i].Name < groups[j].Name })
	for _, g := range groups {
		out = append(out, teamSentence(g))
	}

	if p.Settings != nil {
		out = append(out, fmt.Sprintf(
			"Policy changes need %d approval%s from %s.",
			p.Settings.PolicyApprovals, plural(p.Settings.PolicyApprovals), listNames(p.Settings.PolicyApprovers)))
	}

	for _, r := range p.Rules {
		if labelAgents != nil && len(RuleLabels(r)) > 0 {
			agents := make([]string, len(r.Agents))
			for i, a := range r.Agents {
				if l, ok := EntryLabel(a); ok {
					agents[i] = labelledWords + l + " (" + LabelNow(labelAgents(l)) + ")"
				} else {
					agents[i] = a
				}
			}
			r.Agents = agents
		}
		out = append(out, ruleSentence(r))
	}
	return out
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// listNames renders a list of names in plain English: a, b and c.
func listNames(names []string) string {
	if len(names) == 0 {
		return "no one"
	}
	if len(names) == 1 {
		return names[0]
	}
	if len(names) == 2 {
		return names[0] + " and " + names[1]
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

func teamSentence(g Group) string {
	s := "Team " + g.Name
	if g.Description != "" {
		s += " (" + g.Description + ")"
	}
	// People first, then agents (named "agent <name>").
	var parts []string
	if len(g.Members) > 0 {
		parts = append(parts, "members "+listNames(g.Members))
	}
	if len(g.Agents) > 0 {
		agents := make([]string, len(g.Agents))
		for i, a := range g.Agents {
			agents[i] = "agent " + a
		}
		parts = append(parts, listNames(agents))
	}
	if len(parts) == 0 {
		s += " has no members yet"
	} else if len(parts) == 1 {
		s += " has " + parts[0]
	} else {
		s += " has " + parts[0] + " and " + parts[1]
	}
	return s + "."
}

func ruleSentence(r Rule) string {
	if r.Decision == "deny" {
		return "Never allowed: " + denyScope(r) + "."
	}
	if r.Decision == "allow" {
		s := "Pre-approved: " + agentWord(r) + " may use "
		switch {
		case r.SSH != nil:
			s += sshScope(r)
		case r.K8s != nil:
			s += k8sScope(r)
		case r.AWS != nil:
			s += awsScope(r)
		}
		if r.MaxTTLSeconds != 0 {
			s += ", for up to " + fmtDuration(r.MaxTTLSeconds)
		}
		s += ", without approval (rule " + r.Name + ")"
		if r.Notify != nil && !*r.Notify {
			s += ", no notification on use"
		}
		return s + "."
	}
	s := agentWord(r) + " may request "
	switch {
	case r.SSH != nil:
		s += sshScope(r)
	case r.K8s != nil:
		s += k8sScope(r)
	case r.AWS != nil:
		s += awsScope(r)
	}
	ttl := ""
	if r.MaxTTLSeconds != 0 && r.MaxTTLSeconds != 86400 {
		ttl = ", for up to " + fmtDuration(r.MaxTTLSeconds)
	}
	s += ttl
	approvals := r.Approvals
	if approvals == 0 {
		approvals = 1
	}
	s += fmt.Sprintf(". Needs %d approval%s from %s.", approvals, plural(approvals), listNames(r.Approvers))
	return s
}

func agentWord(r Rule) string {
	if len(r.Agents) == 0 || (len(r.Agents) == 1 && r.Agents[0] == "*") {
		return "Any agent"
	}
	names := make([]string, len(r.Agents))
	for i, a := range r.Agents {
		if l, ok := EntryLabel(a); ok {
			names[i] = labelledWords + l
		} else if s, ok := workerPatternSupervisor(a); ok {
			names[i] = "workers of " + s
		} else {
			names[i] = a
		}
	}
	return listNames(names)
}

// workerPatternSupervisor reports whether a is the worker pattern
// "<supervisor>/*" and returns the supervisor.
func workerPatternSupervisor(a string) (string, bool) {
	if strings.HasSuffix(a, "/*") {
		return a[:len(a)-2], true
	}
	return "", false
}

func fmtDuration(seconds int) string {
	switch {
	case seconds%3600 == 0:
		return fmt.Sprintf("%d hour%s", seconds/3600, plural(seconds/3600))
	case seconds%60 == 0:
		return fmt.Sprintf("%d min", seconds/60)
	default:
		return fmt.Sprintf("%d s", seconds)
	}
}

func denyScope(r Rule) string {
	switch {
	case r.SSH != nil:
		return sshDenyScope(r)
	case r.K8s != nil:
		return k8sDenyScope(r)
	case r.AWS != nil:
		return awsDenyScope(r)
	}
	return "anything"
}

func sshDenyScope(r Rule) string {
	s := "SSH"
	if len(r.SSH.Logins) > 0 {
		s += " as " + listNames(r.SSH.Logins)
	}
	if len(r.SSH.Hosts) > 0 {
		s += " on hosts matching " + listQuoted(r.SSH.Hosts)
	}
	if len(r.SSH.Commands) > 0 {
		s += ", only commands matching " + listQuoted(r.SSH.Commands)
	}
	s += agentDeny(r)
	return s
}

func k8sDenyScope(r Rule) string {
	s := "Kubernetes"
	if r.K8s.Cluster != "" {
		s += " on " + r.K8s.Cluster
	}
	if len(r.K8s.Namespaces) > 0 {
		s += " in " + listNames(r.K8s.Namespaces)
	}
	if len(r.K8s.Resources) > 0 {
		s += " on " + listNames(r.K8s.Resources)
	}
	if len(r.K8s.Verbs) > 0 {
		s += " with verbs " + listNames(r.K8s.Verbs)
	}
	s += agentDeny(r)
	return s
}

func agentDeny(r Rule) string {
	if len(r.Agents) == 0 || (len(r.Agents) == 1 && r.Agents[0] == "*") {
		return ", for any agent"
	}
	if _, ok := EntryLabel(r.Agents[0]); ok || strings.HasPrefix(r.Agents[0], labelledWords) {
		return ", for " + agentWord(r)
	}
	return ", for agents " + agentWord(r)
}

func sshScope(r Rule) string {
	s := "SSH"
	if len(r.SSH.Hosts) > 0 {
		s += " to hosts matching " + listQuoted(r.SSH.Hosts)
	}
	if len(r.SSH.Logins) > 0 {
		s += " as " + listQuoted(r.SSH.Logins)
	}
	if len(r.SSH.Commands) > 0 {
		s += ", only commands matching " + listQuoted(r.SSH.Commands)
	} else if r.SSH.FullShell {
		s += ", full shell"
	}
	return s
}

func k8sScope(r Rule) string {
	s := "Kubernetes access"
	if r.K8s.Cluster != "" {
		s += " on " + r.K8s.Cluster
	}
	if len(r.K8s.Namespaces) > 0 {
		s += " in " + listNames(r.K8s.Namespaces)
	}
	if len(r.K8s.Resources) > 0 {
		s += " on " + listNames(r.K8s.Resources)
	}
	if len(r.K8s.Verbs) > 0 {
		s += " with verbs " + listNames(r.K8s.Verbs)
	}
	if len(r.K8s.Names) > 0 {
		s += " matching names " + listQuoted(r.K8s.Names)
	}
	return s
}

// listQuoted renders names in straight double quotes, for patterns:
// "web*", "deploy".
func listQuoted(names []string) string {
	parts := make([]string, len(names))
	for i, n := range names {
		parts[i] = `"` + n + `"`
	}
	return strings.Join(parts, ", ")
}
