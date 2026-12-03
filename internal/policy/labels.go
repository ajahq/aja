package policy

// Agent labels (0.3.13). A rule names agents in its agents list; an entry
// "label:<name>" covers every agent that carries that label at the time of
// the request. Labels are facts of the server (the config, the join request
// the owner signed, a later owner edit), never of the policy file, so the
// compiler checks only that the label is well formed: a label no agent has
// yet is allowed (pools will create agents with labels later).

// LabelEntryPrefix starts an agents-list entry that names a label.
const LabelEntryPrefix = "label:"

// MaxAgentLabels is the most labels one agent may carry.
const MaxAgentLabels = 16

// ValidName reports whether s is a name: ^[a-z][a-z0-9-]{0,31}$ (people,
// workers, groups, rules, agents and the other names of the policy).
func ValidName(s string) bool { return validName(s) }

// ValidLabel reports whether s is a label: ^[a-z][a-z0-9-]{0,31}$ (the same
// grammar as a name).
func ValidLabel(s string) bool { return validName(s) }

// LabelEntry returns the agents-list entry that names the label.
func LabelEntry(label string) string { return LabelEntryPrefix + label }

// EntryLabel reports whether an agents-list entry names a label, and which.
func EntryLabel(entry string) (string, bool) {
	if len(entry) > len(LabelEntryPrefix) && entry[:len(LabelEntryPrefix)] == LabelEntryPrefix {
		return entry[len(LabelEntryPrefix):], true
	}
	return "", false
}

// RuleLabels returns the labels a rule's agents list names, in list order.
func RuleLabels(r Rule) []string {
	var out []string
	for _, a := range r.Agents {
		if l, ok := EntryLabel(a); ok {
			out = append(out, l)
		}
	}
	return out
}
