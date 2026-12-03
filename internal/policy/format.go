package policy

import (
	"sort"
	"strconv"
	"strings"
)

// Format writes the canonical text of p: groups (by name), then roles, then
// settings, then rules in their existing order; two-space indentation;
// attributes in a fixed order, aligned "=" within a block; lists on one line if ≤ 80 columns, else one
// item per line with a trailing comma; defaults omitted; comments are not
// preserved. Format(Parse(Format(p))) is byte-identical to Format(p).
func Format(p *Policy) []byte {
	var b strings.Builder

	groups := make([]Group, len(p.Groups))
	copy(groups, p.Groups)
	sort.Slice(groups, func(i, j int) bool { return groups[i].Name < groups[j].Name })
	for _, g := range groups {
		writeGroup(&b, g)
		b.WriteByte('\n')
	}

	if p.Roles != nil {
		writeRoles(&b, p.Roles)
	}
	if p.Settings != nil {
		if p.Roles != nil {
			b.WriteByte('\n')
		}
		writeSettings(&b, p.Settings)
	}
	if len(p.Rules) > 0 && (len(p.Groups) > 0 || p.Settings != nil || p.Roles != nil) {
		b.WriteByte('\n')
	}

	for _, r := range p.Rules {
		writeRule(&b, r)
		b.WriteByte('\n')
	}

	// Remove trailing newlines, keep exactly one.
	out := strings.TrimRight(b.String(), "\n")
	if out == "" {
		return []byte{}
	}
	return []byte(out + "\n")
}

// FormatModel writes the canonical text of the JSON model p: the model the
// policy forms send, rendered with Format, so that every field of the model
// reaches the text.
//
// The fields the JSON leaves out are filled in: the lists the language
// requires (a group's members, the policy approvers, the owners) become
// empty lists, so the text stays valid and the compiler says what is
// missing. A model the language cannot carry (a rule with both connector
// blocks) is refused with the error the compiler reports for the same text:
// the text would keep one of the two blocks and drop the other, and the
// policy would silently lose it.
func FormatModel(p *Policy) ([]byte, []Error) {
	if p == nil {
		return []byte{}, nil
	}
	filled := *p
	if p.Groups != nil {
		groups := make([]Group, len(p.Groups))
		copy(groups, p.Groups)
		for i := range groups {
			groups[i].Members = emptyIfNil(groups[i].Members)
		}
		filled.Groups = groups
	}
	if p.Settings != nil {
		settings := *p.Settings
		settings.PolicyApprovers = emptyIfNil(settings.PolicyApprovers)
		filled.Settings = &settings
	}
	if p.Roles != nil {
		roles := *p.Roles
		roles.Owners = emptyIfNil(roles.Owners)
		filled.Roles = &roles
	}
	for _, r := range filled.Rules {
		n := 0
		for _, set := range []bool{r.SSH != nil, r.K8s != nil, r.AWS != nil} {
			if set {
				n++
			}
		}
		if n > 1 {
			return nil, []Error{{Line: 0, Col: 0, Code: "duplicate", Msg: "a rule must have exactly one connector block, ssh, k8s or aws"}}
		}
	}
	out := Format(&filled)
	if errs := checkModelText(out); len(errs) > 0 {
		return nil, errs
	}
	return out, nil
}

// emptyIfNil returns the list, or an empty list when it is nil: the text
// writes an empty list rather than nothing.
func emptyIfNil(items []string) []string {
	if items == nil {
		return []string{}
	}
	return items
}

// ---------------------------------------------------------------------------
// Value rendering.

func renderValue(v string, items []string) string {
	if items == nil {
		return v
	}
	return "[" + quoteJoin(items) + "]"
}

func quoteJoin(items []string) string {
	parts := make([]string, len(items))
	for i, it := range items {
		parts[i] = quote(it)
	}
	return strings.Join(parts, ", ")
}

// ---------------------------------------------------------------------------
// Block writing.

type lineItem struct {
	name  string
	value string   // rendered value (single-line)
	items []string // if set, this is a list
}

// writeBlock writes `name ["label"] { attrs }` at the given indent.
// Attributes are aligned on "="; lists that exceed 80 cols go multi-line.
func writeBlock(b *strings.Builder, name, label, indent string, attrs []lineItem) {
	header := name
	if label != "" {
		header += " " + quote(label)
	}
	if len(attrs) == 0 {
		b.WriteString(indent + header + " {}\n")
		return
	}
	b.WriteString(indent + header + " {\n")
	inner := indent + "  "

	// Find max name length for alignment.
	maxLen := 0
	for _, a := range attrs {
		if len(a.name) > maxLen {
			maxLen = len(a.name)
		}
	}

	for _, a := range attrs {
		writeAttrLine(b, inner, a, maxLen)
	}
	b.WriteString(indent + "}\n")
}

// ---------------------------------------------------------------------------
// Top-level blocks.

func writeGroup(b *strings.Builder, g Group) {
	var attrs []lineItem
	if g.Description != "" {
		attrs = append(attrs, lineItem{name: "description", value: quote(g.Description)})
	}
	attrs = append(attrs, lineItem{name: "members", items: g.Members})
	if len(g.Agents) > 0 {
		attrs = append(attrs, lineItem{name: "agents", items: g.Agents})
	}
	writeBlock(b, "group", g.Name, "", attrs)
}

func writeSettings(b *strings.Builder, s *Settings) {
	var attrs []lineItem
	attrs = append(attrs, lineItem{name: "policy_approvers", items: s.PolicyApprovers})
	if s.PolicyApprovals != 1 {
		attrs = append(attrs, lineItem{name: "policy_approvals", value: strconv.Itoa(s.PolicyApprovals)})
	}
	if s.ApprovalWindow != "" && s.ApprovalWindow != "10m" {
		attrs = append(attrs, lineItem{name: "approval_window", value: quote(s.ApprovalWindow)})
	}
	// The default reason pattern: every approve and allow rule that sets
	// no pattern of its own must match it.
	if s.ReasonPattern != "" {
		attrs = append(attrs, lineItem{name: "reason_pattern", value: quote(s.ReasonPattern)})
	}
	if s.ReasonHint != "" {
		attrs = append(attrs, lineItem{name: "reason_hint", value: quote(s.ReasonHint)})
	}
	// two_person is written only when the file sets it: without it the
	// default follows the roles block.
	if s.TwoPerson != nil {
		attrs = append(attrs, lineItem{name: "two_person", value: strconv.FormatBool(*s.TwoPerson)})
	}
	writeBlock(b, "settings", "", "", attrs)
}

// writeRoles writes the roles block: the owners, then the admins. The
// admins are left out when there are none (the default is empty).
func writeRoles(b *strings.Builder, r *Roles) {
	var attrs []lineItem
	attrs = append(attrs, lineItem{name: "owners", items: r.Owners})
	if len(r.Admins) > 0 {
		attrs = append(attrs, lineItem{name: "admins", items: r.Admins})
	}
	writeBlock(b, "roles", "", "", attrs)
}

func writeRule(b *strings.Builder, r Rule) {
	var attrs []lineItem
	if r.Description != "" {
		attrs = append(attrs, lineItem{name: "description", value: quote(r.Description)})
	}
	if r.Decision != "" && r.Decision != "approve" {
		attrs = append(attrs, lineItem{name: "decision", value: quote(r.Decision)})
	}
	if r.Agents != nil && !(len(r.Agents) == 1 && r.Agents[0] == "*") {
		attrs = append(attrs, lineItem{name: "agents", items: r.Agents})
	}
	// The reason pattern: the request's reason must match it for the rule
	// to cover the request.
	if r.ReasonPattern != "" {
		attrs = append(attrs, lineItem{name: "reason_pattern", value: quote(r.ReasonPattern)})
	}
	if r.ReasonHint != "" {
		attrs = append(attrs, lineItem{name: "reason_hint", value: quote(r.ReasonHint)})
	}
	if r.Decision != "deny" && r.MaxTTLSeconds != 0 {
		attrs = append(attrs, lineItem{name: "max_ttl", value: quote(secondsToDuration(r.MaxTTLSeconds))})
	}
	if r.Decision != "deny" && len(r.Approvers) > 0 {
		attrs = append(attrs, lineItem{name: "approvers", items: r.Approvers})
	}
	if r.Decision != "deny" && r.Approvals != 1 {
		attrs = append(attrs, lineItem{name: "approvals", value: strconv.Itoa(r.Approvals)})
	}
	// notify is an allow-rule-only flag; emit it when
	// it is explicitly set (the default true is omitted in text).
	if r.Decision == "allow" && r.Notify != nil {
		attrs = append(attrs, lineItem{name: "notify", value: strconv.FormatBool(*r.Notify)})
	}

	// Connector block (written inline after agents, before max_ttl).
	connector := ""
	if r.SSH != nil {
		connector = formatSSH(r.SSH, "  ")
	} else if r.K8s != nil {
		connector = formatK8s(r.K8s, "  ")
	} else if r.AWS != nil {
		connector = formatAWS(r.AWS, "  ")
	}
	if connector != "" {
		writeRuleWithConnector(b, r, attrs, connector)
		return
	}
	writeBlock(b, "rule", r.Name, "", attrs)
}

// writeRuleWithConnector writes a rule with a connector block placed after
// the agents attribute (or at the start if no agents).
func writeRuleWithConnector(b *strings.Builder, r Rule, attrs []lineItem, connector string) {
	connName := "ssh"
	if r.K8s != nil {
		connName = "k8s"
	}
	if r.AWS != nil {
		connName = "aws"
	}
	maxLen := len(connName)
	for _, a := range attrs {
		if len(a.name) > maxLen {
			maxLen = len(a.name)
		}
	}

	b.WriteString("rule " + quote(r.Name) + " {\n")
	// The connector block goes after the scalar attributes (description,
	// decision, agents) and before max_ttl/approvers/approvals/notify.
	for _, a := range attrs {
		if a.name == "max_ttl" || a.name == "approvers" || a.name == "approvals" || a.name == "notify" {
			break
		}
		writeAttrLine(b, "  ", a, maxLen)
	}
	// Connector block.
	b.WriteString(connector)
	// Write attrs after the connector (max_ttl, approvers, approvals, notify).
	for _, a := range attrs {
		if a.name != "max_ttl" && a.name != "approvers" && a.name != "approvals" && a.name != "notify" {
			continue
		}
		writeAttrLine(b, "  ", a, maxLen)
	}
	b.WriteString("}\n")
}

// writeAttrLine writes one attribute with its "=" aligned at maxLen, spilling
// a long list onto one item per line with a trailing comma.
func writeAttrLine(b *strings.Builder, indent string, a lineItem, maxLen int) {
	pad := strings.Repeat(" ", maxLen-len(a.name))
	val := renderValue(a.value, a.items)
	line := indent + a.name + pad + " = " + val
	if len(line) <= 80 {
		b.WriteString(line + "\n")
		return
	}
	// Multi-line list.
	if a.items != nil {
		b.WriteString(indent + a.name + pad + " = [\n")
		for _, it := range a.items {
			b.WriteString(indent + "  " + quote(it) + ",\n")
		}
		b.WriteString(indent + "]\n")
		return
	}
	// Single value that's too long — write as-is (shouldn't happen).
	b.WriteString(line + "\n")
}

// formatSSH renders the ssh block at the given indent (relative to the rule).
func formatSSH(s *SSHPolicy, indent string) string {
	var attrs []lineItem
	if len(s.Hosts) > 0 {
		attrs = append(attrs, lineItem{name: "hosts", items: s.Hosts})
	}
	if len(s.Logins) > 0 {
		attrs = append(attrs, lineItem{name: "logins", items: s.Logins})
	}
	if len(s.Commands) > 0 {
		attrs = append(attrs, lineItem{name: "commands", items: s.Commands})
	}
	if s.FullShell {
		attrs = append(attrs, lineItem{name: "full_shell", value: "true"})
	}
	var b strings.Builder
	writeBlock(&b, "ssh", "", indent, attrs)
	return b.String()
}

// formatK8s renders the k8s block at the given indent (relative to the rule).
func formatK8s(k *K8sPolicy, indent string) string {
	var attrs []lineItem
	if k.Cluster != "" {
		attrs = append(attrs, lineItem{name: "cluster", value: quote(k.Cluster)})
	}
	if len(k.Namespaces) > 0 {
		attrs = append(attrs, lineItem{name: "namespaces", items: k.Namespaces})
	}
	if len(k.Resources) > 0 {
		attrs = append(attrs, lineItem{name: "resources", items: k.Resources})
	}
	if len(k.Verbs) > 0 {
		attrs = append(attrs, lineItem{name: "verbs", items: k.Verbs})
	}
	if len(k.Names) > 0 {
		attrs = append(attrs, lineItem{name: "names", items: k.Names})
	}
	var b strings.Builder
	writeBlock(&b, "k8s", "", indent, attrs)
	return b.String()
}

// formatAWS renders the aws block at the given indent (relative to the rule).
func formatAWS(w *AWSPolicy, indent string) string {
	var attrs []lineItem
	if w.Account != "" {
		attrs = append(attrs, lineItem{name: "account", value: quote(w.Account)})
	}
	if w.Role != "" {
		attrs = append(attrs, lineItem{name: "role", value: quote(w.Role)})
	}
	if len(w.Actions) > 0 {
		attrs = append(attrs, lineItem{name: "actions", items: w.Actions})
	}
	if len(w.Resources) > 0 {
		attrs = append(attrs, lineItem{name: "resources", items: w.Resources})
	}
	if len(w.Regions) > 0 {
		attrs = append(attrs, lineItem{name: "regions", items: w.Regions})
	}
	var b strings.Builder
	writeBlock(&b, "aws", "", indent, attrs)
	return b.String()
}

// secondsToDuration renders seconds as the canonical duration form (s|m|h).
func secondsToDuration(n int) string {
	switch {
	case n%3600 == 0:
		return strconv.Itoa(n/3600) + "h"
	case n%60 == 0:
		return strconv.Itoa(n/60) + "m"
	default:
		return strconv.Itoa(n) + "s"
	}
}

// checkModelText refuses, as the lexer does, any code point in the rendered
// text that policy text may not contain (see disallowedRune): a model reaching
// the form path cannot save what the text editor would reject. Format escapes
// only ", \\, newline and tab, so a refused rune shows up raw in the output.
func checkModelText(out []byte) []Error {
	line := 1
	for _, r := range string(out) {
		if r == '\n' {
			line++
			continue
		}
		if r == '\t' {
			continue
		}
		if disallowedRune(r) {
			return []Error{{Line: line, Code: "bad_string", Msg: disallowedRuneMsg(r) + " (line " + strconv.Itoa(line) + " of the rendered policy)"}}
		}
	}
	return nil
}
