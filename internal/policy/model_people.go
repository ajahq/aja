package policy

import (
	"sort"
	"strconv"
	"strings"
)

// The 0.4 model has three texts: People, Targets and Rules. This file is
// the People text: roles, teams, the mapping of company sign-in subjects to
// people, and governance (who approves a change to each text).
//
// The graph is one way: Rules name teams, roles, targets and agents.
// People name agents (a team of approver agents) and nothing else. Targets
// name nothing outside themselves. The compilers have no syntax for the
// other directions, so a Targets text that writes "approvers" or a People
// text that writes "hosts" is an unknown_item error.

// The text names. A proposal is for exactly one of them.
const (
	TextPeople  = "people"
	TextTargets = "targets"
	TextRules   = "rules"
)

// ValidText reports whether name is one of the three text names.
func ValidText(name string) bool {
	return name == TextPeople || name == TextTargets || name == TextRules
}

// Role names an approver entry "role:<name>" may use.
const (
	RolePrefix = "role:"
	RoleOwner  = "owner"
	RoleAdmin  = "admin"
)

// ApproverRole reports whether an approvers entry is a role entry and which
// role it names ("role:owner" gives "owner"). The role may still be unknown.
func ApproverRole(entry string) (string, bool) {
	if strings.HasPrefix(entry, RolePrefix) {
		return entry[len(RolePrefix):], true
	}
	return "", false
}

// SSOEntry maps one company sign-in subject (the "sub" claim) to a person.
type SSOEntry struct {
	Subject string `json:"subject"`
	Person  string `json:"person"`
}

// Governance says who approves a change to each of the three texts: the
// teams, and how many approvals are needed. TwoPerson is the explicit
// two-person rule (nil: the default, on when there is a roles block).
type Governance struct {
	RulesApprovers   []string `json:"rules_approvers"`
	RulesApprovals   int      `json:"rules_approvals"`
	TargetsApprovers []string `json:"targets_approvers"`
	TargetsApprovals int      `json:"targets_approvals"`
	PeopleApprovers  []string `json:"people_approvers"`
	PeopleApprovals  int      `json:"people_approvals"`
	TwoPerson        *bool    `json:"two_person,omitempty"`
}

// PeopleDoc is the compiled People text.
type PeopleDoc struct {
	Roles      *Roles      `json:"roles,omitempty"`
	Teams      []Group     `json:"teams"`
	SSO        []SSOEntry  `json:"sso,omitempty"`
	Governance *Governance `json:"governance,omitempty"`
}

// PeopleOptions are the facts about the server a People text cannot state.
type PeopleOptions struct {
	// Agents are the names of every agent (the enrolled agents). A team
	// lists agents only from here, and an agent never holds a role.
	Agents []string
	// ApproverAgents are the agents that have an approver key.
	ApproverAgents []string
}

// refuseGroup is the error for the old keyword.
func refuseGroup(b Block, add func(int, int, string, string)) {
	add(b.IdentLine, b.IdentCol, "group_renamed", "group was renamed: write team \""+b.Label+"\" instead")
}

// CompilePeople compiles a parsed People text.
func CompilePeople(f *File, o PeopleOptions) (*PeopleDoc, []Error) {
	errs := []Error{}
	add := func(line, col int, code, msg string) {
		errs = append(errs, Error{Line: line, Col: col, Code: code, Msg: msg})
	}
	doc := &PeopleDoc{Teams: []Group{}}
	for _, a := range f.Attrs {
		add(a.IdentLine, a.IdentCol, "unknown_item", "unknown attribute "+a.Name)
	}

	known := map[string]bool{}
	for _, a := range o.Agents {
		known[a] = true
	}
	approver := map[string]bool{}
	for _, a := range o.ApproverAgents {
		approver[a] = true
	}
	ceil := Ceilings{Agents: o.Agents, ApproverAgents: o.ApproverAgents}

	teamNames := map[string]bool{}
	subjects := map[string]bool{}
	var rolesBlock, govBlock *Block
	for i := range f.Blocks {
		b := f.Blocks[i]
		switch b.Name {
		case "team":
			if teamNames[b.Label] {
				add(b.LabelLine, b.LabelCol, "duplicate_name", "duplicate team name \""+b.Label+"\"")
				continue
			}
			teamNames[b.Label] = true
			g, gErrs := compileGroup(b, ceil)
			errs = append(errs, gErrs...)
			if len(gErrs) == 0 {
				doc.Teams = append(doc.Teams, *g)
			}
		case "group":
			refuseGroup(b, add)
		case "roles":
			if rolesBlock != nil {
				add(b.IdentLine, b.IdentCol, "duplicate", "at most one roles block")
				continue
			}
			rolesBlock = &f.Blocks[i]
		case "governance":
			if govBlock != nil {
				add(b.IdentLine, b.IdentCol, "duplicate", "at most one governance block")
				continue
			}
			govBlock = &f.Blocks[i]
		case "sso":
			if subjects[b.Label] {
				add(b.LabelLine, b.LabelCol, "duplicate_name", "duplicate sso subject \""+b.Label+"\"")
				continue
			}
			subjects[b.Label] = true
			e, eErrs := compileSSO(b)
			errs = append(errs, eErrs...)
			if len(eErrs) == 0 {
				doc.SSO = append(doc.SSO, *e)
			}
		default:
			add(b.IdentLine, b.IdentCol, "unknown_item", "unknown top-level block "+b.Name+" (the People text has roles, team, sso and governance)")
		}
	}

	// An agent never holds a role: the agents of the server and the agents
	// the teams list are the names a role may not use.
	agentNames := map[string]bool{}
	for a := range known {
		agentNames[a] = true
	}
	for _, g := range doc.Teams {
		for _, a := range g.Agents {
			agentNames[a] = true
		}
	}
	for a := range groupAgentNames(f) {
		agentNames[a] = true
	}
	for i := range f.Blocks {
		if f.Blocks[i].Name != "team" {
			continue
		}
		if list, ok := blockStringList(&f.Blocks[i], "agents"); ok {
			for _, a := range list {
				agentNames[a] = true
			}
		}
	}
	if rolesBlock != nil {
		r, rErrs := compileRoles(*rolesBlock, agentNames)
		errs = append(errs, rErrs...)
		if len(rErrs) == 0 {
			doc.Roles = r
		}
	}

	// The SSO people must be well formed (a person name).
	if govBlock != nil {
		g, gErrs := compileGovernance(*govBlock, doc.Teams)
		errs = append(errs, gErrs...)
		if len(gErrs) == 0 {
			doc.Governance = g
		}
	}
	if len(errs) == 0 && doc.Governance != nil {
		errs = append(errs, governanceSatisfiable(doc, govBlock)...)
	}
	return doc, sortedErrors(errs)
}

// blockStringList reads a string-list attribute of a block without errors.
func blockStringList(b *Block, name string) ([]string, bool) {
	for i := range b.Attrs {
		if b.Attrs[i].Name == name {
			return stringListValue(b.Attrs[i].Val)
		}
	}
	return nil, false
}

func compileSSO(b Block) (*SSOEntry, []Error) {
	errs := []Error{}
	add := func(line, col int, code, msg string) {
		errs = append(errs, Error{Line: line, Col: col, Code: code, Msg: msg})
	}
	if b.Label == "" {
		add(b.IdentLine, b.IdentCol, "missing", "an sso block needs the subject as its label")
	}
	e := &SSOEntry{Subject: b.Label}
	if a, ok := findAttr(&b, "person", add); ok {
		if s, ok2 := stringScalar(a.Val, add); ok2 {
			if !validName(s) {
				add(a.Val.Line, a.Val.Col, "bad_name", "invalid person name "+s)
			}
			e.Person = s
		}
	} else {
		add(b.IdentLine, b.IdentCol, "missing", "person is required")
	}
	for _, a := range b.Attrs {
		if a.Name != "person" {
			add(a.IdentLine, a.IdentCol, "unknown_item", "unknown attribute "+a.Name)
		}
	}
	for _, bb := range b.Blocks {
		add(bb.IdentLine, bb.IdentCol, "unknown_item", "unknown block "+bb.Name)
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return e, nil
}

// governance attribute names, in the order the formatter writes them.
var governanceAttrs = []string{
	"rules_approvers", "rules_approvals",
	"targets_approvers", "targets_approvals",
	"people_approvers", "people_approvals",
	"two_person",
}

func compileGovernance(b Block, teams []Group) (*Governance, []Error) {
	errs := []Error{}
	add := func(line, col int, code, msg string) {
		errs = append(errs, Error{Line: line, Col: col, Code: code, Msg: msg})
	}
	teamSet := map[string]*Group{}
	for i := range teams {
		teamSet[teams[i].Name] = &teams[i]
	}
	g := &Governance{RulesApprovals: 1, TargetsApprovals: 1, PeopleApprovals: 1}

	approvers := func(name string) ([]string, bool) {
		a, ok := findAttr(&b, name, add)
		if !ok {
			return nil, false
		}
		list := stringList(a.Val, add)
		if list == nil {
			return nil, true
		}
		if len(list) == 0 {
			add(a.Val.Line, a.Val.Col, "bad_type", name+" must name at least one team")
		}
		seen := map[string]bool{}
		for _, t := range list {
			if seen[t] {
				add(a.Val.Line, a.Val.Col, "duplicate_value", "duplicate team "+t)
			}
			seen[t] = true
			tm, ok := teamSet[t]
			if !ok {
				add(a.Val.Line, a.Val.Col, "unknown_team", "unknown team "+t)
				continue
			}
			// Agents can never approve a change to a text.
			if len(tm.Agents) > 0 {
				add(a.Val.Line, a.Val.Col, "agents_cannot_approve_policy", "agents cannot approve policy changes")
			}
		}
		return list, true
	}
	count := func(name string, dst *int) {
		a, ok := findAttr(&b, name, add)
		if !ok {
			return
		}
		n, ok2 := intScalar(a.Val, add)
		if !ok2 {
			return
		}
		if n < 1 {
			add(a.Val.Line, a.Val.Col, "bad_type", name+" must be at least 1")
			return
		}
		*dst = n
	}

	if l, ok := approvers("rules_approvers"); !ok {
		add(b.IdentLine, b.IdentCol, "missing", "rules_approvers is required")
	} else {
		g.RulesApprovers = l
	}
	count("rules_approvals", &g.RulesApprovals)
	// The other two default to the rules approvers and their count.
	if l, ok := approvers("targets_approvers"); ok {
		g.TargetsApprovers = l
	} else {
		g.TargetsApprovers = append([]string(nil), g.RulesApprovers...)
		g.TargetsApprovals = g.RulesApprovals
	}
	count("targets_approvals", &g.TargetsApprovals)
	if l, ok := approvers("people_approvers"); ok {
		g.PeopleApprovers = l
	} else {
		g.PeopleApprovers = append([]string(nil), g.RulesApprovers...)
		g.PeopleApprovals = g.RulesApprovals
	}
	count("people_approvals", &g.PeopleApprovals)
	if a, ok := findAttr(&b, "two_person", add); ok {
		if v, ok2 := boolScalar(a.Val, add); ok2 {
			g.TwoPerson = &v
		}
	}
	for _, a := range b.Attrs {
		known := false
		for _, n := range governanceAttrs {
			if a.Name == n {
				known = true
			}
		}
		if !known {
			add(a.IdentLine, a.IdentCol, "unknown_item", "unknown attribute "+a.Name)
		}
	}
	for _, bb := range b.Blocks {
		add(bb.IdentLine, bb.IdentCol, "unknown_item", "unknown block "+bb.Name)
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return g, nil
}

// roleMembers returns the people an approver entry "role:<x>" stands for:
// the owners for role:owner, the admins and the owners for role:admin (an
// owner is an admin too).
func roleMembers(r *Roles, role string) []string {
	if r == nil {
		return nil
	}
	switch role {
	case RoleOwner:
		return r.Owners
	case RoleAdmin:
		out := append([]string(nil), r.Admins...)
		return append(out, r.Owners...)
	}
	return nil
}

// ApproverSet returns the distinct approvers a list of team and role
// entries stands for: the people, and "agent:<name>" for each agent of a
// team. ok is false when an entry is unknown.
func ApproverSet(p *Policy, entries []string) (set map[string]bool, ok bool) {
	set = map[string]bool{}
	ok = true
	for _, e := range entries {
		if role, isRole := ApproverRole(e); isRole {
			if role != RoleOwner && role != RoleAdmin {
				ok = false
				continue
			}
			if p == nil || p.Roles == nil {
				ok = false
				continue
			}
			for _, m := range roleMembers(p.Roles, role) {
				set[m] = true
			}
			continue
		}
		found := false
		if p != nil {
			for _, g := range p.Groups {
				if g.Name != e {
					continue
				}
				found = true
				for _, m := range g.Members {
					set[m] = true
				}
				for _, a := range g.Agents {
					set["agent:"+a] = true
				}
			}
		}
		if !found {
			ok = false
		}
	}
	return set, ok
}

// governanceSatisfiable checks that each approver list has at least as many
// distinct members as the approvals it asks for (the same check the old
// settings block had, now for the three texts).
func governanceSatisfiable(doc *PeopleDoc, b *Block) []Error {
	errs := []Error{}
	p := &Policy{Groups: doc.Teams, Roles: doc.Roles}
	g := doc.Governance
	line, col := b.IdentLine, b.IdentCol
	check := func(name string, teams []string, approvals int) {
		set, ok := ApproverSet(p, teams)
		if ok && len(set) < approvals {
			errs = append(errs, Error{Line: line, Col: col, Code: "unsatisfiable",
				Msg: name + " teams have only " + strconv.Itoa(len(set)) + " distinct members but " + strings.TrimSuffix(name, "_approvers") + "_approvals is " + strconv.Itoa(approvals)})
		}
	}
	check("rules_approvers", g.RulesApprovers, g.RulesApprovals)
	check("targets_approvers", g.TargetsApprovers, g.TargetsApprovals)
	check("people_approvers", g.PeopleApprovers, g.PeopleApprovals)
	return errs
}

// ---------------------------------------------------------------------------
// Format.

// FormatPeople writes the canonical People text: roles, teams (by name),
// sso entries (by subject), then governance. Format(Parse(Format(x))) is
// byte-identical.
func FormatPeople(d *PeopleDoc) []byte {
	var b strings.Builder
	sections := 0
	sep := func() {
		if sections > 0 {
			b.WriteByte('\n')
		}
		sections++
	}
	if d.Roles != nil {
		sep()
		writeRoles(&b, d.Roles)
	}
	teams := append([]Group(nil), d.Teams...)
	sort.Slice(teams, func(i, j int) bool { return teams[i].Name < teams[j].Name })
	for _, g := range teams {
		sep()
		writeTeam(&b, g)
	}
	sso := append([]SSOEntry(nil), d.SSO...)
	sort.Slice(sso, func(i, j int) bool { return sso[i].Subject < sso[j].Subject })
	for _, e := range sso {
		sep()
		writeBlock(&b, "sso", e.Subject, "", []lineItem{{name: "person", value: quote(e.Person)}})
	}
	if d.Governance != nil {
		sep()
		writeGovernance(&b, d.Governance)
	}
	return finishText(&b)
}

func finishText(b *strings.Builder) []byte {
	out := strings.TrimRight(b.String(), "\n")
	if out == "" {
		return []byte{}
	}
	return []byte(out + "\n")
}

func writeTeam(b *strings.Builder, g Group) {
	var attrs []lineItem
	if g.Description != "" {
		attrs = append(attrs, lineItem{name: "description", value: quote(g.Description)})
	}
	attrs = append(attrs, lineItem{name: "members", items: emptyIfNil(g.Members)})
	if len(g.Agents) > 0 {
		attrs = append(attrs, lineItem{name: "agents", items: g.Agents})
	}
	writeBlock(b, "team", g.Name, "", attrs)
}

func writeGovernance(b *strings.Builder, g *Governance) {
	var attrs []lineItem
	attrs = append(attrs, lineItem{name: "rules_approvers", items: emptyIfNil(g.RulesApprovers)})
	if g.RulesApprovals != 1 {
		attrs = append(attrs, lineItem{name: "rules_approvals", value: strconv.Itoa(g.RulesApprovals)})
	}
	attrs = append(attrs, lineItem{name: "targets_approvers", items: emptyIfNil(g.TargetsApprovers)})
	if g.TargetsApprovals != 1 {
		attrs = append(attrs, lineItem{name: "targets_approvals", value: strconv.Itoa(g.TargetsApprovals)})
	}
	attrs = append(attrs, lineItem{name: "people_approvers", items: emptyIfNil(g.PeopleApprovers)})
	if g.PeopleApprovals != 1 {
		attrs = append(attrs, lineItem{name: "people_approvals", value: strconv.Itoa(g.PeopleApprovals)})
	}
	if g.TwoPerson != nil {
		attrs = append(attrs, lineItem{name: "two_person", value: strconv.FormatBool(*g.TwoPerson)})
	}
	writeBlock(b, "governance", "", "", attrs)
}
