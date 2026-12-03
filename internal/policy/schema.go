package policy

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// CompileOptions carries the facts about the server that the policy file
// cannot state. Compile works without them; the server passes the
// configured agent names so that the compiler can refuse an agent in the
// roles (docs/policy.md).
type CompileOptions struct {
	// Agents are the names of the configured agents (the server config).
	Agents []string
	// Legacy lets what an older aja accepted through (harden.go): the 0.3
	// migration compiles a policy that is already running.
	Legacy bool
}

// Compile applies every rule of the policy schema to the parsed
// file, collecting ALL errors (each with line:col, code, message), sorted
// by line then col. The returned policy is only meaningful when errs is
// empty. ceil needs to be a full policy.Ceilings, including the agents and
// the approver agents (agents with an approver_key).
func Compile(f *File, ceil Ceilings) (*Policy, []Error) {
	return CompileWithOptions(f, ceil, CompileOptions{})
}

// CompileWithOptions is Compile with the extra facts of CompileOptions.
func CompileWithOptions(f *File, ceil Ceilings, opts CompileOptions) (*Policy, []Error) {
	// Compile all groups first so that rules can reference them
	// (unknown_group is checked against the full set, in file order).
	errs := []Error{}
	add := func(line, col int, code, msg string) {
		errs = append(errs, Error{Line: line, Col: col, Code: code, Msg: msg})
	}
	if ceil.hard == nil {
		ceil.hard = &hardSink{legacy: opts.Legacy}
	}

	p := &Policy{}

	// The names that can never hold a role: the configured agents and the
	// agents the groups of this file list.
	agentNames := map[string]bool{}
	for _, a := range ceil.Agents {
		agentNames[a] = true
	}
	for _, a := range opts.Agents {
		agentNames[a] = true
	}
	for a := range groupAgentNames(f) {
		agentNames[a] = true
	}

	// Track names for duplicate_name checks.
	groupNames := map[string]bool{}
	ruleNames := map[string]bool{}

	var settings *Settings
	var rolesBlock *Block
	var rules []Block
	for _, b := range f.Blocks {
		switch b.Name {
		case "group":
			if groupNames[b.Label] {
				add(b.LabelLine, b.LabelCol, "duplicate_name", "duplicate group name \""+b.Label+"\"")
				continue
			}
			groupNames[b.Label] = true
			g, gErrs := compileGroup(b, ceil)
			errs = append(errs, gErrs...)
			if len(gErrs) == 0 {
				p.Groups = append(p.Groups, *g)
			}
		case "rule":
			rules = append(rules, b)
		case "settings":
			if settings != nil {
				add(b.IdentLine, b.IdentCol, "duplicate", "at most one settings block")
				continue
			}
			s, sErrs := compileSettings(b)
			errs = append(errs, sErrs...)
			if len(sErrs) == 0 {
				settings = s
			}
		case "roles":
			if rolesBlock != nil {
				add(b.IdentLine, b.IdentCol, "duplicate", "at most one roles block")
				continue
			}
			rolesBlock = &b
		default:
			add(b.IdentLine, b.IdentCol, "unknown_item", "unknown top-level block "+b.Name)
		}
	}
	if settings != nil {
		// Groups named in settings.policy_approvers must not have agents
		// (agents can never approve policy changes). Only a non-empty
		// agents list counts: an editor-saved policy may carry
		// agents = [] on every group.
		for _, ag := range settings.PolicyApprovers {
			for i := range f.Blocks {
				b := &f.Blocks[i]
				if b.Name != "group" || b.Label != ag {
					continue
				}
				if a, ok := findAttr(b, "agents", nil); ok && len(a.Val.Items) > 0 {
					add(a.Val.Line, a.Val.Col, "agents_cannot_approve_policy", "agents cannot approve policy changes")
				}
			}
		}
		p.Settings = settings
	}
	if rolesBlock != nil {
		// The roles block is compiled after the groups, so that it can
		// tell an agent from a person.
		r, rErrs := compileRoles(*rolesBlock, agentNames)
		errs = append(errs, rErrs...)
		if len(rErrs) == 0 {
			p.Roles = r
		}
	}
	for _, b := range rules {
		if ruleNames[b.Label] {
			add(b.LabelLine, b.LabelCol, "duplicate_name", "duplicate rule name \""+b.Label+"\"")
			continue
		}
		ruleNames[b.Label] = true
		r, rErrs := compileRule(b, ceil, p.Groups, nil)
		errs = append(errs, rErrs...)
		if len(rErrs) == 0 {
			p.Rules = append(p.Rules, *r)
		}
	}

	// Satisfiability checks (need all groups compiled).
	if len(errs) == 0 {
		errs = append(errs, satisfiableChecks(p, add)...)
	}

	return p, sortedErrors(errs)
}

// ---------------------------------------------------------------------------
// Value helpers.

// stringList extracts a []string from a value that must be a list of
// strings; appends an error and returns nil on type mismatch.
func stringList(v Value, add func(int, int, string, string)) []string {
	if v.Kind != "list" {
		add(v.Line, v.Col, "bad_type", "expected a list of strings")
		return nil
	}
	out := make([]string, 0, len(v.Items))
	for _, it := range v.Items {
		if it.Kind != "string" {
			add(it.Line, it.Col, "bad_type", "expected a string")
			return nil
		}
		out = append(out, it.Str)
	}
	return out
}

// intScalar extracts an integer value.
func intScalar(v Value, add func(int, int, string, string)) (int, bool) {
	if v.Kind != "integer" {
		add(v.Line, v.Col, "bad_type", "expected an integer")
		return 0, false
	}
	if v.Int < 0 {
		add(v.Line, v.Col, "bad_type", "expected a non-negative integer")
		return 0, false
	}
	return int(v.Int), true
}

// stringScalar extracts a string value.
func stringScalar(v Value, add func(int, int, string, string)) (string, bool) {
	if v.Kind != "string" {
		add(v.Line, v.Col, "bad_type", "expected a string")
		return "", false
	}
	return v.Str, true
}

// boolScalar extracts a bool value.
func boolScalar(v Value, add func(int, int, string, string)) (bool, bool) {
	if v.Kind != "bool" {
		add(v.Line, v.Col, "bad_type", "expected a boolean")
		return false, false
	}
	return v.Bool, true
}

// findAttr locates an attribute by name in a block, returning it and a
// duplicate error if it appears more than once. A nil add suppresses the
// duplicate error (the caller reports it itself, e.g. as
// not_allowed_in_deny).
func findAttr(b *Block, name string, add func(int, int, string, string)) (*Attr, bool) {
	var found *Attr
	for i := range b.Attrs {
		if b.Attrs[i].Name == name {
			if found != nil {
				if add != nil {
					add(b.Attrs[i].IdentLine, b.Attrs[i].IdentCol, "duplicate", "attribute "+name+" appears more than once")
				}
				return found, false
			}
			found = &b.Attrs[i]
		}
	}
	if found == nil {
		return nil, false
	}
	return found, true
}

func findBlock(b *Block, name string, add func(int, int, string, string)) (*Block, bool) {
	var found *Block
	for i := range b.Blocks {
		if b.Blocks[i].Name == name {
			if found != nil {
				add(b.Blocks[i].IdentLine, b.Blocks[i].IdentCol, "duplicate", "block "+name+" appears more than once")
				return found, false
			}
			found = &b.Blocks[i]
		}
	}
	if found == nil {
		return nil, false
	}
	return found, true
}

// ---------------------------------------------------------------------------
// group

// compileGroup compiles one group block. ceil is used to check that agents
// name configured agents with an approver_key.
func compileGroup(b Block, ceil Ceilings) (*Group, []Error) {
	errs := []Error{}
	add := func(line, col int, code, msg string) {
		errs = append(errs, Error{Line: line, Col: col, Code: code, Msg: msg})
	}

	if !validName(b.Label) {
		add(b.LabelLine, b.LabelCol, "bad_name", "invalid name "+b.Label)
	}
	g := &Group{Name: b.Label, Members: []string{}}

	desc, ok := findAttr(&b, "description", add)
	if ok {
		s, ok2 := stringScalar(desc.Val, add)
		if ok2 {
			if len(s) > 200 {
				add(desc.Val.Line, desc.Val.Col, "bad_type", "description is longer than 200 characters")
			} else {
				g.Description = s
			}
		}
	}
	members, ok := findAttr(&b, "members", add)
	if !ok {
		add(b.IdentLine, b.IdentCol, "missing", "members is required")
	} else {
		list := stringList(members.Val, add)
		if list != nil {
			seen := map[string]bool{}
			for _, m := range list {
				if !validName(m) {
					add(members.Val.Line, members.Val.Col, "bad_name", "invalid person name "+m)
				}
				if seen[m] {
					add(members.Val.Line, members.Val.Col, "duplicate_value", "duplicate member "+m)
				}
				seen[m] = true
			}
			g.Members = list
		}
	}
	agents, ok := findAttr(&b, "agents", add)
	if ok {
		list := stringList(agents.Val, add)
		if list != nil {
			seen := map[string]bool{}
			for _, a := range list {
				// Groups name configured agents only; the worker pattern
				// "<sup>/*" is never allowed here (workers never approve).
				if strings.HasPrefix(a, LabelEntryPrefix) {
					// A team that approves is a list of named agents: an
					// approver is never "whoever carries a label".
					add(agents.Val.Line, agents.Val.Col, "bad_name", "a team lists agents by name, not by label ("+a+")")
					continue
				}
				if !validName(a) || strings.Contains(a, "/") {
					add(agents.Val.Line, agents.Val.Col, "bad_name", "invalid agent name "+a)
				}
				if seen[a] {
					add(agents.Val.Line, agents.Val.Col, "duplicate_value", "duplicate agent "+a)
				}
				seen[a] = true
				if !slices.Contains(ceil.Agents, a) {
					add(agents.Val.Line, agents.Val.Col, "unknown_agent", "unknown agent "+a)
				}
				if !slices.Contains(ceil.ApproverAgents, a) {
					add(agents.Val.Line, agents.Val.Col, "agent_cannot_approve", "agent "+a+" has no approver_key")
				}
			}
			g.Agents = nilIfEmpty(list)
		}
	}
	// At least one of members or agents must be non-empty.
	if len(g.Members) == 0 && len(g.Agents) == 0 {
		add(b.IdentLine, b.IdentCol, "missing", "a group needs members or agents")
	}
	// Unknown attributes.
	for _, a := range b.Attrs {
		switch a.Name {
		case "description", "members", "agents":
		default:
			add(a.IdentLine, a.IdentCol, "unknown_item", "unknown attribute "+a.Name)
		}
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return g, nil
}

// ---------------------------------------------------------------------------
// settings

func compileSettings(b Block) (*Settings, []Error) {
	errs := []Error{}
	add := func(line, col int, code, msg string) {
		errs = append(errs, Error{Line: line, Col: col, Code: code, Msg: msg})
	}

	s := &Settings{PolicyApprovals: 1, ApprovalWindow: "10m"}

	approvers, ok := findAttr(&b, "policy_approvers", add)
	if !ok {
		add(b.IdentLine, b.IdentCol, "missing", "policy_approvers is required")
	} else {
		list := stringList(approvers.Val, add)
		if list != nil {
			if len(list) == 0 {
				add(approvers.Val.Line, approvers.Val.Col, "bad_type", "policy_approvers must name at least one group")
			}
			s.PolicyApprovers = list
		}
	}
	if a, ok := findAttr(&b, "policy_approvals", add); ok {
		n, ok2 := intScalar(a.Val, add)
		if ok2 {
			if n < 1 {
				add(a.Val.Line, a.Val.Col, "bad_type", "policy_approvals must be at least 1")
			} else {
				s.PolicyApprovals = n
			}
		}
	}
	if a, ok := findAttr(&b, "approval_window", add); ok {
		d, ok2 := stringScalar(a.Val, add)
		if ok2 {
			if !validDuration(d) || durationSeconds(d) < 60 || durationSeconds(d) > 86400 {
				add(a.Val.Line, a.Val.Col, "bad_type", "approval_window must be a duration between 1m and 24h")
			} else {
				s.ApprovalWindow = d
			}
		}
	}
	// two_person: the two-person rule. It has no default in
	// the file: the default is true when the policy has a roles block and
	// false when it has none (Policy.TwoPerson).
	if a, ok := findAttr(&b, "two_person", add); ok {
		v, ok2 := boolScalar(a.Val, add)
		if ok2 {
			s.TwoPerson = &v
		}
	}
	// The default reason pattern: every approve and allow rule that sets
	// no pattern of its own must match it.
	hasPattern := false
	if a, ok := findAttr(&b, "reason_pattern", add); a != nil {
		hasPattern = true
		if ok {
			v, ok2 := stringScalar(a.Val, add)
			if ok2 {
				if err := checkReasonPattern(v); err != nil {
					add(a.Val.Line, a.Val.Col, "bad_reason_pattern", err.Error())
				} else {
					s.ReasonPattern = v
					// Compile the pattern once, here: the evaluator
					// reuses it for every request.
					reasonRegexp(v)
				}
			}
		}
	}
	if a, ok := findAttr(&b, "reason_hint", add); ok {
		v, ok2 := stringScalar(a.Val, add)
		if ok2 {
			if len(v) > 200 {
				add(a.Val.Line, a.Val.Col, "bad_type", "reason_hint is longer than 200 characters")
			} else {
				s.ReasonHint = v
				if !hasPattern {
					add(a.Val.Line, a.Val.Col, "reason_hint_without_pattern", "reason_hint needs a reason_pattern")
				}
			}
		}
	}
	for _, a := range b.Attrs {
		switch a.Name {
		case "policy_approvers", "policy_approvals", "approval_window", "two_person", "reason_pattern", "reason_hint":
		default:
			add(a.IdentLine, a.IdentCol, "unknown_item", "unknown attribute "+a.Name)
		}
	}
	for _, bb := range b.Blocks {
		add(bb.IdentLine, bb.IdentCol, "unknown_item", "unknown block "+bb.Name)
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return s, nil
}

// ---------------------------------------------------------------------------
// rule

// ruleLabel returns the line:col to report for a rule-level error: the
// label if present, else the rule ident.
func ruleLabel(b Block) (line, col int) {
	if b.LabelLine != 0 {
		return b.LabelLine, b.LabelCol
	}
	return b.IdentLine, b.IdentCol
}

func compileRule(b Block, ceil Ceilings, groups []Group, _ *[]Error) (*Rule, []Error) {
	return compileRuleIn(b, ceil, groups, nil)
}

// ruleModel is what a rule of the 0.4 Rules text is checked against besides
// the targets: the roles of the People text. A nil *ruleModel is the old
// single-file compile: no role entries, the word "group".
type ruleModel struct {
	roles *Roles
}

// compileRuleIn is compileRule with the 0.4 model facts (nil: old rules).
func compileRuleIn(b Block, ceil Ceilings, groups []Group, rm *ruleModel) (*Rule, []Error) {
	rErrs := []Error{}
	add := func(line, col int, code, msg string) {
		rErrs = append(rErrs, Error{Line: line, Col: col, Code: code, Msg: msg})
	}

	if !validName(b.Label) {
		add(b.LabelLine, b.LabelCol, "bad_name", "invalid name "+b.Label)
	}
	r := &Rule{Name: b.Label, Decision: "approve", Approvals: 1, MaxTTLSeconds: 86400}

	desc, ok := findAttr(&b, "description", add)
	if ok {
		s, ok2 := stringScalar(desc.Val, add)
		if ok2 && len(s) <= 200 {
			r.Description = s
		} else if ok2 {
			add(desc.Val.Line, desc.Val.Col, "bad_type", "description is longer than 200 characters")
		}
	}
	dec, ok := findAttr(&b, "decision", add)
	if ok {
		s, ok2 := stringScalar(dec.Val, add)
		if ok2 {
			if s != "approve" && s != "deny" && s != "allow" {
				add(dec.Val.Line, dec.Val.Col, "bad_type", "decision must be \"approve\", \"deny\" or \"allow\"")
			} else {
				r.Decision = s
			}
		}
	}
	var agentVal Value
	if agents, ok := findAttr(&b, "agents", add); ok {
		agentVal = agents.Val
		list := stringList(agents.Val, add)
		if list != nil {
			if len(list) == 0 {
				add(agents.Val.Line, agents.Val.Col, "missing", "agents must not be empty (omit it to mean every agent)")
			} else {
				r.Agents = list
			}
		}
	}
	if r.Agents == nil {
		r.Agents = []string{"*"}
	}

	isDeny := r.Decision == "deny"
	isAllow := r.Decision == "allow"

	// Exactly one connector block. Both blocks are
	// refused as a duplicate, and neither one is compiled: compiling one of
	// them would leave a connector in the policy that the canonical
	// formatter cannot write, so the applied policy could differ from the
	// text the approver signed. Neither one is compiled when the rule
	// carries both, for the same reason.
	var sshB, k8sB, awsB *Block
	sshB, _ = findBlock(&b, "ssh", add)
	k8sB, _ = findBlock(&b, "k8s", add)
	awsB, _ = findBlock(&b, "aws", add)
	nConn := 0
	for _, x := range []*Block{sshB, k8sB, awsB} {
		if x != nil {
			nConn++
		}
	}
	switch {
	case nConn > 1:
		add(b.IdentLine, b.IdentCol, "duplicate", "a rule must have exactly one connector block, ssh, k8s or aws")
	case sshB != nil:
		compileSSH(r, sshB, ceil, isDeny, add)
	case k8sB != nil:
		compileK8s(r, k8sB, ceil, isDeny, add)
	case awsB != nil:
		compileAWS(r, awsB, ceil, isDeny, add)
	default:
		add(b.IdentLine, b.IdentCol, "missing", "rule must have an ssh, k8s or aws block")
	}
	for i := range b.Blocks {
		if n := b.Blocks[i].Name; n != "ssh" && n != "k8s" && n != "aws" {
			add(b.Blocks[i].IdentLine, b.Blocks[i].IdentCol, "unknown_item", "unknown block "+n)
		}
	}

	// Agents must be known (or *).
	rErrs = append(rErrs, checkAgents(r.Agents, agentVal, ceil, add)...)

	// Approve-only attributes.
	if isDeny {
		for _, name := range []string{"max_ttl", "approvers", "approvals", "reason_pattern", "reason_hint"} {
			if a, ok := findAttr(&b, name, nil); ok {
				add(a.IdentLine, a.IdentCol, "not_allowed_in_deny", name+" is not allowed in a deny rule")
			}
		}
	} else if isAllow {
		// Allow rules: max_ttl is required and
		// at most 30m; approvers/approvals are forbidden.
		mt, ok := findAttr(&b, "max_ttl", add)
		if !ok {
			l, c := ruleLabel(b)
			add(l, c, "missing", "max_ttl is required")
		} else {
			d, ok2 := stringScalar(mt.Val, add)
			if ok2 {
				if !validDuration(d) {
					add(mt.Val.Line, mt.Val.Col, "bad_type", "max_ttl is not a duration")
				} else {
					secs := durationSeconds(d)
					r.MaxTTLSeconds = secs
					if secs > 1800 {
						add(mt.Val.Line, mt.Val.Col, "exceeds_allow_ceiling", "allow rules need max_ttl at most \"30m\"")
					}
					// The connector ceiling still applies, as it does for
					// approve rules.
					if ceilSecs, known := ttlCeiling(r, ceil); known && secs > ceilSecs {
						add(mt.Val.Line, mt.Val.Col, "exceeds_connector", "max_ttl exceeds the connector ceiling")
					}
				}
			}
		}
		for _, name := range []string{"approvers", "approvals"} {
			if a, ok := findAttr(&b, name, nil); ok {
				add(a.IdentLine, a.IdentCol, "not_allowed_in_allow", name+" is not allowed in an allow rule")
			}
		}
		// Never pre-approvable (too_broad): an ssh block without a non-empty
		// commands, or with full_shell = true; a k8s block whose verbs contain
		// anything other than get, list, watch.
		if r.SSH != nil {
			if len(r.SSH.Commands) == 0 || r.SSH.FullShell {
				add(b.IdentLine, b.IdentCol, "too_broad", "allow rules cannot pre-approve a full shell or a scope without fixed commands")
			}
		}
		if r.AWS != nil {
			add(b.IdentLine, b.IdentCol, "too_broad", "allow rules cannot pre-approve AWS access")
		}
		if r.K8s != nil {
			for _, v := range r.K8s.Verbs {
				if v != "get" && v != "list" && v != "watch" {
					add(b.IdentLine, b.IdentCol, "too_broad", "allow rules may only pre-approve the verbs get, list and watch")
					break
				}
			}
		}
	} else {
		mt, ok := findAttr(&b, "max_ttl", add)
		if !ok {
			l, c := ruleLabel(b)
			add(l, c, "missing", "max_ttl is required")
		} else {
			d, ok2 := stringScalar(mt.Val, add)
			if ok2 {
				if !validDuration(d) {
					add(mt.Val.Line, mt.Val.Col, "bad_type", "max_ttl is not a duration")
				} else {
					secs := durationSeconds(d)
					r.MaxTTLSeconds = secs
					if ceilSecs, known := ttlCeiling(r, ceil); known && secs > ceilSecs {
						add(mt.Val.Line, mt.Val.Col, "exceeds_connector", "max_ttl exceeds the connector ceiling")
					}
				}
			}
		}
		app, ok := findAttr(&b, "approvers", add)
		if !ok {
			l, c := ruleLabel(b)
			add(l, c, "missing", "approvers is required")
		} else {
			list := stringList(app.Val, add)
			if list != nil {
				if len(list) == 0 {
					add(app.Val.Line, app.Val.Col, "bad_type", "approvers must name at least one group")
				}
				r.Approvers = list
			}
		}
		if ap, ok := findAttr(&b, "approvals", add); ok {
			n, ok2 := intScalar(ap.Val, add)
			if ok2 {
				if n < 1 {
					add(ap.Val.Line, ap.Val.Col, "bad_type", "approvals must be at least 1")
				} else {
					r.Approvals = n
				}
			}
		}
	}

	// Unknown attributes.
	for _, a := range b.Attrs {
		switch a.Name {
		case "description", "decision", "agents", "max_ttl", "approvers", "approvals", "notify", "reason_pattern", "reason_hint":
		default:
			add(a.IdentLine, a.IdentCol, "unknown_item", "unknown attribute "+a.Name)
		}
	}

	// notify is allowed only in allow rules;
	// elsewhere it is a schema error (only_in_allow).
	if nA, ok := findAttr(&b, "notify", nil); ok && !isAllow {
		add(nA.IdentLine, nA.IdentCol, "only_in_allow", "notify is only allowed in an allow rule")
	}
	if isAllow {
		if nA, ok := findAttr(&b, "notify", add); ok {
			if v, ok2 := boolScalar(nA.Val, add); ok2 {
				r.Notify = &v
			}
		}
	}

	// The reason pattern: the request's reason must match it for the rule
	// to cover the request. A deny rule takes away and ignores the
	// reason, so it refuses the attribute (not_allowed_in_deny, above).
	if !isDeny {
		hasPattern := false
		if a, ok := findAttr(&b, "reason_pattern", add); a != nil {
			hasPattern = true
			if ok {
				v, ok2 := stringScalar(a.Val, add)
				if ok2 {
					if err := checkReasonPattern(v); err != nil {
						add(a.Val.Line, a.Val.Col, "bad_reason_pattern", err.Error())
					} else {
						r.ReasonPattern = v
						// Compile the pattern once, here: the evaluator
						// reuses it for every request.
						reasonRegexp(v)
					}
				}
			}
		}
		if a, ok := findAttr(&b, "reason_hint", add); ok {
			v, ok2 := stringScalar(a.Val, add)
			if ok2 {
				if len(v) > 200 {
					add(a.Val.Line, a.Val.Col, "bad_type", "reason_hint is longer than 200 characters")
				} else {
					r.ReasonHint = v
					if !hasPattern {
						add(a.Val.Line, a.Val.Col, "reason_hint_without_pattern", "reason_hint needs a reason_pattern")
					}
				}
			}
		}
	}

	// Approvers must be known groups (approve rules only).
	if !isDeny && r.Approvers != nil {
		groupNames := map[string]bool{}
		for _, g := range groups {
			groupNames[g.Name] = true
		}
		for _, g := range r.Approvers {
			if rm == nil {
				if !groupNames[g] {
					add(appAttrLine(b), appAttrCol(b), "unknown_group", "unknown group "+g)
				}
				continue
			}
			if role, ok := ApproverRole(g); ok {
				switch {
				case role != RoleOwner && role != RoleAdmin:
					add(appAttrLine(b), appAttrCol(b), "unknown_role", "unknown role "+g+" (write role:owner or role:admin)")
				case rm.roles == nil:
					add(appAttrLine(b), appAttrCol(b), "unknown_role", g+" needs a roles block in the People text")
				}
				continue
			}
			if !groupNames[g] {
				add(appAttrLine(b), appAttrCol(b), "unknown_team", "unknown team "+g+" (the People text does not define it)")
			}
		}
	}

	if len(rErrs) > 0 {
		return nil, rErrs
	}
	return r, nil
}

func appAttrLine(b Block) int {
	for _, a := range b.Attrs {
		if a.Name == "approvers" {
			return a.IdentLine
		}
	}
	return b.IdentLine
}

func appAttrCol(b Block) int {
	for _, a := range b.Attrs {
		if a.Name == "approvers" {
			return a.IdentCol
		}
	}
	return b.IdentCol
}

// checkAgents validates the agents list of a rule: each entry is a
// configured agent name, "*", or the worker pattern "<supervisor>/*" where
// <supervisor> is a configured agent.
func checkAgents(agents []string, val Value, ceil Ceilings, add func(int, int, string, string)) []Error {
	errs := []Error{}
	if val.Kind != "list" {
		// agents was absent or wrong type; handled elsewhere.
		return nil
	}
	known := map[string]bool{"*": true}
	for _, a := range ceil.Agents {
		known[a] = true
	}
	for _, a := range agents {
		if l, ok := EntryLabel(a); ok {
			// "label:<x>" covers the agents that carry the label x. A label
			// no agent has yet is fine (pools create agents later); the
			// editor shows a note for it.
			if !ValidLabel(l) {
				errs = append(errs, Error{Line: val.Line, Col: val.Col, Code: "bad_name", Msg: "invalid label " + l + " (1-32 lowercase letters, digits or '-', starting with a letter)"})
			}
			continue
		}
		if strings.HasPrefix(a, LabelEntryPrefix) {
			errs = append(errs, Error{Line: val.Line, Col: val.Col, Code: "bad_name", Msg: "invalid label entry " + a + " (write label:<name>)"})
			continue
		}
		if strings.Contains(a, "/") {
			// Any form with a "/" is either the worker pattern
			// "<supervisor>/*" (supervisor must be a configured agent) or
			// invalid (bad_name). A pattern whose supervisor itself contains
			// a "/" is not a valid pattern.
			if strings.HasSuffix(a, "/*") {
				sup := a[:len(a)-2]
				if strings.Contains(sup, "/") || !validName(sup) {
					errs = append(errs, Error{Line: val.Line, Col: val.Col, Code: "bad_name", Msg: "invalid agent name " + a})
				} else if !known[sup] {
					errs = append(errs, Error{Line: val.Line, Col: val.Col, Code: "unknown_agent", Msg: "unknown agent " + a})
				}
			} else {
				errs = append(errs, Error{Line: val.Line, Col: val.Col, Code: "bad_name", Msg: "invalid agent name " + a})
			}
			continue
		}
		if !known[a] {
			errs = append(errs, Error{Line: val.Line, Col: val.Col, Code: "unknown_agent", Msg: "unknown agent " + a})
		}
	}
	return errs
}

// compileSSH fills r.SSH and checks ceilings.
func compileSSH(r *Rule, b *Block, ceil Ceilings, isDeny bool, add func(int, int, string, string)) {
	ssh := &SSHPolicy{}
	r.SSH = ssh

	if hosts, ok := findAttr(b, "hosts", add); ok {
		list := stringList(hosts.Val, add)
		if list != nil {
			ssh.Hosts = nilIfEmpty(list)
			if !isDeny {
				// Each host glob must match at least one configured host
				// (matches_nothing).
				for _, h := range list {
					if !globMatchesAny(h, ceil.Hosts) {
						add(hosts.Val.Line, hosts.Val.Col, "matches_nothing", "host glob "+h+" matches no configured host")
					}
				}
				// Every literal (no wildcard) host must be configured.
				for _, h := range list {
					if !containsGlob(h) && !hostConfigured(h, ceil) {
						add(hosts.Val.Line, hosts.Val.Col, "exceeds_connector", "host "+h+" is not configured")
					}
				}
			}
		}
	} else if !isDeny {
		add(b.IdentLine, b.IdentCol, "missing", "hosts is required")
	}

	if logins, ok := findAttr(b, "logins", add); ok {
		list := stringList(logins.Val, add)
		if list != nil {
			ssh.Logins = nilIfEmpty(list)
			if !isDeny {
				for _, l := range list {
					if !loginGlobMatchesAny(l, ceil) {
						add(logins.Val.Line, logins.Val.Col, "matches_nothing", "login glob "+l+" matches no configured login")
					}
				}
				for _, l := range list {
					if !containsGlob(l) && !loginConfigured(l, ceil) {
						add(logins.Val.Line, logins.Val.Col, "exceeds_connector", "login "+l+" is not configured")
					}
				}
			}
		}
	} else if !isDeny {
		add(b.IdentLine, b.IdentCol, "missing", "logins is required")
	}

	if cmds, ok := findAttr(b, "commands", add); ok {
		list := stringList(cmds.Val, add)
		if list != nil {
			ssh.Commands = nilIfEmpty(list)
			if isDeny && len(list) > 0 {
				ceil.hard.add(add, cmds.Val.Line, cmds.Val.Col, CodeDenyCommands, "rule "+r.Name+": command deny lists cannot be enforced (a shell can write the same command in many ways); deny the host or login, or use an allow list of commands instead")
			}
			if r.Decision == "allow" {
				for _, c := range list {
					if why := BroadCommand(c); why != "" {
						ceil.hard.add(add, cmds.Val.Line, cmds.Val.Col, CodeBroadCommand, "rule "+r.Name+": "+why+": "+quote(c)+" (an approve rule may hold it, a person sees the command)")
					}
				}
			}
		}
	}
	if fs, ok := findAttr(b, "full_shell", add); ok {
		v, ok2 := boolScalar(fs.Val, add)
		if ok2 {
			ssh.FullShell = v
		}
	}
	for _, a := range b.Attrs {
		switch a.Name {
		case "hosts", "logins", "commands", "full_shell":
		default:
			add(a.IdentLine, a.IdentCol, "unknown_item", "unknown attribute "+a.Name)
		}
	}
	for _, bb := range b.Blocks {
		add(bb.IdentLine, bb.IdentCol, "unknown_item", "unknown block "+bb.Name)
	}
}

// compileK8s fills r.K8s and checks ceilings.
func compileK8s(r *Rule, b *Block, ceil Ceilings, isDeny bool, add func(int, int, string, string)) {
	k := &K8sPolicy{}
	r.K8s = k

	if cluster, ok := findAttr(b, "cluster", add); ok {
		s, ok2 := stringScalar(cluster.Val, add)
		if ok2 {
			k.Cluster = s
			if !isDeny {
				if !clusterConfigured(s, ceil) {
					add(cluster.Val.Line, cluster.Val.Col, "exceeds_connector", "cluster "+s+" is not configured")
				}
			}
		}
	} else if !isDeny {
		add(b.IdentLine, b.IdentCol, "missing", "cluster is required")
	}

	if ns, ok := findAttr(b, "namespaces", add); ok {
		list := stringList(ns.Val, add)
		if list != nil {
			k.Namespaces = nilIfEmpty(list)
			if !isDeny {
				for _, n := range list {
					if !namespaceConfigured(k.Cluster, n, ceil) {
						add(ns.Val.Line, ns.Val.Col, "exceeds_connector", "namespace "+n+" is not configured in cluster "+k.Cluster)
					}
				}
			}
		}
	} else if !isDeny {
		add(b.IdentLine, b.IdentCol, "missing", "namespaces is required")
	}

	if res, ok := findAttr(b, "resources", add); ok {
		list := stringList(res.Val, add)
		if list != nil {
			k.Resources = nilIfEmpty(list)
			if why := checkK8sWildcards("resource", list); why != "" {
				ceil.hard.add(add, res.Val.Line, res.Val.Col, CodeWildcardK8s, "rule "+r.Name+": "+why)
			}
		}
	} else if !isDeny {
		add(b.IdentLine, b.IdentCol, "missing", "resources is required")
	}

	if verbs, ok := findAttr(b, "verbs", add); ok {
		list := stringList(verbs.Val, add)
		if list != nil {
			k.Verbs = nilIfEmpty(list)
			if why := checkK8sWildcards("verb", list); why != "" {
				ceil.hard.add(add, verbs.Val.Line, verbs.Val.Col, CodeWildcardK8s, "rule "+r.Name+": "+why)
			}
		}
	} else if !isDeny {
		add(b.IdentLine, b.IdentCol, "missing", "verbs is required")
	}

	if names, ok := findAttr(b, "names", add); ok {
		list := stringList(names.Val, add)
		if list != nil {
			k.Names = nilIfEmpty(list)
		}
	}

	// Verb/resource/namespace ceiling check (approve rules only): every
	// listed verb must be allowed for every listed resource in every
	// listed namespace.
	if !isDeny && k.Cluster != "" && k.Resources != nil && k.Verbs != nil && k.Namespaces != nil {
		for _, n := range k.Namespaces {
			nsr := namespaceResources(k.Cluster, n, ceil)
			if nsr == nil {
				continue // already reported as exceeds_connector
			}
			for _, rname := range k.Resources {
				if !resourceConfigured(nsr, rname) {
					add(resAttrLine(b), resAttrCol(b), "exceeds_connector", "resource "+rname+" is not allowed in namespace "+n)
				}
			}
			for _, v := range k.Verbs {
				for _, rname := range k.Resources {
					allowed, ok := verbAllowed(nsr, rname, v)
					if ok && !allowed {
						add(verbAttrLine(b), verbAttrCol(b), "exceeds_connector", "verb "+v+" is not allowed for resource "+rname+" in namespace "+n)
					}
				}
			}
		}
	}

	for _, a := range b.Attrs {
		switch a.Name {
		case "cluster", "namespaces", "resources", "verbs", "names":
		default:
			add(a.IdentLine, a.IdentCol, "unknown_item", "unknown attribute "+a.Name)
		}
	}
	for _, bb := range b.Blocks {
		add(bb.IdentLine, bb.IdentCol, "unknown_item", "unknown block "+bb.Name)
	}
}

func resAttrLine(b *Block) int {
	for _, a := range b.Attrs {
		if a.Name == "resources" {
			return a.IdentLine
		}
	}
	return b.IdentLine
}
func resAttrCol(b *Block) int {
	for _, a := range b.Attrs {
		if a.Name == "resources" {
			return a.IdentCol
		}
	}
	return b.IdentCol
}
func verbAttrLine(b *Block) int {
	for _, a := range b.Attrs {
		if a.Name == "verbs" {
			return a.IdentLine
		}
	}
	return b.IdentLine
}
func verbAttrCol(b *Block) int {
	for _, a := range b.Attrs {
		if a.Name == "verbs" {
			return a.IdentCol
		}
	}
	return b.IdentCol
}

// checkReasonPattern checks a reason pattern: it must be a regular
// expression the Go regexp package compiles, it must not be empty (an empty
// pattern matches every reason, and Format drops it, which would leave a
// reason_hint without a pattern), and it must not be longer than 200 bytes.
// The error message says what is wrong; the caller reports it with the code
// bad_reason_pattern.
func checkReasonPattern(pattern string) error {
	if pattern == "" {
		return fmt.Errorf("reason_pattern is empty")
	}
	if len(pattern) > 200 {
		return fmt.Errorf("reason_pattern is longer than 200 bytes")
	}
	if _, err := regexp.Compile(pattern); err != nil {
		return fmt.Errorf("reason_pattern is not a valid regular expression")
	}
	return nil
}

// ---------------------------------------------------------------------------
// Ceiling lookups.

func containsGlob(s string) bool {
	return strings.Contains(s, "*")
}

func hostConfigured(name string, ceil Ceilings) bool {
	for _, h := range ceil.Hosts {
		if h.Name == name {
			return true
		}
	}
	return false
}

func loginConfigured(name string, ceil Ceilings) bool {
	for _, h := range ceil.Hosts {
		for _, l := range h.Logins {
			if l == name {
				return true
			}
		}
	}
	return false
}

func globMatchesAny(glob string, hosts []HostCeiling) bool {
	for _, h := range hosts {
		if MatchName(glob, h.Name) {
			return true
		}
	}
	return false
}

func loginGlobMatchesAny(glob string, ceil Ceilings) bool {
	for _, h := range ceil.Hosts {
		for _, l := range h.Logins {
			if MatchName(glob, l) {
				return true
			}
		}
	}
	return false
}

func clusterConfigured(name string, ceil Ceilings) bool {
	for _, c := range ceil.Clusters {
		if c.Name == name {
			return true
		}
	}
	return false
}

func namespaceConfigured(cluster, ns string, ceil Ceilings) bool {
	for _, c := range ceil.Clusters {
		if c.Name == cluster {
			for _, n := range c.Namespaces {
				if n.Name == ns {
					return true
				}
			}
		}
	}
	return false
}

func namespaceResources(cluster, ns string, ceil Ceilings) map[string][]string {
	for _, c := range ceil.Clusters {
		if c.Name == cluster {
			for _, n := range c.Namespaces {
				if n.Name == ns {
					return n.Resources
				}
			}
		}
	}
	return nil
}

func resourceConfigured(nsr map[string][]string, rname string) bool {
	_, ok := nsr[rname]
	return ok
}

func verbAllowed(nsr map[string][]string, rname, verb string) (bool, bool) {
	verbs, ok := nsr[rname]
	if !ok {
		return false, false
	}
	for _, v := range verbs {
		if v == verb {
			return true, true
		}
	}
	return false, true
}

// ---------------------------------------------------------------------------
// Satisfiability: distinct members of the approver teams must be ≥ the
// required approvals.

func satisfiableChecks(p *Policy, add func(int, int, string, string)) []Error {
	errs := []Error{}
	// approversOf counts the distinct approvers of the groups: members
	// (people) plus agents (an agent counts as one distinct approver named
	// "agent:<name>").
	approversOf := func(groups []string) (int, bool) {
		seen := map[string]bool{}
		ok := true
		for _, g := range groups {
			found := false
			for _, gg := range p.Groups {
				if gg.Name == g {
					found = true
					for _, m := range gg.Members {
						seen[m] = true
					}
					for _, a := range gg.Agents {
						seen["agent:"+a] = true
					}
				}
			}
			if !found {
				ok = false
			}
		}
		return len(seen), ok
	}

	if p.Settings != nil {
		n, ok := approversOf(p.Settings.PolicyApprovers)
		if ok && n < p.Settings.PolicyApprovals {
			add(settingsLine(p), settingsCol(p), "unsatisfiable", fmt.Sprintf("policy_approvers teams have only %d distinct members but policy_approvals is %d", n, p.Settings.PolicyApprovals))
		}
	}
	for _, r := range p.Rules {
		// Allow rules have no approvers/approvals (not_allowed_in_allow); deny
		// rules never need approvals. Only approve rules are checked.
		if r.Decision == "deny" || r.Decision == "allow" {
			continue
		}
		n, ok := approversOf(r.Approvers)
		if ok && n < r.Approvals {
			add(ruleLine(p, r), ruleCol(p, r), "unsatisfiable", fmt.Sprintf("approvers teams have only %d distinct members but approvals is %d", n, r.Approvals))
		}
	}
	return errs
}

// The line and column of these errors are not tracked: they are 0,0 and
// reported without a position.

func settingsLine(p *Policy) int { return 0 }
func settingsCol(p *Policy) int  { return 0 }
func ruleLine(p *Policy, r Rule) int {
	return 0
}
func ruleCol(p *Policy, r Rule) int {
	return 0
}

// nilIfEmpty returns nil for an empty list. Format leaves an empty optional
// list out of the text, so the compiled policy must not tell "[]" from an
// omitted attribute: both mean no entries, and the text of the compiled
// policy then compiles to an equal policy.
func nilIfEmpty(list []string) []string {
	if len(list) == 0 {
		return nil
	}
	return list
}
