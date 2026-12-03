package policy

import (
	"fmt"
	"strconv"
	"strings"
)

// ModelTexts are the three texts of one model.
type ModelTexts struct {
	People  string
	Targets string
	Rules   string
}

// Get returns the text with the given name.
func (t ModelTexts) Get(name string) string {
	switch name {
	case TextPeople:
		return t.People
	case TextTargets:
		return t.Targets
	case TextRules:
		return t.Rules
	}
	return ""
}

// With returns a copy of the texts with one text replaced.
func (t ModelTexts) With(name, text string) ModelTexts {
	switch name {
	case TextPeople:
		t.People = text
	case TextTargets:
		t.Targets = text
	case TextRules:
		t.Rules = text
	}
	return t
}

// ModelOptions are the facts about the server that no text can state.
type ModelOptions struct {
	// Agents are the names of the enrolled agents; ApproverAgents are the
	// ones with an approver key.
	Agents         []string
	ApproverAgents []string
	// AWSMaxTTL is the AWS connector limit in seconds (0: 1 h).
	AWSMaxTTL int
	// CheckSecretFile, when set, checks every secret file name of the Targets
	// text (see TargetsOptions).
	CheckSecretFile func(name string) error
	// Legacy compiles a model that is already running: the hardening
	// refusals of 0.4.5 (harden.go) become Model.Warnings, not errors. A
	// proposal is never compiled with it.
	Legacy bool
}

// TextError is one error of one text, with its 1-based line and column.
// Line and Col are 0 when no place in the text can be named.
type TextError struct {
	Text string `json:"text"`
	Line int    `json:"line"`
	Col  int    `json:"col"`
	Code string `json:"code"`
	Msg  string `json:"msg"`
}

func (e TextError) Error() string {
	pos := ""
	if e.Line > 0 {
		pos = ":" + strconv.Itoa(e.Line) + ":" + strconv.Itoa(e.Col)
	}
	return e.Text + pos + ": " + e.Code + ": " + e.Msg
}

func textErrors(text string, errs []Error) []TextError {
	out := make([]TextError, 0, len(errs))
	for _, e := range errs {
		out = append(out, TextError{Text: text, Line: e.Line, Col: e.Col, Code: e.Code, Msg: e.Msg})
	}
	return out
}

// Model is the three texts compiled together: one model. Policy is the
// composite the evaluator reads (teams, roles, governance and settings from
// People and Rules, the rules of Rules); Ceilings are what the Targets text
// allows.
type Model struct {
	People   *PeopleDoc
	Targets  *TargetsDoc
	Policy   *Policy
	Ceilings Ceilings
	// Warnings are the hardening refusals that a Legacy compile let through,
	// one per offending item, with the text they are in.
	Warnings []TextError
}

// ParseError returned as TextError.
func parseTextError(text string, perr *ParseError) TextError {
	return TextError{Text: text, Line: perr.Line, Col: perr.Col, Code: perr.Code, Msg: perr.Msg}
}

// CompileModel parses and compiles the three texts together. It reports
// every error with the text it is in. The model is only meaningful when no
// error is returned.
//
// The order is the order of the graph: Targets and People first (they name
// nothing in Rules), then Rules against both. A Rules text is not checked
// while People or Targets have errors: its errors would only follow from
// theirs.
func CompileModel(t ModelTexts, o ModelOptions) (*Model, []TextError) {
	var errs []TextError
	files := map[string]*File{}
	for _, name := range []string{TextPeople, TextTargets, TextRules} {
		f, perr := Parse([]byte(t.Get(name)))
		if perr != nil {
			errs = append(errs, parseTextError(name, perr))
			continue
		}
		files[name] = f
	}
	if len(errs) > 0 {
		return nil, errs
	}

	m := &Model{}
	var pErrs, tErrs []Error
	sink := &hardSink{legacy: o.Legacy}
	m.Targets, tErrs = CompileTargets(files[TextTargets], TargetsOptions{AWSMaxTTL: o.AWSMaxTTL, CheckSecretFile: o.CheckSecretFile, hard: sink})
	m.Warnings = append(m.Warnings, textErrors(TextTargets, sink.warns)...)
	sink.warns = nil
	m.People, pErrs = CompilePeople(files[TextPeople], PeopleOptions{Agents: o.Agents, ApproverAgents: o.ApproverAgents})
	errs = append(errs, textErrors(TextPeople, pErrs)...)
	errs = append(errs, textErrors(TextTargets, tErrs)...)
	if len(errs) > 0 {
		return nil, errs
	}

	m.Ceilings = m.Targets.Ceilings(o.AWSMaxTTL)
	m.Ceilings.Agents = append([]string(nil), o.Agents...)
	m.Ceilings.ApproverAgents = append([]string(nil), o.ApproverAgents...)
	m.Ceilings.hard = sink

	p, rErrs := compileRulesText(files[TextRules], m.Ceilings, m.People)
	m.Warnings = append(m.Warnings, textErrors(TextRules, sink.warns)...)
	m.Ceilings.hard = nil
	errs = append(errs, textErrors(TextRules, rErrs)...)
	if len(errs) > 0 {
		return nil, errs
	}
	m.Policy = p
	return m, nil
}

// CompileProposal compiles the texts of a proposal that changes the text
// named changed, against current, the texts in force. All three texts are
// compiled strictly in this sense: a hardening refusal (harden.go) anywhere
// in the proposed texts is an error. The one exception is the way out: while
// the texts in force still hold refused items (an older aja let them in), a
// Rules or Targets proposal that removes every one of them from its own text
// and adds none anywhere may apply. Any other proposal fails and names the item, so nothing can widen
// or rely on an old item unseen. The model carries the warnings that are left.
func CompileProposal(current, t ModelTexts, changed string, o ModelOptions) (*Model, []TextError) {
	o.Legacy = true
	m, errs := CompileModel(t, o)
	if m == nil {
		return m, errs
	}
	if len(m.Warnings) == 0 {
		return m, nil
	}
	var old []TextError
	if cm, cerrs := CompileModel(current, o); cm != nil && len(cerrs) == 0 {
		old = cm.Warnings
	}
	key := func(w TextError) string { return w.Text + "\x00" + w.Code + "\x00" + w.Msg }
	oldSet := map[string]bool{}
	for _, w := range old {
		oldSet[key(w)] = true
	}
	// Blunt on purpose: the way out must clear its own text completely, so a
	// change cannot remove one refused rule and widen another in the same go.
	subset := true
	for _, w := range m.Warnings {
		if !oldSet[key(w)] || w.Text == changed {
			subset = false
		}
	}
	if (changed == TextRules || changed == TextTargets) && subset && len(m.Warnings) < len(old) {
		return m, nil
	}
	for _, w := range m.Warnings {
		w.Msg += " (this is refused now; fix it first with a Rules or Targets change that removes it, and until then no other change can apply)"
		errs = append(errs, w)
	}
	return nil, errs
}

// MustCompileModel is CompileModel for tests and fixtures: it panics on an
// error.
func MustCompileModel(t ModelTexts, o ModelOptions) *Model {
	m, errs := CompileModel(t, o)
	if len(errs) > 0 {
		panic(fmt.Sprint(errs))
	}
	return m
}

// rulesSettings is the settings block of the Rules text.
type rulesSettings struct {
	ApprovalWindow string
	ReasonPattern  string
	ReasonHint     string
}

func compileRulesSettings(b Block) (*rulesSettings, []Error) {
	errs := []Error{}
	add := func(line, col int, code, msg string) {
		errs = append(errs, Error{Line: line, Col: col, Code: code, Msg: msg})
	}
	s := &rulesSettings{ApprovalWindow: "10m"}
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
		case "approval_window", "reason_pattern", "reason_hint":
		default:
			add(a.IdentLine, a.IdentCol, "unknown_item", "unknown attribute "+a.Name+" (settings has approval_window, reason_pattern and reason_hint)")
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

// compileRulesText compiles a parsed Rules text against the ceilings of the
// Targets text and the teams and roles of the People text, and builds the
// composite Policy. Governance and the two-person rule come from People;
// the settings block (approval window, default reason) from Rules.
func compileRulesText(f *File, ceil Ceilings, people *PeopleDoc) (*Policy, []Error) {
	errs := []Error{}
	add := func(line, col int, code, msg string) {
		errs = append(errs, Error{Line: line, Col: col, Code: code, Msg: msg})
	}
	for _, a := range f.Attrs {
		add(a.IdentLine, a.IdentCol, "unknown_item", "unknown attribute "+a.Name)
	}
	p := &Policy{Groups: append([]Group(nil), people.Teams...), Roles: people.Roles}
	rm := &ruleModel{roles: people.Roles}

	var rs *rulesSettings
	ruleNames := map[string]bool{}
	ruleBlocks := map[string]Block{}
	for _, b := range f.Blocks {
		switch b.Name {
		case "rule":
			if ruleNames[b.Label] {
				add(b.LabelLine, b.LabelCol, "duplicate_name", "duplicate rule name \""+b.Label+"\"")
				continue
			}
			ruleNames[b.Label] = true
			ruleBlocks[b.Label] = b
			r, rErrs := compileRuleIn(b, ceil, p.Groups, rm)
			errs = append(errs, rErrs...)
			if len(rErrs) == 0 {
				p.Rules = append(p.Rules, *r)
			}
		case "settings":
			if rs != nil {
				add(b.IdentLine, b.IdentCol, "duplicate", "at most one settings block")
				continue
			}
			s, sErrs := compileRulesSettings(b)
			errs = append(errs, sErrs...)
			if len(sErrs) == 0 {
				rs = s
			}
		case "group", "team", "roles", "governance", "sso":
			add(b.IdentLine, b.IdentCol, "unknown_item", b.Name+" belongs in the People text, not in the Rules text")
		case "ssh_host", "cluster", "aws_account", "limits":
			add(b.IdentLine, b.IdentCol, "unknown_item", b.Name+" belongs in the Targets text, not in the Rules text")
		default:
			add(b.IdentLine, b.IdentCol, "unknown_item", "unknown top-level block "+b.Name+" (the Rules text has settings and rule)")
		}
	}

	// The composite settings: governance from People, the rest from Rules.
	if people.Governance != nil || rs != nil {
		s := &Settings{PolicyApprovers: []string{}, PolicyApprovals: 1, ApprovalWindow: "10m"}
		if g := people.Governance; g != nil {
			s.PolicyApprovers = append([]string(nil), g.RulesApprovers...)
			s.PolicyApprovals = g.RulesApprovals
			s.TwoPerson = g.TwoPerson
		}
		if rs != nil {
			s.ApprovalWindow = rs.ApprovalWindow
			s.ReasonPattern = rs.ReasonPattern
			s.ReasonHint = rs.ReasonHint
		}
		p.Settings = s
	}
	if people.Governance != nil {
		gv := *people.Governance
		p.Governance = &gv
	}

	if len(errs) == 0 {
		errs = append(errs, rulesSatisfiable(p, ruleBlocks)...)
	}
	return p, sortedErrors(errs)
}

// rulesSatisfiable checks that every approve rule has at least as many
// distinct approvers as approvals (teams and roles), at the place of the
// rule in the text.
func rulesSatisfiable(p *Policy, blocks map[string]Block) []Error {
	errs := []Error{}
	for _, r := range p.Rules {
		if r.Decision == "deny" || r.Decision == "allow" {
			continue
		}
		set, ok := ApproverSet(p, r.Approvers)
		if ok && len(set) < r.Approvals {
			line, col := 0, 0
			if b, found := blocks[r.Name]; found {
				line, col = ruleLabel(b)
			}
			errs = append(errs, Error{Line: line, Col: col, Code: "unsatisfiable",
				Msg: fmt.Sprintf("approvers have only %d distinct members but approvals is %d", len(set), r.Approvals)})
		}
	}
	return errs
}

// ---------------------------------------------------------------------------
// Rules format.

// FormatRules writes the canonical Rules text of a composite policy: the
// settings block (only the parts the Rules text owns, and only when one of
// them differs from its default), then the rules in their order.
func FormatRules(p *Policy) []byte {
	var out []byte
	body := Format(&Policy{Rules: p.Rules})
	if p.Settings != nil {
		var attrs []lineItem
		if p.Settings.ApprovalWindow != "" && p.Settings.ApprovalWindow != "10m" {
			attrs = append(attrs, lineItem{name: "approval_window", value: quote(p.Settings.ApprovalWindow)})
		}
		if p.Settings.ReasonPattern != "" {
			attrs = append(attrs, lineItem{name: "reason_pattern", value: quote(p.Settings.ReasonPattern)})
		}
		if p.Settings.ReasonHint != "" {
			attrs = append(attrs, lineItem{name: "reason_hint", value: quote(p.Settings.ReasonHint)})
		}
		if len(attrs) > 0 {
			var sb strings.Builder
			writeBlock(&sb, "settings", "", "", attrs)
			out = append(out, sb.String()...)
			if len(body) > 0 {
				out = append(out, '\n')
			}
		}
	}
	return append(out, body...)
}

// FormatRulesModel writes the canonical Rules text of the JSON model the
// editor sends: every field of the rules reaches the text, and a model the
// language cannot carry (a rule with two connector blocks) is refused with
// the error the compiler reports for the same text.
func FormatRulesModel(p *Policy) ([]byte, []Error) {
	if p == nil {
		return []byte{}, nil
	}
	for _, r := range p.Rules {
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
	out := FormatRules(p)
	if errs := checkModelText(out); len(errs) > 0 {
		return nil, errs
	}
	return out, nil
}
