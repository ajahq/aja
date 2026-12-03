package policy

import (
	"regexp"
	"slices"
	"strings"
	"sync"
)

// isWorkerAgent reports whether an agent name is a delegated worker, i.e.
// it has the form "<supervisor>/<name>". Workers are
// not configured agents; a supervisor's workers are covered by the pattern
// "<supervisor>/*".
func isWorkerAgent(agent string) bool {
	return strings.Contains(agent, "/")
}

// K8sRule is one requested RBAC rule. Resource uses the config form
// ("pods", "pods/log", "deployments.apps").
type K8sRule struct {
	Resource string
	Verbs    []string
	Names    []string
}

// Request is a request to evaluate against the policy. Kind is "ssh",
// "k8s" or "aws".
type Request struct {
	Agent string
	// Labels are the labels the agent carries now (supplied by the server).
	// A rule entry "label:<x>" covers the agent when x is among them. A
	// worker ("<sup>/<name>") never matches a label, whatever is passed.
	Labels []string
	Kind   string // "ssh" | "k8s" | "aws"
	// SSH fields.
	Host       string
	Login      string
	Command    string
	HasCommand bool
	// K8s fields.
	Cluster   string
	Namespace string
	Rules     []K8sRule
	// AWS fields. Actions are "service:Action" names, Resources ARNs
	// (either may hold `*`); Regions empty means any region.
	Account   string
	Role      string
	Actions   []string
	Resources []string
	Regions   []string
	// Common.
	TTLSeconds int
	// Reason is the reason the agent gave for the request. A rule whose
	// effective reason pattern (its own, else the settings default) does
	// not match it does not cover the request.
	Reason string
	// AllowUses maps an allow rule name to the number of times the requesting
	// agent has been pre-approved by that rule in the last hour. Supplied by
	// the caller (which has the clock); Evaluate stays pure. Nil means zero.
	AllowUses map[string]int
}

// Requirement is one approving rule that must be satisfied.
type Requirement struct {
	Rule      string
	Approvers []string
	Approvals int
}

// Result is the outcome of Evaluate.
type Result struct {
	// Requirements is the set of approve rules the request must satisfy
	// (empty when Decision is "allow" or "deny").
	Requirements []Requirement
	// Decision is "allow" when the request is pre-approved by an allow rule,
	// otherwise "approve" (the default; the request becomes pending and needs
	// approvals).
	Decision string
	// Rule is the name of the first allow rule in file order that qualified
	// (set only when Decision is "allow").
	Rule string
}

// Evaluation error codes.
const (
	ErrDenied     = "denied_by_policy"
	ErrNoMatch    = "no_matching_rule"
	ErrBadTTL     = "bad_ttl"
	ErrBadRequest = "bad_request"
	// ErrReasonFormat is the code of a request whose reason does not
	// match the reason pattern of the rule that would cover it: the rule
	// is named in the error, so the refusal can say what to fix.
	ErrReasonFormat = "reason_format"
)

// EvaluationError is returned by Evaluate when the request is rejected by
// the policy (deny, no match, bad TTL, bad reason) or is malformed.
type EvaluationError struct {
	Code string
	// Rule is the deny rule name (ErrDenied), or the rule whose reason
	// pattern the request's reason does not match (ErrReasonFormat).
	Rule string
}

func (e *EvaluationError) Error() string {
	if e.Rule != "" {
		return e.Code + ": " + e.Rule
	}
	return e.Code
}

// Evaluate applies the policy to a request. It is a pure function:
// no clock, no I/O, no unsorted map iteration.
func Evaluate(p *Policy, req Request) (Result, error) {
	if req.Kind != "ssh" && req.Kind != "k8s" && req.Kind != "aws" {
		return Result{}, &EvaluationError{Code: ErrBadRequest}
	}
	if req.Kind == "aws" && !awsRequestWellFormed(req) {
		return Result{}, &EvaluationError{Code: ErrBadRequest}
	}

	m := matchRules(p, req)

	// 2. A deny rule applies → reject with denied_by_policy (the body
	// also gives the rule). First deny rule in file order.
	if len(m.denies) > 0 {
		return Result{}, &EvaluationError{Code: ErrDenied, Rule: m.denies[0].Name}
	}

	// 3. An allow rule covers the request and pre-approves it (the
	// duration is within its max_ttl and the agent has used it fewer
	// than 20 times in the last hour): the first such rule in file order
	// wins. matchRules keeps only the allow rules
	// that qualify.
	if len(m.allows) > 0 {
		return Result{Decision: "allow", Rule: m.allows[0].Name}, nil
	}

	// 4. Otherwise the applying approve rules are the requirements (allow
	// rules that did not qualify are ignored). None → no_matching_rule.
	if len(m.approves) == 0 {
		// No rule covers the request. When a rule would have covered it
		// but for the reason, the refusal says so: the agent can fix
		// the reason and try again.
		if m.reasonBlocked != nil {
			return Result{}, &EvaluationError{Code: ErrReasonFormat, Rule: m.reasonBlocked.Name}
		}
		return Result{}, &EvaluationError{Code: ErrNoMatch}
	}

	res := Result{Decision: "approve"}
	minTTL := 0
	for _, r := range m.approves {
		res.Requirements = append(res.Requirements, Requirement{
			Rule:      r.Name,
			Approvers: append([]string(nil), r.Approvers...),
			Approvals: r.Approvals,
		})
		if minTTL == 0 || r.MaxTTLSeconds < minTTL {
			minTTL = r.MaxTTLSeconds
		}
	}

	if req.TTLSeconds > minTTL {
		return Result{}, &EvaluationError{Code: ErrBadTTL}
	}

	return res, nil
}

// ruleMatch is the outcome of matching a request against the rules of a
// policy: the deny rules that cover it, the allow rules that pre-approve
// it, the approve rules that cover it, and the rule that covers it but
// for its reason.
//
// It is the one matcher: Evaluate and the explanations use it, so the
// decision and the words never disagree.
type ruleMatch struct {
	denies   []Rule
	allows   []Rule
	approves []Rule
	// reasonBlocked is the first rule (in file order) that covers the
	// request but for its reason: the request's reason does not match
	// the rule's effective reason pattern.
	reasonBlocked *Rule
}

// matchRules matches a request against the rules of a policy.
//
// A deny rule ignores the reason (it takes away whatever the reason says).
// An approve or allow rule whose effective reason pattern (its own, else
// the settings default) does not match the request's reason does not cover
// the request: it is recorded as the rule the reason blocks, so a refusal
// can say which pattern the reason must match.
func matchRules(p *Policy, req Request) ruleMatch {
	var m ruleMatch
	for _, r := range p.Rules {
		if !agentMatchesLabels(r, req.Agent, req.Labels) {
			continue
		}
		applies := false
		switch req.Kind {
		case "ssh":
			applies = sshApplies(r, req)
		case "k8s":
			applies = k8sApplies(r, req)
		case "aws":
			applies = awsApplies(r, req)
		}
		if !applies {
			continue
		}
		switch r.Decision {
		case "deny":
			m.denies = append(m.denies, r)
		case "allow":
			// An allow rule pre-approves the request when the duration
			// is within its max_ttl and the agent has not used it 20
			// times in the last hour. A rule
			// that does not qualify covers the request neither way, so
			// it cannot be the rule the reason blocks.
			if req.TTLSeconds > r.MaxTTLSeconds || req.AllowUses[r.Name] >= AllowUsesPerHour {
				continue
			}
			if !reasonMatches(p, r, req.Reason) {
				m.blockReason(r)
				continue
			}
			m.allows = append(m.allows, r)
		default:
			if !reasonMatches(p, r, req.Reason) {
				m.blockReason(r)
				continue
			}
			m.approves = append(m.approves, r)
		}
	}
	return m
}

// blockReason records the rule the reason blocks: the first one in file
// order wins.
func (m *ruleMatch) blockReason(r Rule) {
	if m.reasonBlocked == nil {
		rr := r
		m.reasonBlocked = &rr
	}
}

// ---------------------------------------------------------------------------
// The reason pattern.

// reasonPatterns caches the compiled reason patterns, keyed by the text of
// the pattern: a pattern is compiled once (when the policy is compiled) and
// reused for every request. The same pattern in two policies shares one
// compiled form.
var reasonPatterns sync.Map // pattern string -> *regexp.Regexp

// reasonRegexp returns the compiled form of the pattern, compiling it the
// first time it is seen. A pattern that does not compile cannot come from
// a compiled policy (the compiler refuses it): it then matches nothing, so
// a request is refused rather than accepted (fail closed).
func reasonRegexp(pattern string) *regexp.Regexp {
	if pattern == "" {
		return nil
	}
	if v, ok := reasonPatterns.Load(pattern); ok {
		return v.(*regexp.Regexp)
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		re = neverMatch
	}
	reasonPatterns.Store(pattern, re)
	return re
}

// neverMatch matches nothing at all: a character class with no member. A
// pattern that does not compile must not let a request through.
var neverMatch = regexp.MustCompile(`[^\x00-\x{10FFFF}]`)

// effectiveReasonPattern returns the pattern that applies to the rule: the
// rule's own pattern, else the settings default (the pattern every rule
// that sets none must match). It returns "" when there is none.
func effectiveReasonPattern(p *Policy, r Rule) string {
	if r.ReasonPattern != "" {
		return r.ReasonPattern
	}
	if p != nil && p.Settings != nil {
		return p.Settings.ReasonPattern
	}
	return ""
}

// effectiveReasonHint returns the hint that goes with the effective reason
// pattern of the rule: the rule's own hint when the rule sets its own
// pattern, else the hint of the settings default.
func effectiveReasonHint(p *Policy, r Rule) string {
	if r.ReasonPattern != "" {
		return r.ReasonHint
	}
	if p != nil && p.Settings != nil {
		return p.Settings.ReasonHint
	}
	return ""
}

// reasonMatches reports whether the request's reason matches the reason
// pattern that applies to the rule. A rule with no pattern (and no default
// pattern) matches every reason.
func reasonMatches(p *Policy, r Rule, reason string) bool {
	re := reasonRegexp(effectiveReasonPattern(p, r))
	if re == nil {
		return true
	}
	return re.MatchString(reason)
}

// AllowUsesPerHour is how many times an agent may use one allow rule in an
// hour before its requests need approval again.
const AllowUsesPerHour = 20

// agentMatchesLabels reports whether the rule covers the agent. It is the
// matcher policy.Evaluate uses, and ExplainSSH uses it too, so the
// explanation of a request and its decision never disagree. A
// "label:<x>" entry covers a configured or enrolled agent that has the label
// x. A worker never carries labels (it does not inherit its supervisor's),
// so the label entries never cover it.
func agentMatchesLabels(r Rule, agent string, labels []string) bool {
	if len(r.Agents) == 0 {
		return false
	}
	for _, a := range r.Agents {
		if l, ok := EntryLabel(a); ok {
			if !isWorkerAgent(agent) && slices.Contains(labels, l) {
				return true
			}
			continue
		}
		// "*" matches every configured agent; in deny rules it also
		// matches workers (a deny must cover everyone), in approve and
		// allow rules a worker is only covered by its supervisor's
		// "<supervisor>/*" pattern.
		if a == "*" {
			if !isWorkerAgent(agent) || r.Decision == "deny" {
				return true
			}
			continue
		}
		if strings.HasSuffix(a, "/*") {
			// "<sup>/*" matches "<sup>/<anything without />".
			sup := a[:len(a)-2]
			if sup != "" && strings.HasPrefix(agent, sup+"/") && !isWorkerAgent(agent[len(sup)+1:]) {
				return true
			}
			continue
		}
		// A request agent containing "/" never equals a plain agent name.
		if !isWorkerAgent(agent) && a == agent {
			return true
		}
	}
	return false
}

// sshApplies reports whether the ssh rule matches the request.
func sshApplies(r Rule, req Request) bool {
	if r.SSH == nil {
		return false
	}
	isDeny := r.Decision == "deny"
	s := r.SSH

	if !isDeny {
		if !anyGlob(s.Hosts, MatchName, req.Host) {
			return false
		}
		if !anyGlob(s.Logins, MatchName, req.Login) {
			return false
		}
		if req.HasCommand {
			if len(s.Commands) == 0 {
				return true
			}
			for _, c := range s.Commands {
				if MatchCommand(c, req.Command) {
					return true
				}
			}
			return false
		}
		return s.FullShell
	}

	// Deny: omitted fields match anything.
	if len(s.Hosts) > 0 && !anyGlob(s.Hosts, MatchName, req.Host) {
		return false
	}
	if len(s.Logins) > 0 && !anyGlob(s.Logins, MatchName, req.Login) {
		return false
	}
	if req.HasCommand && len(s.Commands) > 0 {
		matched := false
		for _, c := range s.Commands {
			if MatchCommand(c, req.Command) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// k8sApplies reports whether the k8s rule matches the request. Resource
// names use the config form ("pods", "pods/log", "deployments.apps").
func k8sApplies(r Rule, req Request) bool {
	if r.K8s == nil {
		return false
	}
	isDeny := r.Decision == "deny"
	k := r.K8s

	if len(req.Rules) == 0 {
		return false
	}

	if !isDeny {
		// cluster equals, namespace in namespaces.
		if k.Cluster != req.Cluster {
			return false
		}
		if !inList(k.Namespaces, req.Namespace) {
			return false
		}
		// Every requested rule: resource in resources, all verbs in verbs,
		// and if names is set, at least one name with every name matching a
		// names glob.
		for _, rule := range req.Rules {
			if !inList(k.Resources, rule.Resource) {
				return false
			}
			for _, v := range rule.Verbs {
				if !inList(k.Verbs, v) {
					return false
				}
			}
			if len(k.Names) > 0 {
				if len(rule.Names) == 0 {
					return false
				}
				for _, n := range rule.Names {
					if !anyGlob(k.Names, MatchName, n) {
						return false
					}
				}
			}
		}
		return true
	}

	// Deny: applies when any requested rule overlaps it, i.e. shares a
	// resource and a verb, within its cluster and namespaces; omitted
	// fields match anything.
	if k.Cluster != "" && k.Cluster != req.Cluster {
		return false
	}
	if len(k.Namespaces) > 0 && !inList(k.Namespaces, req.Namespace) {
		return false
	}
	for _, rule := range req.Rules {
		if len(k.Resources) > 0 && !inList(k.Resources, rule.Resource) {
			continue
		}
		sharedVerb := false
		for _, v := range rule.Verbs {
			if len(k.Verbs) == 0 || inList(k.Verbs, v) {
				sharedVerb = true
				break
			}
		}
		if sharedVerb {
			return true
		}
	}
	return false
}

func inList(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func anyGlob(globs []string, match func(glob, s string) bool, s string) bool {
	if len(globs) == 0 {
		return false
	}
	for _, g := range globs {
		if match(g, s) {
			return true
		}
	}
	return false
}

// RulesFor returns the rules, in file order, that cover the agent now: the
// ones matchRules would consider for a request from it. labels are the
// labels the agent carries (a worker has none). It is the same agent
// matcher Evaluate uses.
func RulesFor(p *Policy, agent string, labels []string) []Rule {
	var out []Rule
	if p == nil {
		return out
	}
	for _, r := range p.Rules {
		if agentMatchesLabels(r, agent, labels) {
			out = append(out, r)
		}
	}
	return out
}

// EffectiveReason returns the reason pattern and hint that apply to the
// rule: its own, else the settings default.
func EffectiveReason(p *Policy, r Rule) (pattern, hint string) {
	return effectiveReasonPattern(p, r), effectiveReasonHint(p, r)
}
