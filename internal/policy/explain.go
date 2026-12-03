package policy

// SSHExplanation says what the policy rules say about an SSH request.
//
// The server words an agent-facing refusal with it ("no rule lets agent X
// do this", "duration must be between N and M minutes"). The words must
// never disagree with the decision, so ExplainSSH is built on the matchers
// policy.Evaluate uses (agentMatches and sshApplies): there is one
// matcher, not two.
type SSHExplanation struct {
	// Matched reports whether the policy matches the request the way
	// policy.Evaluate counts a match: an approve rule covers the request
	// (the request has requirements) or an allow rule pre-approves it.
	// An allow rule that covers the request but does not pre-approve it
	// (its max_ttl or its use count is reached) does not count, exactly
	// as policy.Evaluate reports no_matching_rule for such a request.
	Matched bool
	// Denied reports whether a deny rule covers the request.
	Denied bool
	// NeedsCommand reports whether a rule would cover the request when it
	// carried a command: the request needs a command, because no rule
	// allows a full shell.
	NeedsCommand bool
	// MaxTTLSeconds is the smallest max_ttl of the approve rules that
	// cover the request (0 when no approve rule covers it).
	MaxTTLSeconds int
	// ReasonPattern is the pattern the request's reason must match when
	// a rule that would cover the request asks for one ("" when no rule
	// is blocked by the reason).
	ReasonPattern string
	// ReasonHint is the hint that goes with the pattern ("" when there is
	// none).
	ReasonHint string
}

// ExplainSSH explains what the policy says about an SSH request. req
// carries the request: Agent, Host, Login, Command and HasCommand (and
// TTLSeconds, Reason and AllowUses for the allow rules).
func ExplainSSH(p *Policy, req Request) SSHExplanation {
	var out SSHExplanation
	if p == nil {
		return out
	}
	req.Kind = "ssh"
	m := matchRules(p, req)
	out.Denied = len(m.denies) > 0
	// A rule covers the request when it pre-approves it (an allow rule)
	// or when it asks for approvals (an approve rule): the same count
	// policy.Evaluate makes.
	out.Matched = len(m.allows) > 0 || len(m.approves) > 0
	for _, r := range m.approves {
		// The duration ceiling is the smallest max_ttl of the approve
		// rules that cover it.
		if out.MaxTTLSeconds == 0 || r.MaxTTLSeconds < out.MaxTTLSeconds {
			out.MaxTTLSeconds = r.MaxTTLSeconds
		}
	}
	if m.reasonBlocked != nil {
		// The reason is what the request is missing: the pattern and
		// the hint say what to write.
		out.ReasonPattern = effectiveReasonPattern(p, *m.reasonBlocked)
		out.ReasonHint = effectiveReasonHint(p, *m.reasonBlocked)
	}
	// NeedsCommand: a rule that does not cover the request as it is, but
	// would cover it with a command.
	for _, r := range p.Rules {
		if !agentMatchesLabels(r, req.Agent, req.Labels) {
			continue
		}
		if r.Decision == "deny" {
			continue
		}
		if sshApplies(r, req) {
			continue
		}
		if !req.HasCommand && sshCoversWithCommand(r, req) {
			out.NeedsCommand = true
		}
	}
	return out
}

// K8sExplanation says what the policy rules say about a K8s request. It
// is the k8s counterpart of SSHExplanation: the server words an
// agent-facing refusal with it (k8sRefusalMessage), so the words and the
// decision never disagree.
type K8sExplanation struct {
	// Matched reports whether the policy matches the request the way
	// policy.Evaluate counts a match (see SSHExplanation).
	Matched bool
	// Denied reports whether a deny rule covers the request.
	Denied bool
	// MaxTTLSeconds is the smallest max_ttl of the approve rules that
	// cover the request (0 when no approve rule covers it).
	MaxTTLSeconds int
	// ReasonPattern is the pattern the request's reason must match when
	// a rule that would cover the request asks for one ("" when no rule
	// is blocked by the reason).
	ReasonPattern string
	// ReasonHint is the hint that goes with the pattern ("" when there is
	// none).
	ReasonHint string
}

// ExplainK8s explains what the policy says about a K8s request. req
// carries the request: Agent, Cluster, Namespace, Rules (and TTLSeconds,
// Reason and AllowUses).
func ExplainK8s(p *Policy, req Request) K8sExplanation {
	var out K8sExplanation
	if p == nil {
		return out
	}
	req.Kind = "k8s"
	m := matchRules(p, req)
	out.Denied = len(m.denies) > 0
	out.Matched = len(m.allows) > 0 || len(m.approves) > 0
	for _, r := range m.approves {
		if out.MaxTTLSeconds == 0 || r.MaxTTLSeconds < out.MaxTTLSeconds {
			out.MaxTTLSeconds = r.MaxTTLSeconds
		}
	}
	if m.reasonBlocked != nil {
		out.ReasonPattern = effectiveReasonPattern(p, *m.reasonBlocked)
		out.ReasonHint = effectiveReasonHint(p, *m.reasonBlocked)
	}
	return out
}

// sshCoversWithCommand reports whether the rule would cover the request
// when the request carried a command. A rule without command patterns
// covers any command; a rule with command patterns covers the commands
// its patterns match.
func sshCoversWithCommand(r Rule, req Request) bool {
	if r.SSH == nil {
		return false
	}
	if len(r.SSH.Commands) == 0 {
		probe := req
		probe.HasCommand = true
		probe.Command = "true"
		return sshApplies(r, probe)
	}
	for _, g := range r.SSH.Commands {
		c := commandProbe(g)
		if c == "" {
			continue
		}
		probe := req
		probe.HasCommand = true
		probe.Command = c
		if sshApplies(r, probe) {
			return true
		}
	}
	return false
}

// commandProbe returns a command the command glob matches: the glob
// itself with every "*" replaced by a letter. It is empty for a glob that
// matches no command (an empty glob).
func commandProbe(glob string) string {
	if glob == "" {
		return ""
	}
	b := []byte(glob)
	for i, c := range b {
		if c == '*' {
			b[i] = 'a'
		}
	}
	return string(b)
}
