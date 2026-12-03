package server

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/policy"
)

// ---------------------------------------------------------------------------
// Agent-facing refusals
//
// A refusal tells the agent what went wrong and what to do next, and it is
// recorded in the audit log, so that a person can see it too.

// needsCommandMessage is the message for an SSH request with no command
// that a rule would match with a command.
const needsCommandMessage = "This needs a command; a full shell is not allowed by any rule."

// noRuleMessage is the message for a request that matches no rule: it
// names the agent and the scope, so the agent (and the person it asks) knows
// what to ask for. An agent with labels (a pool agent has a random name) is
// told to ask for a rule for its label, not for its name.
func (s *Server) noRuleMessage(agent, scope string) string {
	s.mu.Lock()
	labels := s.agentLabelsLocked(agent)
	s.mu.Unlock()
	if len(labels) == 0 {
		return fmt.Sprintf("No rule lets agent %s do this. Ask a person to add a rule for %s, or for one of its labels, covering %s.",
			agent, agent, scope)
	}
	for i, l := range labels {
		labels[i] = policy.LabelEntry(l)
	}
	return fmt.Sprintf("No rule lets agent %s do this. Ask a person to add a rule for %s (the label this agent carries) covering %s.",
		agent, strings.Join(labels, " or "), scope)
}

// ttlMessage is the message for a refused duration: it gives the range the
// request must be in.
func ttlMessage(minSeconds, maxSeconds int) string {
	return fmt.Sprintf("Duration must be between %s and %s minutes for this request.",
		minutesText(minSeconds), minutesText(maxSeconds))
}

// minutesText formats a number of seconds as minutes: whole minutes as an
// integer ("15"), otherwise with a fraction ("1.5").
func minutesText(seconds int) string {
	if seconds%60 == 0 {
		return strconv.Itoa(seconds / 60)
	}
	return strconv.FormatFloat(float64(seconds)/60, 'f', -1, 64)
}

// policyModel returns the policy model in force. The caller must not hold
// s.mu.
func (s *Server) policyModel() *policy.Policy {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ps == nil {
		return nil
	}
	return s.ps.model
}

// sshPolicyRequest builds the policy request for an SSH request: the same
// request policy.Evaluate gets.
func sshPolicyRequest(agent, host, login, command, reason string, ttl int, uses map[string]int) policy.Request {
	return policy.Request{
		Agent:      agent,
		Kind:       "ssh",
		Host:       host,
		Login:      login,
		Command:    command,
		HasCommand: command != "",
		Reason:     reason,
		TTLSeconds: ttl,
		AllowUses:  uses,
	}
}

// reasonFormatBody fills the 403 reason_format body: the pattern the reason
// must match and the hint (when there is one), and the message that says so.
// It returns the status.
func reasonFormatBody(body map[string]any, pattern, hint string) int {
	msg := "The reason must match " + pattern
	body["pattern"] = pattern
	if hint != "" {
		msg += ": " + hint
		body["hint"] = hint
	}
	body["message"] = msg
	return http.StatusForbidden
}

// sshRefusalMessage returns the agent-facing message for a refused SSH
// request: "" when the code has no message (a denial has no reason).
//
// The words come from the policy package (policy.ExplainSSH), which shares
// the matchers policy.Evaluate uses: the message and the decision never
// disagree.
func (s *Server) sshRefusalMessage(agent, code string, p *policy.Policy, req policy.Request) string {
	switch code {
	case policy.ErrNoMatch:
		ex := policy.ExplainSSH(p, req)
		if !req.HasCommand && ex.NeedsCommand {
			return needsCommandMessage
		}
		return s.noRuleMessage(agent, fmt.Sprintf("host %s and login %s", req.Host, req.Login))
	case policy.ErrBadTTL:
		ex := policy.ExplainSSH(p, req)
		max := ex.MaxTTLSeconds
		if max == 0 || max > s.tv().MaxTTLSeconds {
			max = s.tv().MaxTTLSeconds
		}
		return ttlMessage(grant.MinTTLSeconds, max)
	}
	return ""
}

// k8sRefusalMessage returns the agent-facing message for a refused K8s
// request: "" when the code has no message (a denial has no reason).
func (s *Server) k8sRefusalMessage(agent, code, cluster, namespace string, resources []string) string {
	switch code {
	case policy.ErrNoMatch:
		scope := fmt.Sprintf("cluster %s, namespace %s", cluster, namespace)
		if len(resources) > 0 {
			scope += " and resources " + strings.Join(resources, ", ")
		}
		return s.noRuleMessage(agent, scope)
	case policy.ErrBadTTL:
		return ttlMessage(grant.K8sMinTTLSeconds, s.tv().K8sMaxTTLSeconds)
	}
	return ""
}

// k8sResourceNames returns the requested resources in the config form
// ("pods", "pods/log", "deployments.apps"), for the refusal message.
func k8sResourceNames(rules []grant.K8sRuleRequest) []string {
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, r.Resource)
	}
	return out
}
