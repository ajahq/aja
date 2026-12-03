package server

import (
	"net/http"

	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/policy"
)

// agentRule is one rule as an agent sees it (GET /api/agent/rules): what the
// rule lets it ask for, in the connector's own terms. It holds nothing about
// other agents, approvers, teams or people, and not the policy text.
type agentRule struct {
	Name     string `json:"name"`
	Decision string `json:"decision"` // "allow" or "approve"; deny rules are never shown
	Kind     string `json:"kind"`     // "ssh", "k8s" or "aws"

	SSH *policy.SSHPolicy `json:"ssh,omitempty"`
	K8s *policy.K8sPolicy `json:"k8s,omitempty"`
	AWS *policy.AWSPolicy `json:"aws,omitempty"`

	MaxTTLSeconds int    `json:"max_ttl_seconds,omitempty"`
	MinTTLSeconds int    `json:"min_ttl_seconds"`
	ReasonPattern string `json:"reason_pattern,omitempty"`
	ReasonHint    string `json:"reason_hint,omitempty"`
	Approvals     int    `json:"approvals,omitempty"` // how many approvals an approve rule needs
	// AllowUsesPerHour is on allow rules only: past it, or past max_ttl, the
	// request falls through to the approve rules and waits for a person.
	AllowUsesPerHour int `json:"allow_uses_per_hour,omitempty"`
}

// handleAgentRules: GET /api/agent/rules (agent bearer token, workers too).
// It returns the rules that cover the calling agent now, chosen by the
// matcher the evaluator uses, so an agent can see what it may ask for.
func (s *Server) handleAgentRules(w http.ResponseWriter, r *http.Request) {
	agent, ok, suspended := s.authenticate(r)
	if !ok {
		if suspended {
			writeError(w, http.StatusUnauthorized, agentSuspended)
			return
		}
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	s.mu.Lock()
	model, version := s.ps.model, s.ps.version
	labels := s.agentLabelsLocked(agent)
	s.mu.Unlock()

	// A worker's rules end with its team-lead permission (the charter).
	var charterExpires int64
	if isWorkerName(agent) {
		charterExpires, _ = s.workerCharterOf(agent)
	}

	out := []agentRule{}
	for _, r := range policy.RulesFor(model, agent, labels) {
		// Deny rules are not shown: a refusal already names the rule, and
		// its scope (hosts, commands) is not for every agent to read.
		if r.Decision == "deny" {
			continue
		}
		ar := agentRule{Name: r.Name, Decision: r.Decision}
		if ar.Decision == "" {
			ar.Decision = "approve"
		}
		switch {
		case r.SSH != nil:
			ar.Kind, ar.SSH = "ssh", r.SSH
			ar.MaxTTLSeconds = capTTL(r.MaxTTLSeconds, s.tv().MaxTTLSeconds)
			ar.MinTTLSeconds = grant.MinTTLSeconds
		case r.K8s != nil:
			ar.Kind, ar.K8s = "k8s", r.K8s
			ar.MaxTTLSeconds = capTTL(r.MaxTTLSeconds, s.tv().K8sMaxTTLSeconds)
			ar.MinTTLSeconds = grant.K8sMinTTLSeconds
		case r.AWS != nil:
			ar.Kind, ar.AWS = "aws", r.AWS
			ceiling := 0
			if s.tv().AWS != nil {
				ceiling = s.tv().AWS.RoleMaxTTLSeconds(r.AWS.Account, r.AWS.Role)
			}
			ar.MaxTTLSeconds = capTTL(r.MaxTTLSeconds, ceiling)
			ar.MinTTLSeconds = awsMinTTLSeconds
		}
		ar.ReasonPattern, ar.ReasonHint = policy.EffectiveReason(model, r)
		switch ar.Decision {
		case "approve":
			ar.Approvals = r.Approvals
		case "allow":
			ar.AllowUsesPerHour = policy.AllowUsesPerHour
		}
		out = append(out, ar)
	}
	resp := map[string]any{"policy_version": version, "rules": out}
	if charterExpires > 0 {
		resp["charter_expires_at"] = charterExpires
	}
	writeJSON(w, http.StatusOK, resp)
}

// capTTL is the longest duration a rule allows: its own max_ttl, held down
// by the connector's ceiling in the server config (0 means no ceiling).
func capTTL(rule, ceiling int) int {
	if ceiling > 0 && ceiling < rule {
		return ceiling
	}
	return rule
}

// workerCharterOf returns the expiry (Unix seconds) of the live charter the
// worker belongs to.
func (s *Server) workerCharterOf(worker string) (int64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.workerCharterLocked(worker)
	if !ok {
		return 0, false
	}
	return s.charters[id].ExpiresAt, true
}
