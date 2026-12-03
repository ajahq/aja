// Agent inactivity: an agent that joined and is never used again
// keeps a working token for ever. The server suspends (never deletes) an
// agent that has not been used for policy.agent_inactive_days days (90 by
// default): the token stops working, the pending requests are cancelled and
// the owners are told. The person stays in charge: the existing
// owner-passkey Resume gives the access back (and starts a fresh inactivity
// window).

package server

import (
	"sort"
	"time"
)

// inactivePerson is the person named in the audit event and in the
// notification of an automatic suspension: the server itself
// ("aja"), not a human.
const inactivePerson = "aja"

// inactiveReason is the suspension reason of an automatic suspension.
// The agent detail shows it, so the page can say why the agent was
// suspended.
const inactiveReason = "inactive"

// sweepInactiveAgents suspends every agent that has been unused for
// policy.agent_inactive_days days.
//
// The last activity of an agent is the latest of its last-seen time (the
// resume sets it too, so a resumed agent starts a fresh window) and its
// approval time (enrolled agents). An agent without any activity (a config
// agent that was never seen) starts its clock now: the sweep records the
// time in the state file and does not suspend it.
//
// The sweep takes s.mu itself (like sweepExpiredCharters) and releases it
// before the audit events and the notifications are written.
func (s *Server) sweepInactiveAgents() {
	globalDays := s.cfg.Policy.AgentInactiveDays
	now := s.Now()

	// The suspension of an agent, with the source of the audit event.
	type suspension struct {
		name   string
		source string
	}
	var suspended []suspension
	recorded := false

	s.mu.Lock()
	for _, name := range s.agentNamesLocked() {
		// A pool may set its own window for its agents (0.3.14); otherwise
		// the policy's. 0 is off.
		days := globalDays
		if ea, ok := s.enrolledAgents[name]; ok && ea.Pool != "" {
			if p := s.findPoolLocked(ea.Pool); p != nil && p.InactiveDays > 0 {
				days = p.InactiveDays
			}
		}
		if days <= 0 {
			continue
		}
		cutoff := now.Add(-time.Duration(days) * 24 * time.Hour)
		if s.agentSuspendedLocked(name) {
			// Already suspended: it is never suspended twice (and there is
			// no second audit event).
			continue
		}
		last, ok := s.agentLastActivityLocked(name)
		if !ok {
			// Never seen: the clock starts now. The state file keeps it, so
			// the next sweeps count from here.
			s.recordAgentSeenLocked(name)
			recorded = true
			continue
		}
		if last.After(cutoff) {
			// Still in use.
			continue
		}
		source, _ := s.agentSourceLocked(name)
		// The suspension writes the state file itself; when the write
		// fails nothing changed and the next sweep tries again.
		if _, err := s.suspendAgentLocked(name, inactiveReason, inactivePerson); err != nil {
			s.logger().Error("inactive agent: suspension not stored", "agent", name, "err", err)
			continue
		}
		_ = s.audit.Append(AuditEvent{
			Event:          "agent_suspended",
			Agent:          name,
			AgentInst:      s.agentIdentityLocked(name),
			Kind:           source,
			Person:         strPtr(inactivePerson),
			CredentialName: strPtr(inactiveReason),
		})
		suspended = append(suspended, suspension{name: name, source: source})
	}
	if recorded {
		s.mustWriteState("inactive-agent suspensions not stored")
	}
	s.mu.Unlock()
	s.flushRevokeCleanup()

	// The notification is the same as for a manual suspension; the
	// audit event was written under the lock, in order.
	for _, sus := range suspended {
		s.notifyAgentSuspended(sus.name, inactiveReason, inactivePerson)
	}
}

// agentNamesLocked returns the names of every agent the server knows: the
// config agents and the enrolled ones, in a stable order. Caller holds s.mu.
func (s *Server) agentNamesLocked() []string {
	seen := make(map[string]bool, len(s.cfg.Agents)+len(s.enrolledAgents))
	names := make([]string, 0, len(s.cfg.Agents)+len(s.enrolledAgents))
	for name := range s.cfg.Agents {
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	for name := range s.enrolledAgents {
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// agentSuspendedLocked reports whether the agent is suspended: an enrolled
// agent's suspension lives in its record, a config agent's in the
// suspended-config-agent map. Caller holds s.mu.
func (s *Server) agentSuspendedLocked(name string) bool {
	if ea, ok := s.enrolledAgents[name]; ok && ea.Suspended != nil {
		return true
	}
	return s.suspendedConfigAgents[name] != nil
}

// agentLastActivityLocked returns the time of the agent's last activity: the
// latest of its last-seen time (the resume sets it too) and its approval
// time (enrolled agents). The second return value is false when the agent
// has no activity at all (a config agent that was never seen): its clock
// starts now. Caller holds s.mu.
func (s *Server) agentLastActivityLocked(name string) (time.Time, bool) {
	var last time.Time
	have := false
	if t, ok := s.lastSeen[name]; ok {
		last, have = t, true
	}
	if ea, ok := s.enrolledAgents[name]; ok && ea.ApprovedAt > 0 {
		at := time.Unix(ea.ApprovedAt, 0)
		if !have || at.After(last) {
			last, have = at, true
		}
	}
	return last, have
}
