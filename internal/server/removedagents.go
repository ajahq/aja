// The tombstones of removed agents. Remove deletes the enrolled record, so
// without a tombstone the agent would vanish from the Agents page. A tombstone
// keeps what the page needs to show the agent under Inactive: who removed it,
// when and why. It holds no secret. The state file keeps the newest
// removedAgentsCap of them, so it does not grow without bound.

package server

// removedAgentsCap is the number of tombstones the server keeps. When a
// removal adds one more, the oldest is dropped.
const removedAgentsCap = 500

// removedAgentsFromState rebuilds the tombstones from the state file, oldest
// first, keeping the newest removedAgentsCap.
func removedAgentsFromState(stored []*stateRemovedAgent) []*stateRemovedAgent {
	out := make([]*stateRemovedAgent, 0, len(stored))
	for _, t := range stored {
		if t == nil || t.Name == "" {
			continue
		}
		out = append(out, t)
	}
	return capRemovedAgents(out)
}

// capRemovedAgents drops the oldest tombstones above the cap. The list is
// kept in the order the removals happened, so the oldest are at the front.
func capRemovedAgents(list []*stateRemovedAgent) []*stateRemovedAgent {
	if len(list) > removedAgentsCap {
		list = append([]*stateRemovedAgent(nil), list[len(list)-removedAgentsCap:]...)
	}
	return list
}

// tombstoneForLocked returns the tombstone of the named agent: the one of the
// given instance, or the newest of that name when inst is empty. Caller holds
// s.mu.
func (s *Server) tombstoneForLocked(name, inst string) *stateRemovedAgent {
	for i := len(s.removedAgents) - 1; i >= 0; i-- {
		t := s.removedAgents[i]
		if t.Name == name && (inst == "" || t.AgentInst == inst) {
			return t
		}
	}
	return nil
}
