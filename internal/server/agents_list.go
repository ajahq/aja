// The agent list of the Agents page: GET /api/agents.
//
// An agent is active, or it is inactive. Every way an agent stops being
// active is one entry here, with the time, the person and the reason:
//
//	cause              state      what happened
//	person             suspended  a person suspended the agent (Suspend)
//	inactivity         suspended  the server suspended it: unused for
//	                              policy.agent_inactive_days
//	removed            removed    an admin removed the enrolled agent; the
//	                              tombstone keeps it in the list
//	charter_expired    ended      a helper agent whose team-lead permission
//	                              ran out
//	charter_revoked    ended      a helper agent whose team-lead permission
//	                              was revoked (by a person, by the suspension
//	                              of its supervisor, or by a policy change)

package server

import (
	"net/http"
	"net/url"
	"sort"
	"time"
)

// agentStatusDoc is the status of an agent in the list: the same shape as the
// status of the agent detail (GET /api/agents/{name}), with two more states
// for the inactive agents that the detail adds: "removed" and "ended".
type agentStatusDoc struct {
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
	By     string `json:"by,omitempty"`
	At     int64  `json:"at,omitempty"`
}

// agentListEntry is one agent of GET /api/agents.
type agentListEntry struct {
	Name        string         `json:"name"`
	DisplayName string         `json:"display_name"`
	Source      string         `json:"source"` // config | enrolled | worker
	Status      agentStatusDoc `json:"status"`
	// Inactive is true for every agent that is not active.
	Inactive bool `json:"inactive"`
	// Cause says why the agent is inactive (see the table above); it is empty
	// for an active agent.
	Cause string `json:"cause,omitempty"`
	// Href is the page of the agent: its detail page, or for a helper agent
	// the page of its team-lead permission.
	Href string `json:"href"`
	// LastSeen (RFC 3339) and JoinedAt (unix seconds) are given to admins.
	LastSeen string `json:"last_seen,omitempty"`
	JoinedAt int64  `json:"joined_at,omitempty"`
	// Charter is the team-lead permission of a helper agent.
	Charter string `json:"charter,omitempty"`
	// Labels are the agent's labels (given to admins).
	Labels []string `json:"labels,omitempty"`
	// Pool is the pool the agent joined (0.3.14); the name starts with it.
	Pool string `json:"pool,omitempty"`
	// ApprovedBy is "pool:<name>" for a pool agent, else the person.
	JoinedVia string `json:"joined_via,omitempty"`
	sortAt    int64
}

// workerHistoryCap is the number of ended helper agents the list shows: the
// newest ones. Helper agents come and go with every team-lead permission.
const workerHistoryCap = 200

// agentCause maps a suspension to the cause the list gives.
func agentCause(susp *stateSuspension) string {
	if susp.By == inactivePerson && susp.Reason == inactiveReason {
		return "inactivity"
	}
	return "person"
}

// agentListLocked builds every agent, active and inactive. Caller holds s.mu.
func (s *Server) agentListLocked(admin bool) []agentListEntry {
	var out []agentListEntry
	for _, name := range s.agentNamesLocked() {
		source, _ := s.agentSourceLocked(name)
		e := agentListEntry{
			Name:        name,
			DisplayName: s.displayNameLocked(name),
			Source:      source,
			Status:      agentStatusDoc{State: "active"},
			Href:        "/agents/" + url.PathEscape(name),
		}
		var susp *stateSuspension
		if ea, ok := s.enrolledAgents[name]; ok && ea.Suspended != nil {
			susp = ea.Suspended
		} else if cs := s.suspendedConfigAgents[name]; cs != nil {
			susp = cs
		}
		if susp != nil {
			e.Status = agentStatusDoc{State: "suspended", Reason: susp.Reason, By: susp.By, At: susp.At}
			e.Inactive = true
			e.Cause = agentCause(susp)
			e.sortAt = susp.At
		}
		if admin {
			e.Labels = s.agentLabelsLocked(name)
			if t := s.agentLastSeen(name); t != nil {
				e.LastSeen = t.Format(time.RFC3339)
			}
			if ea, ok := s.enrolledAgents[name]; ok {
				e.JoinedAt = ea.ApprovedAt
			}
		}
		if ea, ok := s.enrolledAgents[name]; ok && ea.Pool != "" {
			e.Pool, e.JoinedVia = ea.Pool, "pool"
		}
		out = append(out, e)
	}
	for _, t := range s.removedAgents {
		e := agentListEntry{
			Name:        t.Name,
			DisplayName: t.DisplayName,
			Source:      "enrolled",
			Status:      agentStatusDoc{State: "removed", Reason: t.Reason, By: t.RemovedBy, At: t.RemovedAt},
			Inactive:    true,
			Cause:       "removed",
			Href:        "/agents/" + url.PathEscape(t.Name) + "?inst=" + url.QueryEscape(t.AgentInst),
			sortAt:      t.RemovedAt,
		}
		if e.DisplayName == "" {
			e.DisplayName = t.Name
		}
		if admin {
			e.JoinedAt = t.JoinedAt
		}
		if t.Pool != "" {
			e.Pool, e.JoinedVia = t.Pool, "pool"
		}
		out = append(out, e)
	}
	out = append(out, s.workerListLocked()...)
	return out
}

// workerListLocked lists the helper agents of the team-lead permissions: the
// ones whose permission is active are active, the ones whose permission ran
// out or was revoked are inactive (the newest workerHistoryCap of those).
// Caller holds s.mu.
func (s *Server) workerListLocked() []agentListEntry {
	var active, ended []agentListEntry
	now := s.Now().Unix()
	for _, ch := range s.charters {
		st := s.charterStateNow(ch, now)
		for i := range ch.Workers {
			w := ch.Workers[i]
			name := ch.Supervisor + "/" + w.Name
			e := agentListEntry{
				Name:        name,
				DisplayName: name,
				Source:      "worker",
				Status:      agentStatusDoc{State: "active"},
				Href:        "/charters/" + url.PathEscape(ch.ID),
				Charter:     ch.ID,
			}
			switch st {
			case charterActive:
				active = append(active, e)
			case charterExpired:
				e.Status = agentStatusDoc{State: "ended", Reason: "charter_expired", At: ch.ExpiresAt}
				e.Inactive, e.Cause, e.sortAt = true, "charter_expired", ch.ExpiresAt
				ended = append(ended, e)
			case charterRevoked:
				by := ""
				if ch.RevokedBy != nil {
					by = *ch.RevokedBy
				}
				// The charter does not store when it was revoked: the entry
				// has no time, and sorts by when the helper agent was made.
				e.Status = agentStatusDoc{State: "ended", Reason: "charter_revoked", By: by}
				e.Inactive, e.Cause, e.sortAt = true, "charter_revoked", w.CreatedAt
				ended = append(ended, e)
			}
		}
	}
	sortInactive(ended)
	if len(ended) > workerHistoryCap {
		ended = ended[:workerHistoryCap]
	}
	return append(active, ended...)
}

// sortInactive sorts the newest first (by sortAt), by name then charter.
func sortInactive(list []agentListEntry) {
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].sortAt != list[j].sortAt {
			return list[i].sortAt > list[j].sortAt
		}
		if list[i].Name != list[j].Name {
			return list[i].Name < list[j].Name
		}
		return list[i].Href < list[j].Href
	})
}

// handleListAgents: GET /api/agents?show=active|inactive|all (session; the
// default is active). The agents of the server: the ones of the config file,
// the enrolled ones, the helper agents of the team-lead permissions and the
// removed ones. Members see no last-seen time and no join time (the same
// reduction as the agent detail). The active agents come first, by name, then
// the inactive ones, newest first.
func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	show := r.URL.Query().Get("show")
	switch show {
	case "":
		show = "active"
	case "active", "inactive", "all":
	default:
		writeError(w, http.StatusBadRequest, "bad_show")
		return
	}
	s.mu.Lock()
	all := s.agentListLocked(s.isAdmin(person))
	days := s.cfg.Policy.AgentInactiveDays
	s.mu.Unlock()

	var active, inactive []agentListEntry
	for _, e := range all {
		if e.Inactive {
			inactive = append(inactive, e)
		} else {
			active = append(active, e)
		}
	}
	sort.SliceStable(active, func(i, j int) bool {
		if active[i].Name != active[j].Name {
			return active[i].Name < active[j].Name
		}
		return active[i].Href < active[j].Href
	})
	sortInactive(inactive)
	list := make([]agentListEntry, 0, len(all))
	if show != "inactive" {
		list = append(list, active...)
	}
	if show != "active" {
		list = append(list, inactive...)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"show":          show,
		"agents":        list,
		"counts":        map[string]int{"active": len(active), "inactive": len(inactive)},
		"inactive_days": days,
	})
}
