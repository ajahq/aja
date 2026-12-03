// The attention counts of the menu: one number per menu item that has
// something waiting for the signed-in person, so the sidebar, the top bar and
// the tab bar can mark the item (and the tab inside the page that holds it).
//
//	GET /api/attention -> {"inbox":N,"agents":N,"rules":N,"site":N}
//
// A count is about the person who asks: it counts only what that person can
// decide. A member who cannot decide agents that ask to join sees agents 0.

package server

import (
	"net/http"

	"github.com/ajahq/aja/internal/policy"
)

// attentionCounts is the body of GET /api/attention.
type attentionCounts struct {
	// Inbox: the requests that need this person (they are eligible approvers
	// and have not approved yet) plus the team-lead permissions waiting, when
	// the person is a policy approver. It is the number "Needs you" shows in
	// the Inbox, without the agents and the policy changes, which are counted
	// under their own items.
	Inbox int `json:"inbox"`
	// Agents: the agents that asked to join and that this person may decide
	// (an owner, or the bootstrap person while the policy has no roles block).
	Agents int `json:"agents"`
	// Rules: the policy changes waiting for the approval of this person (a
	// policy approver who has not approved yet).
	Rules int `json:"rules"`
	// People and Targets: the same for changes to the People text and to the
	// Targets text.
	People  int `json:"people"`
	Targets int `json:"targets"`
	// Site: see siteAttentionLocked.
	Site int `json:"site"`
}

// attentionLocked counts what waits for the person. Caller holds s.mu.
func (s *Server) attentionLocked(person string) attentionCounts {
	var c attentionCounts
	for _, rec := range s.requests {
		if s.effectiveState(rec) != statePending {
			continue
		}
		if !s.eligibleApprover(rec, person) {
			continue
		}
		approved := false
		for _, a := range rec.approvals {
			if a.Person == person {
				approved = true
				break
			}
		}
		if !approved {
			c.Inbox++
		}
	}
	if s.policyApprover(person) {
		now := s.Now().Unix()
		for _, ch := range s.charters {
			if s.charterStateNow(ch, now) == charterPending {
				c.Inbox++
			}
		}
	}
	s.pruneProposalsLocked()
	for _, rec := range s.proposals {
		if s.proposalStateNow(rec) != proposalPending {
			continue
		}
		name := rec.textName()
		if !s.textApprover(name, person) && !(s.isOwner(person) && s.ownerSignatureNeeded(rec)) {
			continue
		}
		already := false
		for _, a := range rec.Approvals {
			if a.Person == person {
				already = true
				break
			}
		}
		if already {
			continue
		}
		switch name {
		case policy.TextPeople:
			c.People++
		case policy.TextTargets:
			c.Targets++
		default:
			c.Rules++
		}
	}
	if s.enrollmentOwnerLocked(person) {
		for _, enr := range s.enrollments {
			if s.enrollmentState(enr) == enrollPending {
				c.Agents++
			}
		}
	}
	c.Site = s.siteAttentionLocked(person)
	return c
}

// handleAttention: GET /api/attention (session). The counts for the person.
func (s *Server) handleAttention(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	s.mu.Lock()
	c := s.attentionLocked(person)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, c)
}
