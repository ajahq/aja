package server

// The roles of a person (docs/policy.md): owner, admin and
// member. The role is a pure function of the policy in force (and of the
// recovery owner in the config). A role is
// administrative only: it never widens what a rule allows and it never
// replaces the passkey signature.
//
// Agents are never passed to roleOf: an agent is not a person, so only a session's person is.

import (
	"fmt"
	"strings"

	"github.com/ajahq/aja/internal/policy"
)

// roleOf returns the role of a person under the policy in force: "owner",
// "admin" or "member". An owner is an admin too. A policy with no roles
// block has no owner and no admin, so everybody is
// a member then. The recovery owner (the config's recovery_owner) is an
// owner for this run, in addition to the policy's owners.
//
// The role is read from the current policy, so it changes when a policy
// that changes the roles is applied.
//
// Caller holds s.mu.
func (s *Server) roleOf(person string) string {
	if person == "" {
		return "member"
	}
	if s.cfg.RecoveryOwner != "" && person == s.cfg.RecoveryOwner {
		return "owner"
	}
	m := s.currentPolicy()
	if !m.HasRoles() {
		return "member"
	}
	for _, o := range m.Roles.Owners {
		if o == person {
			return "owner"
		}
	}
	for _, a := range m.Roles.Admins {
		if a == person {
			return "admin"
		}
	}
	return "member"
}

// isOwner reports whether the person holds the owner role (of the policy in
// force, or the recovery owner). Caller holds s.mu.
func (s *Server) isOwner(person string) bool {
	return s.roleOf(person) == "owner"
}

// isAdmin reports whether the person holds the admin role: an owner is an
// admin too. Caller holds s.mu.
func (s *Server) isAdmin(person string) bool {
	role := s.roleOf(person)
	return role == "owner" || role == "admin"
}

// currentPolicy returns the compiled policy in force (never nil, so the
// callers can ask it for its roles without a nil check).
func (s *Server) currentPolicy() *policy.Policy {
	if s.ps == nil || s.ps.model == nil {
		return &policy.Policy{}
	}
	return s.ps.model
}

// checkRoles checks the roles block and the governance of a proposed model
// against the model in force and against the people who exist:
//
//   - unknown_person: every name in the roles block must be a
//     known person: they have a passkey, or they are a member of a team
//     of the proposed text or of the model in force;
//   - no_owner: the proposal must not remove the roles block while
//     the model in force has one (an empty owners list is already refused
//     by the compiler).
//
// It checks the two-person rule as well: a proposal that leaves a text nobody can change again is refused
// with the "unsatisfiable" error. A People proposal is checked for the
// three governance lists, the other two for the list of their own text.
//
// The errors are returned in the same shape as the compiler's, so the
// caller answers 400 with the error list. Caller holds s.mu.
func (s *Server) checkRoles(d *draft) []policyCheckError {
	if d == nil || d.model == nil {
		return nil
	}
	draft, text := d.model.Policy, d.textName
	if draft == nil {
		return nil
	}
	current := s.currentPolicy()
	if current.HasRoles() && !draft.HasRoles() {
		return []policyCheckError{{
			Text:    policy.TextPeople,
			Line:    0,
			Col:     0,
			Code:    "no_owner",
			Message: "the proposal removes the roles block: the policy would have no owner",
		}}
	}
	var errs []policyCheckError
	if draft.HasRoles() {
		known := s.knownPersonNames(draft)
		for _, name := range append(append([]string(nil), draft.Roles.Owners...), draft.Roles.Admins...) {
			if !known[name] {
				errs = append(errs, policyCheckError{
					Text:    policy.TextPeople,
					Code:    "unknown_person",
					Message: "unknown person " + name + ": no passkey and no team",
				})
			}
		}
	}
	// The two-person rule: while it is on, the proposer of a
	// change cannot approve it (403 own_proposal), so the approvers must be
	// able to reach the quorum without the proposer. A proposal that leaves
	// a text nobody can change again is refused here: the check runs on the
	// proposal only, the model in force and the seed are never checked.
	//
	// The bootstrap proposal is the one exception:
	// it is the proposal that sets the roles up (the bootstrap person as
	// its owner), and the server completes it with two_person = false in a
	// one-person install.
	texts := []string{text}
	if text == policy.TextPeople {
		texts = modelTextNames
	}
	for _, t := range texts {
		if need, have, short := policy.GovernanceShortfall(draft, t); short && !s.isBootstrapModel(text, d.model) {
			line, col := textBlockPos(d.canon)
			errs = append(errs, policyCheckError{
				Text:    text,
				Line:    line,
				Col:     col,
				Code:    "unsatisfiable",
				Message: fmt.Sprintf("two_person needs at least %d distinct %s approvers (the proposer cannot approve their own change); there are %d", need, t, have),
			})
		}
	}
	return errs
}

// textBlockPos returns the line and the column of the governance block (or
// the settings block of the Rules text) in a canonical text: 1, 1 when there
// is none.
func textBlockPos(canon string) (int, int) {
	for i, line := range strings.Split(canon, "\n") {
		if strings.HasPrefix(line, "governance {") || strings.HasPrefix(line, "settings {") {
			return i + 1, 1
		}
	}
	return 1, 1
}

// knownPersonNames returns the people who exist: the people with a passkey,
// plus the members of the groups of the proposed text and of the policy in
// force. Caller holds s.mu.
func (s *Server) knownPersonNames(draft *policy.Policy) map[string]bool {
	known := map[string]bool{}
	for _, pk := range s.passkeys {
		if pk.Person != "" {
			known[pk.Person] = true
		}
	}
	add := func(p *policy.Policy) {
		if p == nil {
			return
		}
		for _, g := range p.Groups {
			for _, m := range g.Members {
				known[m] = true
			}
		}
	}
	add(draft)
	add(s.currentPolicy())
	return known
}

// touchesRoles reports whether the proposed policy changes the roles block
// of the policy in force: added, removed, or any name changed.
func touchesRoles(current, draft *policy.Policy) bool {
	if current == nil {
		current = &policy.Policy{}
	}
	if draft == nil {
		draft = &policy.Policy{}
	}
	if current.HasRoles() != draft.HasRoles() {
		return true
	}
	if !current.HasRoles() {
		return false
	}
	if !sameNames(current.Roles.Owners, draft.Roles.Owners) {
		return true
	}
	return !sameNames(current.Roles.Admins, draft.Roles.Admins)
}

// sameNames reports whether two lists of names are the same, in the same
// order.
func sameNames(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// mayProposeRoles reports whether the person may propose a People text that
// changes the roles: only an owner of the model
// in force may. The one exception is the bootstrap proposal: while the model in force has no roles block, the bootstrap person
// may propose the one proposal that adds it, and nothing else.
//
// Caller holds s.mu.
func (s *Server) mayProposeRoles(person string, m *policy.Model) bool {
	if s.currentPolicy().HasRoles() {
		return s.isOwner(person)
	}
	if person == "" || person != s.cfg.BootstrapPerson {
		return false
	}
	// Creating the proposal needs the bootstrap person and a draft that
	// changes nothing but the roles (bootstrapDiffOnly, the test
	// isBootstrapProposal applies too). Who the draft names is not judged
	// here: a draft naming anybody else is not the bootstrap proposal
	// (isBootstrapProposal), so the bootstrap person cannot apply it alone.
	return s.bootstrapDiffOnly(m)
}

// carriesAuthorityLocked reports whether the name carries approval
// authority under the policy in force: the policy names it as an owner or
// an admin in the roles block, as a member of a group the policy uses as
// approvers (a rule's approvers or settings.policy_approvers), or the
// config's recovery_owner is that name.
//
// A name that carries authority gets its first passkey only through an
// invite created by an owner: an admin could otherwise create the
// invite for such a name and redeem it with their own key -- the passkey
// would be stored under that name and the redeemer would hold that
// person's role and approval rights. An OIDC session may not take the
// first passkey of such a name either: whoever holds the linked IdP
// account would become that person's approver signature.
//
// The names are compared case-insensitively. Agents are never people,
// so the agents of a group are ignored: only
// the members count.
//
// Caller holds s.mu.
func (s *Server) carriesAuthorityLocked(name string) bool {
	if name == "" {
		return false
	}
	// The recovery owner is an owner for this run, whoever the policy
	// names.
	if s.cfg.RecoveryOwner != "" && strings.EqualFold(s.cfg.RecoveryOwner, name) {
		return true
	}
	m := s.currentPolicy()
	if m.HasRoles() {
		for _, o := range m.Roles.Owners {
			if strings.EqualFold(o, name) {
				return true
			}
		}
		for _, a := range m.Roles.Admins {
			if strings.EqualFold(a, name) {
				return true
			}
		}
	}
	// The groups the policy uses as approvers: the ones the rules name and
	// the ones in the settings block.
	approverGroups := map[string]bool{}
	for _, r := range m.Rules {
		for _, g := range r.Approvers {
			approverGroups[g] = true
		}
	}
	if m.Settings != nil {
		for _, g := range m.Settings.PolicyApprovers {
			approverGroups[g] = true
		}
	}
	for _, grp := range m.Groups {
		if !approverGroups[grp.Name] {
			continue
		}
		for _, mem := range grp.Members {
			if strings.EqualFold(mem, name) {
				return true
			}
		}
	}
	return false
}

// bootstrapOwnerLocked reports whether the person is the bootstrap person
// while the policy in force has no roles block: there is then no owner and
// no admin, and the bootstrap person is the one who
// acts as the owner -- they are the only person who may create an invite.
// Caller holds s.mu.
func (s *Server) bootstrapOwnerLocked(person string) bool {
	if person == "" {
		return false
	}
	return !s.currentPolicy().HasRoles() && person == s.cfg.BootstrapPerson
}

// canManageInvites reports whether the person may create or cancel invites:
// an admin (an owner is an admin too). While the
// policy in force has no roles block nobody is an admin, so the invite
// endpoints are closed to everybody -- except the bootstrap
// person, so a live install is not locked out of its own administration
// before the setup is finished.
//
// Caller holds s.mu.
func (s *Server) canManageInvites(person string) bool {
	if s.isAdmin(person) {
		return true
	}
	if !s.currentPolicy().HasRoles() && person != "" && person == s.cfg.BootstrapPerson {
		return true
	}
	return false
}
