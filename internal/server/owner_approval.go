package server

// The approval-time rules of a policy proposal (docs/policy.md):
//
//   - a proposal that makes access easier waits for the signature of an
//     owner of the model in force; a change to the People
//     text always does. Until then it stays pending with the reason
//     owner_approval_required. What makes access easier is decided on the
//     whole compiled model, before and after (policy.ModelWidenings);
//   - with the two-person rule on, the person who created the proposal
//     cannot approve it (403 own_proposal);
//   - the bootstrap proposal is the one exception: while the
//     policy in force has no roles block, the bootstrap person may approve
//     and apply it alone.
//
// A role is administrative only: it never widens what a rule allows and it
// never replaces the passkey signature.

import (
	"os"

	"github.com/ajahq/aja/internal/policy"
)

// ownerApprovalRequired is the reason a proposal is still pending: it
// waits for the signature of an owner of the policy in force.
const ownerApprovalRequired = "owner_approval_required"

// ownerReasons returns, in plain words, why a proposal needs the signature of
// an owner: each way in which the whole model after the change makes access
// easier than the model in force, and than the last model an owner signed
// (the owner baseline), so that a widening cannot be split across
// proposals. A change to the People text always needs an owner: it holds the
// roles, the teams and the governance.
//
// A proposal that cannot be read is treated as a widening. Caller holds s.mu.
func (s *Server) ownerReasons(rec *policyProposalRecord) []string {
	if rec == nil {
		return nil
	}
	if rec.Draft == nil {
		// The proposal's text cannot be compiled: the change cannot be
		// read, so it is treated as a widening.
		return []string{"The change cannot be read."}
	}
	var out []string
	if rec.textName() == policy.TextPeople {
		out = append(out, "A change to the People text always needs an owner.")
	}
	seen := map[string]bool{}
	for _, t := range out {
		seen[t] = true
	}
	for _, w := range policy.ModelWidenings(s.currentModel(), rec.Draft) {
		if !seen[w.Text] {
			seen[w.Text] = true
			out = append(out, w.Text)
		}
	}
	// The owner baseline: the same questions against the last
	// model an owner signed, so a widening cannot be split across proposals.
	baseline, ok := s.ownerBaselineModel()
	if !ok {
		// The baseline cannot be read: the check fails closed and the
		// proposal waits for the signature of an owner.
		return append(out, "The last model that an owner signed cannot be read.")
	}
	for _, w := range policy.BaselineWidenings(baseline, rec.Draft) {
		if !seen[w.Text] {
			seen[w.Text] = true
			out = append(out, w.Text+" (compared with the last model that an owner signed)")
		}
	}
	return out
}

// ownerSignatureNeeded reports whether the proposal needs the signature of an
// owner of the model in force on top of the ordinary quorum. Caller holds s.mu.
func (s *Server) ownerSignatureNeeded(rec *policyProposalRecord) bool {
	return len(s.ownerReasons(rec)) > 0
}

// ownerBaselineModel returns the model of the owner baseline:
// the last model an owner signed, or the model in force at startup. It is
// read from the version files of that version, one for each text, and
// compiled the way the model in force is compiled.
//
// ok is false when the baseline cannot be read: a file is missing, a text
// does not parse or it does not compile. The caller then fails closed and asks
// for the signature of an owner.
//
// Caller holds s.mu.
func (s *Server) ownerBaselineModel() (*policy.Model, bool) {
	version := s.ownerBaselineVersion
	if version <= 0 {
		return nil, false
	}
	var texts policy.ModelTexts
	for _, name := range modelTextNames {
		raw, err := os.ReadFile(policyVersionFilePath(s.cfg.ModelHistoryDir(name), version))
		if err != nil {
			return nil, false
		}
		texts = texts.With(name, string(raw))
	}
	o := legacyModelOptions(s.cfg, s.enrolledAgentsLocked())
	// The baseline is a model of the past: a secret file it names may be
	// gone now, and that does not make the model unreadable.
	o.CheckSecretFile = nil
	// An agent that was removed since is still a name in the baseline. It is
	// compiled as an agent that exists, so a removed agent does not make the
	// baseline unreadable (and every later proposal wait for an owner): the
	// baseline then holds a rule or team for an agent that no longer asks for
	// anything, which is narrower than today.
	for _, r := range s.retiredNames {
		if r != nil && r.Kind == "agent" {
			o.Agents = append(o.Agents, r.Name)
			o.ApproverAgents = append(o.ApproverAgents, r.Name)
		}
	}
	m, errs := policy.CompileModel(texts, o)
	if len(errs) > 0 || m == nil {
		return nil, false
	}
	return m, true
}

// approvalStillCounts reports whether a recorded approval counts at this
// moment. An approval is a fact of the past; whether it counts is decided
// again each time the quorum is counted, under the model in force: the
// passkey that signed must still be stored for the same person, and with the
// two-person rule on, the proposer's own signature does not count. (A
// person who lost the right to approve is dropped by the caller, which asks
// who approves the text.) Caller holds s.mu.
func (s *Server) approvalStillCounts(rec *policyProposalRecord, a proposalApproval) bool {
	pk := s.passkeys.CredentialID(a.Passkey)
	if pk == nil || pk.Person != a.Person {
		return false
	}
	if s.currentPolicy().TwoPerson() && rec.Proposal.ProposedBy == a.Person && !s.isBootstrapApproval(rec, a.Person) {
		return false
	}
	return true
}

// hasOwnerApproval reports whether one of the recorded approvals that still
// count is from an owner of the model in force (the owner means an owner of
// the current model when the proposal is approved). Caller holds s.mu.
func (s *Server) hasOwnerApproval(rec *policyProposalRecord) bool {
	if rec == nil {
		return false
	}
	for _, a := range rec.Approvals {
		if s.isOwner(a.Person) && s.approvalStillCounts(rec, a) {
			return true
		}
	}
	return false
}

// ownerMayApprove reports whether the person may approve the proposal even
// when they are not a member of the approver teams of its text: an owner
// may approve a proposal that needs an owner's signature even when they
// are not an approver, so the 403 not_a_policy_approver does not apply to an
// owner on such a proposal.
//
// Caller holds s.mu.
func (s *Server) ownerMayApprove(rec *policyProposalRecord, person string) bool {
	return s.isOwner(person) && s.ownerSignatureNeeded(rec)
}

// approverSignatures returns the number of recorded approvals that count
// towards the ordinary quorum: they are from people who approve the text of
// the proposal under the model in force and each still counts
// (approvalStillCounts). The signature of an owner who is not an approver is
// added on top of that quorum, not part of it.
//
// Caller holds s.mu.
func (s *Server) approverSignatures(rec *policyProposalRecord) int {
	if rec == nil || s.ps == nil {
		return 0
	}
	n := 0
	for _, a := range rec.Approvals {
		if s.textApprover(rec.textName(), a.Person) && s.approvalStillCounts(rec, a) {
			n++
		}
	}
	return n
}

// pendingReason returns why the proposal is still pending, or "" when there
// is nothing to say: a proposal that waits for an owner's signature says so.
// Caller holds s.mu.
func (s *Server) pendingReason(rec *policyProposalRecord) string {
	if !s.ownerSignatureNeeded(rec) {
		return ""
	}
	if s.hasOwnerApproval(rec) {
		return ""
	}
	return ownerApprovalRequired
}

// isBootstrapProposal reports whether the proposal is the one bootstrap
// proposal of a People proposal, while the model in
// force has no roles block, that differs from the People text in force by
// nothing but the addition of roles { owners = ["<bootstrap person>"] } --
// plus, in a one-person install (fewer than two distinct people in the
// approver teams), the explicit two_person = false in the governance block
// (without it the default two-person rule
// would apply once the roles block exists and the only approver could never
// approve a proposal). Caller holds s.mu.
func (s *Server) isBootstrapProposal(rec *policyProposalRecord) bool {
	if rec == nil || rec.textName() != policy.TextPeople {
		return false
	}
	return s.isBootstrapModel(policy.TextPeople, rec.Draft)
}

// isBootstrapModel is isBootstrapProposal for a compiled draft that is not
// stored yet. Caller holds s.mu.
func (s *Server) isBootstrapModel(text string, m *policy.Model) bool {
	if text != policy.TextPeople || m == nil || m.Policy == nil {
		return false
	}
	if s.currentPolicy().HasRoles() {
		return false
	}
	draft := m.Policy
	if !draft.HasRoles() {
		return false
	}
	if len(draft.Roles.Owners) != 1 || draft.Roles.Owners[0] != s.cfg.BootstrapPerson {
		return false
	}
	if len(draft.Roles.Admins) != 0 {
		return false
	}
	return s.bootstrapDiffOnly(m)
}

// bootstrapDiffOnly reports whether the draft People text differs from the
// People text in force by nothing but the roles block, or -- in a one-person
// install -- by the roles block and the one setting two_person = false. It is
// the one test of "nothing else changed" for the bootstrap proposal, used by
// the creation check (mayProposeRoles) and by isBootstrapProposal. Caller
// holds s.mu.
func (s *Server) bootstrapDiffOnly(m *policy.Model) bool {
	if s.ps == nil || s.ps.people == nil || m == nil || m.People == nil {
		return false
	}
	c := *m.People
	c.Roles = nil
	cur := string(policy.FormatPeople(s.ps.people))
	if string(policy.FormatPeople(&c)) == cur {
		return true
	}
	if s.distinctPolicyApproverCount() >= 2 || c.Governance == nil || c.Governance.TwoPerson == nil || *c.Governance.TwoPerson {
		return false
	}
	g := *c.Governance
	g.TwoPerson = nil
	c.Governance = &g
	return string(policy.FormatPeople(&c)) == cur
}

// distinctPolicyApproverCount returns the number of distinct people who are
// members of the approver teams of the three texts in force. Caller holds
// s.mu.
func (s *Server) distinctPolicyApproverCount() int {
	m := s.currentPolicy()
	set := map[string]bool{}
	for _, name := range modelTextNames {
		teams, _ := s.governanceOf(name)
		for _, g := range teams {
			for _, grp := range m.Groups {
				if grp.Name != g {
					continue
				}
				for _, mem := range grp.Members {
					set[mem] = true
				}
			}
		}
	}
	return len(set)
}

// isBootstrapApproval reports whether this approval is the bootstrap
// approval: the bootstrap person approves
// the bootstrap proposal. For that one proposal the ordinary quorum, the
// owner signature and the approver check do not apply, so the bootstrap
// person may apply it alone. Caller holds s.mu.
func (s *Server) isBootstrapApproval(rec *policyProposalRecord, person string) bool {
	if person == "" || person != s.cfg.BootstrapPerson {
		return false
	}
	return s.isBootstrapProposal(rec)
}
