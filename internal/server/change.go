package server

// Change control of the model (docs/policy.md, "Policy changes"). A proposal changes exactly
// one of the three texts: People, Targets or Rules. The text is compiled
// together with the other two in force, so a proposal that breaks a
// reference between the texts is refused where it is made. The passkey of an
// approver signs the digest of the proposal document, and the document holds
// the text name, the proposed text and the model version it was checked
// against. An apply needs that version to be the version in force: a change
// that was checked against an older model is void.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/ajahq/aja/internal/config"
	awsconn "github.com/ajahq/aja/internal/connector/aws"
	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/policy"
)

// currentModel is the model in force, as one value: the three compiled texts
// and the ceilings. Caller holds s.mu.
func (s *Server) currentModel() *policy.Model {
	if s.ps == nil {
		return &policy.Model{Policy: &policy.Policy{}}
	}
	return &policy.Model{People: s.ps.people, Targets: s.ps.targets, Policy: s.ps.model, Ceilings: s.ps.ceil}
}

// canonOf returns the canonical form of one text of the model in force.
func (st *policyState) canonOf(name string) string {
	switch name {
	case policy.TextPeople:
		if st.people != nil {
			return string(policy.FormatPeople(st.people))
		}
	case policy.TextTargets:
		if st.targets != nil {
			return string(policy.FormatTargets(st.targets))
		}
	default:
		return st.canon
	}
	return ""
}

// sha256Of returns the hex SHA-256 of the text of the model in force.
func (st *policyState) sha256Of(name string) string {
	sum := sha256.Sum256([]byte(st.texts.Get(name)))
	return hex.EncodeToString(sum[:])
}

// install makes a compiled model the model in force. The version, the
// history and the applied-by stay as they are. Caller holds s.mu (or the
// state is not shared yet).
func (st *policyState) install(texts policy.ModelTexts, m *policy.Model) {
	sum := sha256.Sum256([]byte(texts.Rules))
	st.texts = texts
	st.text = texts.Rules
	st.canon = string(policy.FormatRules(m.Policy))
	st.sha256 = hex.EncodeToString(sum[:])
	st.model = m.Policy
	st.people, st.targets, st.ceil = m.People, m.Targets, m.Ceilings
}

// draft is a proposed text, compiled with the other two texts in force.
type draft struct {
	textName string
	canon    string // the canonical form of the proposed text
	model    *policy.Model
}

// compileDraft compiles the proposed text of one text together with the two
// texts in force, and returns its canonical form. The errors name the text,
// the line and the column. Caller holds s.mu.
func (s *Server) compileDraft(name, text string) (*draft, []policyCheckError) {
	if !policy.ValidText(name) {
		return nil, []policyCheckError{{Text: name, Code: "bad_text_name", Message: "the text name must be people, targets or rules"}}
	}
	m, errs := policy.CompileProposal(s.ps.texts, s.ps.texts.With(name, text), name, modelOptions(s.cfg, s.enrolledAgentsLocked()))
	if len(errs) > 0 {
		return nil, textCheckErrors(errs)
	}
	d := &draft{textName: name, model: m}
	switch name {
	case policy.TextPeople:
		d.canon = string(policy.FormatPeople(m.People))
	case policy.TextTargets:
		d.canon = string(policy.FormatTargets(m.Targets))
	default:
		d.canon = string(policy.FormatRules(m.Policy))
	}
	return d, nil
}

// compileDraftModel compiles a JSON model (the policy.Policy shape the rule
// editor sends) as a proposal for the Rules text. The model carries the
// teams, roles and governance too, but they belong to the People text: a
// model that changes them is refused, so no edit in the form is lost
// silently. Caller holds s.mu.
func (s *Server) compileDraftModel(model any) (*draft, []policyCheckError) {
	raw, err := json.Marshal(model)
	if err != nil {
		return nil, []policyCheckError{{Code: "bad_model", Message: err.Error()}}
	}
	var p policy.Policy
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, []policyCheckError{{Code: "bad_model", Message: err.Error()}}
	}
	if !sameJSON(p.Groups, s.ps.model.Groups) || !sameJSON(p.Roles, s.ps.model.Roles) || !sameApprovalSettings(p.Settings, s.ps.model.Settings) {
		return nil, []policyCheckError{{Text: policy.TextRules, Code: "people_in_rules", Message: "the model changes teams, roles or governance: they are in the People text, not in the Rules text"}}
	}
	text, errs := policy.FormatRulesModel(&p)
	if len(errs) > 0 {
		return nil, checkErrors(errs)
	}
	return s.compileDraft(policy.TextRules, string(text))
}

// sameApprovalSettings reports whether two settings blocks agree on the
// part that belongs to the People text: who approves, how many approvals and
// the two-person rule.
func sameApprovalSettings(a, b *policy.Settings) bool {
	norm := func(s *policy.Settings) any {
		if s == nil {
			return nil
		}
		return []any{s.PolicyApprovers, s.PolicyApprovals, s.TwoPerson}
	}
	return sameJSON(norm(a), norm(b))
}

// draftChecks are the checks that need the state of the server and not only
// the compiled texts: the roles checks
// and the rule that a People text needs an owner first. Caller holds s.mu.
func (s *Server) draftChecks(proposedBy string, d *draft) (errs []policyCheckError, forbidden string) {
	p := d.model.Policy
	if errs = s.checkRoles(d); len(errs) > 0 {
		return errs, ""
	}
	if d.textName == policy.TextPeople && !s.currentPolicy().HasRoles() && !s.bootstrapDiffOnly(d.model) {
		return []policyCheckError{{
			Text: policy.TextPeople, Code: "owner_first",
			Message: "the People text has no owner yet: a change to it needs an owner. Use \"Finish setup\" to make the first owner",
		}}, ""
	}
	// Row 10: only an owner of the model in force may propose who is owner
	// or admin.
	if touchesRoles(s.currentPolicy(), p) && !s.mayProposeRoles(proposedBy, d.model) {
		return nil, "not_an_owner"
	}
	return nil, ""
}

// createProposal validates the proposed text against the other two texts in
// force (400 with the error list if it fails), canonicalizes it and stores
// the proposal with its SHA-256 digest as the challenge. Caller holds s.mu.
func (s *Server) createProposal(proposedBy string, b proposalBody) (*policyProposalRecord, error) {
	name := b.TextName
	if name == "" {
		name = policy.TextRules
	}
	if !policy.ValidText(name) {
		return nil, proposalValidationErrors{[]policyCheckError{{Text: name, Code: "bad_text_name", Message: "the text name must be people, targets or rules"}}}
	}
	if !s.mayProposeText(name, proposedBy) {
		return nil, proposalForbiddenError{code: "not_a_policy_approver"}
	}

	var d *draft
	var errs []policyCheckError
	switch {
	case b.Model != nil && name == policy.TextRules:
		d, errs = s.compileDraftModel(b.Model)
	case b.Model != nil:
		return nil, fmt.Errorf("model is only for the rules text")
	default:
		// An empty Rules text is a valid text: a policy with no rule. An
		// empty People or Targets text is compiled too (it can be valid).
		d, errs = s.compileDraft(name, b.Text)
	}
	if len(errs) > 0 {
		return nil, proposalValidationErrors{errs}
	}
	if errs, forbidden := s.draftChecks(proposedBy, d); len(errs) > 0 {
		return nil, proposalValidationErrors{errs}
	} else if forbidden != "" {
		return nil, proposalForbiddenError{code: forbidden}
	}

	if b.Summary == "" || len(b.Summary) > 200 {
		return nil, fmt.Errorf("summary is required and at most 200 characters")
	}
	if b.BaseVersion == nil || *b.BaseVersion != s.ps.version {
		return nil, fmt.Errorf("base_version is not current")
	}

	id := grant.NewID("pol_")

	ts := sha256.Sum256([]byte(d.canon))
	now := s.Now()
	p := PolicyProposal{
		Version:     policyVersion,
		ID:          id,
		TextName:    name,
		BaseVersion: s.ps.version,
		BaseSHA256:  s.ps.sha256Of(name),
		TextSHA256:  hex.EncodeToString(ts[:]),
		Text:        d.canon,
		ProposedBy:  proposedBy,
		Summary:     b.Summary,
		Created:     now.Unix(),
		Expires:     now.Add(policyProposalTTL).Unix(),
	}
	pb, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	dg := sha256.Sum256(pb)
	rec := &policyProposalRecord{
		Proposal: p,
		Bytes:    pb,
		Digest:   dg[:],
		Model:    d.model.Policy,
		Draft:    d.model,
	}
	s.pruneProposalsLocked()
	s.proposals[id] = rec
	return rec, nil
}

// mayProposeText reports whether the person may propose a change to the text:
// a member of a team that approves it, or, for the People text, an owner (only
// an owner may propose a change of the roles, and the quorum of the approver
// teams still applies to the apply). Caller holds s.mu.
func (s *Server) mayProposeText(name, person string) bool {
	return s.textApprover(name, person) || (name == policy.TextPeople && s.isOwner(person))
}

// proposalVoidMessage is the sentence a person reads when a proposal was
// checked against an older model than the one in force.
func (s *Server) proposalVoidMessage(rec *policyProposalRecord) string {
	return fmt.Sprintf("This proposal was checked against model v%d. The model is now v%d. Propose the change again.", rec.Proposal.BaseVersion, s.ps.version)
}

// errProposalVoid is the error of an apply of a proposal that was checked
// against another model version than the one in force.
var errProposalVoid = errors.New("proposal void: the model version changed")

// applyProposal writes the proposal text as the new model version: the
// version copies of the three texts in their history dirs, the text file,
// the history entry, then memory (version bump, live connectors for the
// Targets text, cancelled requests, revoked standings and charters, audited
// policy_applied) and the state file, in that order, so that a crash at any
// point leaves files loadPolicy can reconcile. Caller holds s.mu.
func (s *Server) applyProposal(rec *policyProposalRecord, approvers []string) error {
	name := rec.textName()
	text := rec.Proposal.Text

	// A history write that failed with the policy file not restored left the
	// files of the policy store out of step with memory: nothing more is
	// applied until a restart has reconciled them (loadPolicy).
	if s.applyBlocked != "" {
		return fmt.Errorf("policy store inconsistent: %s", s.applyBlocked)
	}
	// The proposal was checked against one model version. Any other apply
	// since then makes it void: the texts it was checked against changed.
	if rec.Proposal.BaseVersion != s.ps.version {
		return fmt.Errorf("%w: checked against v%d, now v%d", errProposalVoid, rec.Proposal.BaseVersion, s.ps.version)
	}

	// The owner baseline: whether this proposal moves the
	// baseline is decided before the model in force changes, because the
	// question is whether an owner of the model in force signed it (and
	// whether it is the bootstrap proposal, which the owners start from).
	ownerSigned := s.hasOwnerApproval(rec) || s.isBootstrapProposal(rec)

	// 1. Validate up front; nothing has been written yet.
	newTexts := s.ps.texts.With(name, text)
	m, errs := policy.CompileProposal(s.ps.texts, newTexts, name, modelOptions(s.cfg, s.enrolledAgentsLocked()))
	if len(errs) > 0 {
		return fmt.Errorf("policy compile: %d error(s): %w", len(errs), errs[0])
	}
	p := m.Policy
	// The connectors of a Targets change are built before anything is
	// written: a cluster whose CA file does not parse stops the apply here.
	var swap *targetsSwap
	if name == policy.TextTargets {
		var err error
		if swap, err = s.prepareTargetsLocked(m.Targets); err != nil {
			return fmt.Errorf("targets: %w", err)
		}
	}

	// Every write of the apply is fenced: when another instance took the
	// state directory, this process stops before it writes (checkFence).
	s.checkFence()

	// 2. Write the version copy of every text (a stray NNNNNN.aja without a
	// history entry is harmless: the next apply overwrites it).
	newVersion := s.ps.version + 1
	if err := applyStep("version_file", func() error {
		for _, n := range modelTextNames {
			if err := writeBytesAtomic(policyVersionFilePath(s.cfg.ModelHistoryDir(n), newVersion), []byte(newTexts.Get(n))); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}

	// 3. Write the text file; memory is still unchanged. The order of the
	// text file and history.json is what a crash leaves behind: a
	// crash from here to the history write leaves the texts equal to the
	// version files of N+1 with history ending at N, which loadPolicy
	// recovers as version N+1. The other order would report version N+1
	// while enforcing the text of N.
	writeText := func(t string) error { s.checkFence(); return writeBytesAtomic(s.cfg.ModelFile(name), []byte(t)) }
	if err := applyStep("policy_file", func() error { return writeText(text) }); err != nil {
		return err
	}

	// 4. Write the new history file; on error restore the old text file and
	// return (memory is still unchanged).
	entry := policyHistoryEntry{
		Version:    newVersion,
		AppliedAt:  s.Now().Unix(),
		AppliedBy:  approvers,
		ProposalID: rec.Proposal.ID,
		Summary:    rec.Proposal.Summary,
		Text:       name,
		Model:      p,

		OwnerSigned: ownerSigned,
	}
	newHistory := append(append([]policyHistoryEntry(nil), s.ps.history...), entry)
	if err := applyStep("history", func() error { return s.writePolicyHistory(newHistory) }); err != nil {
		if rerr := applyStep("policy_file_restore", func() error { return writeText(s.ps.texts.Get(name)) }); rerr != nil {
			// The text file holds the new text and history.json the old
			// version: the next start recovers it as version N+1, but
			// until then this server enforces the text of N. It applies
			// nothing else meanwhile, so memory, files and the answers to
			// the callers do not drift further apart.
			s.applyBlocked = "history write failed and the text file could not be restored; restart the server"
			s.logger().Error("policy apply: history write failed and the text file could not be restored; policy applies are refused until the server restarts", "err", err, "restore_err", rerr, "policy_version", s.ps.version)
		}
		return err
	}

	// 5. Only now mutate memory.
	oldModel := s.currentModel()
	holdersBefore := s.authoritySnapshotLocked()
	s.ps.version = newVersion
	s.ps.install(newTexts, m)
	if swap != nil {
		s.commitTargetsLocked(swap)
	}
	s.modelGen++
	s.ps.appliedAt = entry.AppliedAt
	s.ps.appliedBy = approvers
	s.ps.history = newHistory
	s.endProposal(rec, proposalApplied)
	delete(s.proposals, rec.Proposal.ID)
	// Every other open proposal was made against the version that has just
	// been replaced.
	for _, other := range s.proposals {
		if s.proposalStateNow(other) == proposalPending {
			s.endProposal(other, proposalSuperseded)
		}
	}

	// Only what the change affects ends (design 3): each waiting request,
	// standing approval and charter is evaluated again under the new model
	// and kept when the result is identical, else cancelled or revoked with
	// the reason policy_changed and what differed.
	s.reconcileAfterApply(reevalModels{old: oldModel, new: m}, rec.Proposal.ID)

	// A person who held a role or a team and holds none now is signed out
	// everywhere.
	s.endSessionsOfDemotedLocked(holdersBefore)

	// The owner baseline: the model an owner signed is the
	// checkpoint every later proposal is compared with, so a weakening
	// cannot be split across proposals. The signature of an owner counts
	// whether or not it was needed.
	if ownerSigned {
		s.ownerBaselineVersion = s.ps.version
	}

	applied := AuditEvent{
		Event:          "policy_applied",
		ID:             rec.Proposal.ID,
		Agent:          fmt.Sprintf("v%d", s.ps.version),
		CredentialName: strPtr(strings.Join(approvers, ",") + " (" + name + ")"),
	}
	if ownerSigned {
		t := true
		applied.OwnerSigned = &t
	}
	_ = s.audit.Append(applied)

	// 6. The state file: the cancelled requests, the revoked standings and
	// charters (without this write a restart brought them back
	// from the state file) and the owner baseline version, which is part
	// of the state file, so the state is written after every apply, with
	// an owner's signature or without: a restart must not forget the
	// checkpoint. The policy is in force and audited whether or not this
	// write succeeds, so the apply is complete and reports success; a
	// failed write is logged and retried by the sweep. Until it succeeds a
	// restart finds the old charters, standings and requests in the state
	// file, which the version checks refuse (charterLive, the standing and
	// request policy_version comparisons).
	if err := applyStep("state", s.writeState); err != nil {
		s.stateDirty = true
		s.logger().Error("policy apply: the state file could not be written after the policy was applied; the sweep will retry", "policy_version", newVersion, "err", err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Live reload of the Targets text.

// targetsSwap is the connector tables built from a Targets text, ready to
// replace the ones in force. It is built before an apply writes anything and
// committed under s.mu after the apply wrote its files.
type targetsSwap struct {
	cfg         config.Config // the view of the config the tables were built from
	connectors  connectors
	k8sClusters map[string]*k8sCluster
}

// prepareTargetsLocked builds the connectors and the cluster table of a
// Targets text on a copy of the config, so nothing the server uses is touched
// when it fails. Caller holds s.mu.
func (s *Server) prepareTargetsLocked(t *policy.TargetsDoc) (*targetsSwap, error) {
	cp := *s.cfg
	v := s.tv()
	cp.Hosts, cp.Clusters, cp.AWS = v.Hosts, v.Clusters, v.AWS
	cp.Policy.MaxTTLSeconds, cp.Policy.K8sMaxTTLSeconds = v.MaxTTLSeconds, v.K8sMaxTTLSeconds
	if err := cp.ApplyTargets(t); err != nil {
		return nil, err
	}
	conns, err := buildConnectors(&cp)
	if err != nil {
		return nil, err
	}
	k8sClusters, err := buildK8sClusters(&cp)
	if err != nil {
		return nil, err
	}
	return &targetsSwap{cfg: cp, connectors: conns, k8sClusters: k8sClusters}, nil
}

// targetsView is what the server reads of the Targets text in force: the
// hosts, the clusters, the accounts and the TTL limits. A view is never
// changed after it is stored: a Targets apply stores a new one, so any reader
// (with or without s.mu) sees one whole view, and a request that is issued
// right now keeps the view it started with.
type targetsView struct {
	Hosts            config.HostConfigMap
	Clusters         config.ClusterConfigMap
	AWS              *awsconn.Settings
	MaxTTLSeconds    int
	K8sMaxTTLSeconds int
	// K8s is the cluster table, for the code that runs without s.mu (the
	// cleanup of the objects of a request).
	K8s map[string]*k8sCluster
}

// viewOf builds the view of a config that has the targets applied.
func viewOf(c *config.Config, k8s map[string]*k8sCluster) *targetsView {
	return &targetsView{Hosts: c.Hosts, Clusters: c.Clusters, AWS: c.AWS, MaxTTLSeconds: c.Policy.MaxTTLSeconds, K8sMaxTTLSeconds: c.Policy.K8sMaxTTLSeconds, K8s: k8s}
}

// tv returns the targets in force. It does not need s.mu.
func (s *Server) tv() *targetsView {
	if v := s.tvp.Load(); v != nil {
		return v
	}
	return viewOf(s.cfg, nil)
}

// clusterOf returns the cluster entry for the cleanup of a request: the entry
// it was made on, so a Targets apply that removed or redirected the cluster
// does not send the deletes to another place or lose them; else the cluster
// of the table in force. It does not need s.mu.
func (s *Server) clusterOf(rec *request) (*k8sCluster, bool) {
	if rec.k8sEntry != nil {
		return rec.k8sEntry, true
	}
	if v := s.tv(); v.K8s != nil {
		cl, ok := v.K8s[rec.k8sCluster]
		return cl, ok
	}
	cl, ok := s.k8sClusters[rec.k8sCluster]
	return cl, ok
}

// commitTargetsLocked puts the tables of a swap in force: the hosts, the
// clusters, the accounts and the limits of the config, the connectors and
// the cluster table. The tables are replaced as a whole and never changed in
// place, so a request that is issued right now keeps the table it started
// with. Caller holds s.mu.
func (s *Server) commitTargetsLocked(sw *targetsSwap) {
	s.tvp.Store(viewOf(&sw.cfg, sw.k8sClusters))
	s.connectors = sw.connectors
	s.k8sClusters = sw.k8sClusters
}
