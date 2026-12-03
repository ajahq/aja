// Agent labels (0.3.13). A label is a short lowercase word an agent carries;
// a policy rule may cover "agents labelled x" with the agents entry
// "label:x". Where the labels of an agent come from:
//
//   - a config agent: agents.<name>.labels in config.json (change the config);
//   - an enrolled agent: the labels in its join request, which are part of
//     the enrollment document the owner signs, so approving the join approves
//     exactly that set; afterwards an owner changes them with a passkey over
//     a document that binds the enrollment id, the new set and a revision;
//   - 0.3.14 pools: a pool's labels are added at join. agentLabelsLocked is
//     the one place that says which labels an agent carries, and
//     enrolledAgent.LabelsSource says where the stored set came from.
//
// Labels are read at request time only: a request is evaluated with the
// labels the agent has then (and stores them), never with the labels it had
// earlier or its supervisor's.

package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/policy"
)

// Where an enrolled agent's stored labels came from.
const (
	labelSourceJoin  = "join"  // the join request the owner approved
	labelSourceOwner = "owner" // a later owner edit, signed with a passkey
)

// joinLabels validates the labels of a join request and returns them sorted.
func joinLabels(in []string) ([]string, error) {
	if err := config.ValidateLabels(in); err != nil {
		return nil, err
	}
	return config.NormalizeLabels(in), nil
}

// labelsOrEmpty returns a non-nil slice, so a document or a response shows [].
func labelsOrEmpty(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

// labelsPtr is the audit form of a label set: nil (omitted) when empty.
func labelsPtr(l []string) *[]string {
	if len(l) == 0 {
		return nil
	}
	c := append([]string(nil), l...)
	return &c
}

// labelsPtrAlways is labelsPtr that keeps an empty set (written as []).
func labelsPtrAlways(l []string) *[]string {
	c := append([]string{}, l...)
	return &c
}

// sameLabels reports whether two label sets are equal (both sorted).
func sameLabels(a, b []string) bool {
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

// labelsOfEnrollmentDoc reads the labels out of the enrollment document the
// owner signs (none for a document made before labels existed).
func labelsOfEnrollmentDoc(doc []byte) ([]string, bool) {
	var d struct {
		Labels []string `json:"labels"`
	}
	if err := json.Unmarshal(doc, &d); err != nil {
		return nil, false
	}
	// A malformed label never gets stored, whatever wrote the document.
	if err := config.ValidateLabels(d.Labels); err != nil {
		return nil, false
	}
	return config.NormalizeLabels(d.Labels), true
}

// agentLabelsLocked returns the labels the named agent carries now (sorted,
// a copy). A worker carries none: it does not inherit its supervisor's
// labels, so a rule that names a label never covers a worker; the worker's
// requests are narrowed by its supervisor's access instead. Caller holds
// s.mu.
func (s *Server) agentLabelsLocked(name string) []string {
	if isWorkerName(name) {
		return nil
	}
	if a, ok := s.cfg.Agents[name]; ok {
		return config.NormalizeLabels(a.Labels)
	}
	if ea, ok := s.enrolledAgents[name]; ok {
		return append([]string(nil), ea.Labels...)
	}
	return nil
}

// allAgentNamesLocked returns the names of the configured and enrolled
// agents, sorted. Caller holds s.mu.
func (s *Server) allAgentNamesLocked() []string {
	names := make([]string, 0, len(s.cfg.Agents)+len(s.enrolledAgents))
	for n := range s.cfg.Agents {
		names = append(names, n)
	}
	for n := range s.enrolledAgents {
		if _, dup := s.cfg.Agents[n]; !dup {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return names
}

// labelIndexLocked maps every label some agent carries to the agents that
// carry it (sorted). Caller holds s.mu.
func (s *Server) labelIndexLocked() map[string][]string {
	idx := map[string][]string{}
	for _, n := range s.allAgentNamesLocked() {
		for _, l := range s.agentLabelsLocked(n) {
			idx[l] = append(idx[l], n)
		}
	}
	return idx
}

// ---------------------------------------------------------------------------
// Changing the labels of an enrolled agent

// labelsDoc is the document an owner's passkey signs to change the labels of
// an enrolled agent. EnrollmentID binds it to this incarnation of the agent
// (a removed agent that enrols again under the same name has another id),
// Rev to the number of changes so far (a signature is good for one change
// only), Labels is the exact new set (sorted).
type labelsDoc struct {
	Action       string   `json:"action"`
	Name         string   `json:"name"`
	EnrollmentID string   `json:"enrollment_id"`
	Rev          int64    `json:"rev"`
	Labels       []string `json:"labels"`
}

func canonicalLabelsDoc(name, enrollmentID string, rev int64, labels []string) []byte {
	b, _ := json.Marshal(labelsDoc{
		Action: "set_agent_labels", Name: name, EnrollmentID: enrollmentID,
		Rev: rev, Labels: labelsOrEmpty(labels),
	})
	return b
}

// parseLabelsParam reads the labels of the document request: a comma list
// (empty means none).
func parseLabelsParam(v string) ([]string, error) {
	if v == "" {
		return nil, nil
	}
	return joinLabels(strings.Split(v, ","))
}

// labelsGateLocked checks what both the document and the change need: the
// agent exists and is an enrolled one (a config agent's labels change only
// in the config), and the person may change labels. Giving an agent a label
// can give it access, like approving its join, so it is an owner's action.
// It writes the refusal and returns nil when the check fails. Caller holds
// s.mu.
func (s *Server) labelsGateLocked(w http.ResponseWriter, person, name string) *enrolledAgent {
	source, exists := s.agentSourceLocked(name)
	if !exists {
		writeError(w, http.StatusNotFound, "not_found")
		return nil
	}
	if !s.enrollmentOwnerLocked(person) {
		writeError(w, http.StatusForbidden, "not_an_owner")
		return nil
	}
	if source == "config" {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":   "config_agent",
			"message": "The labels of this agent are set in the server config. Change them there.",
		})
		return nil
	}
	return s.enrolledAgents[name]
}

// handleLabelsDocument: GET /api/agents/labels-document?name=...&labels=a,b
// (session, owner). Serves the exact bytes whose hash the owner's passkey
// signs to set the agent's labels to that set.
func (s *Server) handleLabelsDocument(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	name := q.Get("name")
	if !agentNameRe.MatchString(name) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	labels, err := parseLabelsParam(q.Get("labels"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_labels")
		return
	}
	s.mu.Lock()
	ea := s.labelsGateLocked(w, person, name)
	if ea == nil {
		s.mu.Unlock()
		return
	}
	doc := canonicalLabelsDoc(name, ea.EnrollmentID, ea.LabelsRev, labels)
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(doc)
}

// labelsBody is the body of POST /api/agents/{name}/labels: the new set and
// the passkey assertion over the labels document.
type labelsBody struct {
	Labels            []string `json:"labels"`
	CredentialID      string   `json:"credential_id"`
	ClientDataJSON    string   `json:"client_data_json"`
	AuthenticatorData string   `json:"authenticator_data"`
	Signature         string   `json:"signature"`
}

// handleSetAgentLabels: POST /api/agents/{name}/labels (session, owner,
// passkey assertion over the labels document). Replaces the labels of an
// enrolled agent. The change acts like a policy change for this one agent
// (applyLabelChangeEffectsLocked) and is audited agent_labels_changed with
// the old and the new set.
func (s *Server) handleSetAgentLabels(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !agentNameRe.MatchString(name) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	var lb labelsBody
	if !readJSONBody(w, r, &lb) {
		return
	}
	labels, err := joinLabels(lb.Labels)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_labels")
		return
	}
	a := &stateAssertion{
		CredentialID:      lb.CredentialID,
		ClientDataJSON:    lb.ClientDataJSON,
		AuthenticatorData: lb.AuthenticatorData,
		Signature:         lb.Signature,
	}

	s.mu.Lock()
	if !s.sessionValidLocked(r, person) {
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	ea := s.labelsGateLocked(w, person, name)
	if ea == nil {
		s.mu.Unlock()
		return
	}
	if s.refusePausedLocked(w) {
		s.mu.Unlock()
		return
	}
	if sameLabels(labels, config.NormalizeLabels(ea.Labels)) {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "no_change")
		return
	}
	doc := canonicalLabelsDoc(name, ea.EnrollmentID, ea.LabelsRev, labels)
	decider, code := s.verifyPasskeyDocLocked(person, doc, a)
	if code != "" {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, code)
		return
	}
	prevLabels, prevRev, prevSource := ea.Labels, ea.LabelsRev, ea.LabelsSource
	ea.Labels, ea.LabelsRev, ea.LabelsSource = labels, prevRev+1, labelSourceOwner
	if err := s.writeState(); err != nil {
		ea.Labels, ea.LabelsRev, ea.LabelsSource = prevLabels, prevRev, prevSource
		s.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	cancelled := s.applyLabelChangeEffectsLocked(name, enrolledInst(ea))
	if err := s.writeState(); err != nil {
		s.fatalState("agent labels: side effects not stored", "agent", name, "err", err)
	}
	// Written under the lock, so it is ordered with the effects above.
	_ = s.audit.Append(AuditEvent{
		Event:     "agent_labels_changed",
		Agent:     name,
		AgentInst: enrolledInst(ea),
		Person:    strPtr(decider),
		Labels:    labelsPtrAlways(labels),
		LabelsOld: labelsPtrAlways(prevLabels),
		Cancelled: cancelled,
	})
	rev := ea.LabelsRev
	s.mu.Unlock()
	s.flushRevokeCleanup()
	writeJSON(w, http.StatusOK, map[string]any{
		"name": name, "labels": labelsOrEmpty(labels), "labels_rev": rev, "labels_source": labelSourceOwner,
	})
}

// applyLabelChangeEffectsLocked does for one agent what a new policy version
// does for everybody, because the rules that cover the agent just changed:
// its pending requests are cancelled (policy_changed), its standing approvals
// are revoked and the charters it leads are revoked (so are their workers),
// all with the policy_changed code. Access that was already issued is not
// touched: it runs until it expires, as after a policy change. It acts on the
// current incarnation of the agent (inst): requests, standing approvals and
// charters of an earlier incarnation that held the name are already dead and
// are left as they are. Caller holds s.mu and writes the state.
func (s *Server) applyLabelChangeEffectsLocked(name, inst string) (cancelled []string) {
	for _, rec := range s.requests {
		if rec.agentName == name && (rec.agentInst == "" || rec.agentInst == inst) && s.effectiveState(rec) == statePending {
			// One event per request, so the audit log and the webhooks show
			// it (a cancelled request used to vanish silently).
			s.cancelRequestLocked(rec, "policy_changed")
			cancelled = append(cancelled, requestIDOf(rec))
		}
	}
	sort.Strings(cancelled)
	s.revokeStandingsOfInstLocked(name, inst, "policy_changed")
	s.revokeChartersLocked(name, inst)
	return cancelled
}

// canSeeLabelsLocked reports whether the person may see which agents carry
// which labels: an admin or owner, or a policy approver (who must see who a
// label rule reaches). Everybody else gets the rule text without the "now"
// part, like the agent list. Caller holds s.mu.
func (s *Server) canSeeLabelsLocked(person string) bool {
	return s.isAdmin(person) || s.policyApprover(person)
}

// policySummaryLocked is policy.Summary where a rule that covers agents by
// label says who carries the label now: "agents labelled ci (now: 3 agents:
// a, b, c)". An approver reading a proposal sees who the rule covers at that
// moment. Caller holds s.mu.
func (s *Server) policySummaryLocked(m *policy.Policy, person string) []string {
	if m != nil && !s.mayListEveryoneLocked(person) {
		// The team sentences name the members: a reader who may not list
		// people does not get them.
		c := redactPolicyPeople(m)
		c.Groups = nil
		m = c
	}
	if !s.canSeeLabelsLocked(person) {
		return policy.Summary(m)
	}
	idx := s.labelIndexLocked()
	return policy.SummaryWithLabels(m, func(label string) []string { return idx[label] })
}

// starPoolNotesLocked says, for the rules of a proposed policy that are not
// deny rules and cover every agent ("*") and that the policy in force does not
// already have in that form, that pool agents fall under them, naming the
// pools that exist now. Nothing is said when no pool is open. Caller holds
// s.mu.
func (s *Server) starPoolNotesLocked(proposed []policy.Rule) []string {
	var pools []string
	for _, p := range s.pools {
		if p.Revoked {
			continue
		}
		n := len(s.poolAgentsLocked(p.Name))
		word := "agents"
		if n == 1 {
			word = "agent"
		}
		pools = append(pools, p.Name+" ("+strconv.Itoa(n)+" "+word+")")
	}
	if len(pools) == 0 {
		return nil
	}
	had := map[string]string{}
	for _, r := range s.currentPolicy().Rules {
		if ruleHasStar(r) {
			had[r.Name] = r.Decision
		}
	}
	var notes []string
	for _, r := range proposed {
		if !ruleHasStar(r) || r.Decision == "deny" {
			continue
		}
		if d, ok := had[r.Name]; ok && d == r.Decision {
			continue
		}
		d := r.Decision
		if d == "" {
			d = "approve"
		}
		notes = append(notes, `Rule "`+r.Name+`" ("`+d+`") has agents = * , which also covers pool agents: pools `+strings.Join(pools, ", ")+". Keys already exported for these pools keep admitting agents under it: replace the key of any pool whose key you did not export yourself.")
	}
	return notes
}

// agentLabelFactsLocked returns where the agent's labels came from
// ("config", "join", "owner", "" when it has none), the revision of the
// owner's changes and whether the person may change them now. Caller holds
// s.mu.
func (s *Server) agentLabelFactsLocked(name, person string) (source string, rev int64, canEdit bool) {
	if _, ok := s.cfg.Agents[name]; ok {
		return "config", 0, false
	}
	if ea, ok := s.enrolledAgents[name]; ok {
		return ea.LabelsSource, ea.LabelsRev, s.enrollmentOwnerLocked(person)
	}
	return "", 0, false
}

// labelRuleRef names a rule that covers agents by label: its name, its
// decision (approve, allow or deny) and its connector (ssh, k8s or aws).
type labelRuleRef struct {
	Name      string `json:"name"`
	Decision  string `json:"decision"`
	Connector string `json:"connector"`
	// Star is true for a rule that covers the agents because its agents list
	// has "*" (every agent, pool agents included), not because of a label.
	Star bool `json:"star,omitempty"`
}

// rulesCoveringLabelsLocked lists the rules of the policy in force whose
// agents list names any of the labels, in file order. The Waiting-to-join
// card and the Inbox row show them, because approving a join with a label
// puts the agent under these rules at once: under an allow rule it gets
// access without approval. Caller holds s.mu.
func (s *Server) rulesCoveringLabelsLocked(labels []string) []labelRuleRef {
	return s.coveringRulesLocked(labels, false)
}

// ruleHasStar reports whether a rule's agents list has "*".
func ruleHasStar(r policy.Rule) bool { return len(r.Agents) == 0 || slices.Contains(r.Agents, "*") }

// rulesCoveringPoolLocked lists the rules the agents of a pool that gives the
// labels fall under: the rules that name a label, and every rule whose agents
// list has "*" (it covers every agent, pool agents included), in file order.
// Caller holds s.mu.
func (s *Server) rulesCoveringPoolLocked(labels []string) []labelRuleRef {
	return s.coveringRulesLocked(labels, true)
}

// policyGrantsToStarLocked reports whether the policy in force has a rule that
// is not a deny rule and covers every agent ("*"). Pool agents fall under it
// whatever labels their pool gives. Caller holds s.mu.
func (s *Server) policyGrantsToStarLocked() bool {
	for _, r := range s.currentPolicy().Rules {
		if ruleHasStar(r) && r.Decision != "deny" {
			return true
		}
	}
	return false
}

func (s *Server) coveringRulesLocked(labels []string, withStar bool) []labelRuleRef {
	out := []labelRuleRef{}
	for _, r := range s.currentPolicy().Rules {
		hit := false
		for _, l := range policy.RuleLabels(r) {
			if slices.Contains(labels, l) {
				hit = true
			}
		}
		star := withStar && ruleHasStar(r)
		if !hit && !star {
			continue
		}
		conn := ""
		switch {
		case r.SSH != nil:
			conn = "ssh"
		case r.K8s != nil:
			conn = "k8s"
		case r.AWS != nil:
			conn = "aws"
		}
		d := r.Decision
		if d == "" {
			d = "approve"
		}
		out = append(out, labelRuleRef{Name: r.Name, Decision: d, Connector: conn, Star: star})
	}
	return out
}

// revokeStandingsOfInstLocked is revokeStandingsLocked for one incarnation of
// one agent: a standing approval bound to another incarnation is not touched
// (it cannot match anyway). An approval from before incarnations (empty
// agent_inst) counts as the current one. Caller holds s.mu.
func (s *Server) revokeStandingsOfInstLocked(agent, inst, code string) {
	for id, st := range s.standings {
		if st.revoked || st.Agent != agent || (st.AgentInst != "" && st.AgentInst != inst) {
			continue
		}
		st.revoked = true
		delete(s.standings, id)
		ev := s.standingAuditEvent("standing_revoked", st)
		ev.Error = strPtr(code)
		_ = s.audit.Append(ev)
	}
}
