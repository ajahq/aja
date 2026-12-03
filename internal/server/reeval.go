package server

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/policy"
)

// Narrow side effects of an apply (0.4 design 3).
//
// A policy apply used to cancel every waiting request, remove every standing
// approval and revoke every charter. Now each of them is evaluated again
// under the new model, and is kept only when the result is IDENTICAL to the
// one it was approved or requested under: the same decision, the same
// requirement set (rules, approvers resolved to the same people, number of
// approvals), the same max_ttl bound per rule, and the same target with the
// same ceiling. Anything that differs, and anything that cannot be compared,
// ends the item exactly as before (fail closed). Issued access is never
// touched.

// reevalModels are the two models an apply sits between.
type reevalModels struct {
	old, new *policy.Model
}

func (rm reevalModels) valid() bool {
	return rm.old != nil && rm.new != nil && rm.old.Policy != nil && rm.new.Policy != nil
}

// ruleByName finds a rule of a policy.
func ruleByName(p *policy.Policy, name string) (policy.Rule, bool) {
	for _, r := range p.Rules {
		if r.Name == name {
			return r, true
		}
	}
	return policy.Rule{}, false
}

// approverPeople is the sorted set of people (and "agent:<name>") the
// approver entries of a rule stand for under a policy. ok is false when an
// entry cannot be resolved.
func approverPeople(p *policy.Policy, entries []string) (string, bool) {
	set, ok := policy.ApproverSet(p, entries)
	if !ok {
		return "", false
	}
	out := make([]string, 0, len(set))
	for m := range set {
		out = append(out, m)
	}
	sort.Strings(out)
	return strings.Join(out, ","), true
}

// requirementsOf builds the requirements the old policy gives the named
// rules (what a standing approval or request was approved under).
func requirementsOf(p *policy.Policy, names []string) ([]policy.Requirement, string) {
	if len(names) == 0 {
		return nil, "no rules recorded"
	}
	out := make([]policy.Requirement, 0, len(names))
	for _, n := range names {
		r, ok := ruleByName(p, n)
		if !ok {
			return nil, "rule " + n + " not in the old model"
		}
		out = append(out, policy.Requirement{Rule: r.Name, Approvers: append([]string(nil), r.Approvers...), Approvals: r.Approvals})
	}
	return out, ""
}

// sameRequirementSets compares the requirements of the old model with the
// result of the new one, rule by rule. It returns "" when they are identical.
//
// With shrinkOK (a waiting request) the people who may approve a rule can
// become fewer while the rule keeps the same approver entries: the request
// stays, and the approvals of people who left are dropped by the caller. The
// people can never become more or other, and a rule that lists other entries
// is a different requirement.
func (rm reevalModels) sameRequirementSets(oldReqs, newReqs []policy.Requirement, shrinkOK bool) string {
	if len(oldReqs) != len(newReqs) {
		return fmt.Sprintf("requirement set changed (%d rules, now %d)", len(oldReqs), len(newReqs))
	}
	for i := range oldReqs {
		o, n := oldReqs[i], newReqs[i]
		if o.Rule != n.Rule {
			return "requirement rule changed (" + o.Rule + " -> " + n.Rule + ")"
		}
		if o.Approvals != n.Approvals {
			return "approvals count of rule " + o.Rule + " changed"
		}
		op, ok1 := approverPeople(rm.old.Policy, o.Approvers)
		np, ok2 := approverPeople(rm.new.Policy, n.Approvers)
		if !ok1 || !ok2 {
			return "approvers of rule " + o.Rule + " cannot be compared"
		}
		// Other entries are another requirement, even when they resolve to
		// the same people.
		if !reflect.DeepEqual(normStrings(o.Approvers), normStrings(n.Approvers)) {
			return "approver entries of rule " + o.Rule + " changed"
		}
		if shrinkOK {
			if !subsetOfPeople(np, op) {
				return "approvers of rule " + o.Rule + " changed"
			}
		} else if op != np {
			return "approvers of rule " + o.Rule + " changed"
		}
		or, ok1 := ruleByName(rm.old.Policy, o.Rule)
		nr, ok2 := ruleByName(rm.new.Policy, n.Rule)
		if !ok1 || !ok2 {
			return "rule " + o.Rule + " cannot be compared"
		}
		if or.MaxTTLSeconds != nr.MaxTTLSeconds {
			return "max_ttl of rule " + o.Rule + " changed"
		}
	}
	return ""
}

func normStrings(in []string) []string { return append([]string{}, in...) }

// subsetOfPeople reports whether every person of the sorted, comma-joined
// set a is in the set b.
func subsetOfPeople(a, b string) bool {
	in := map[string]bool{}
	for _, p := range strings.Split(b, ",") {
		in[p] = true
	}
	for _, p := range strings.Split(a, ",") {
		if p != "" && !in[p] {
			return false
		}
	}
	return true
}

// targetDiff reports how the target of an item differs between the models
// ("" when it is the same target with the same ceiling). kind is "ssh",
// "k8s" or "aws".
func (rm reevalModels) targetDiff(kind, name string) string {
	ot, nt := rm.old.Targets, rm.new.Targets
	if ot == nil || nt == nil {
		return "targets cannot be compared"
	}
	switch kind {
	case "ssh":
		if ot.Limits.SSHMaxTTL != nt.Limits.SSHMaxTTL {
			return "ssh_max_ttl limit changed"
		}
		for _, h := range ot.Hosts {
			if h.Name != name {
				continue
			}
			for _, n := range nt.Hosts {
				if n.Name == name {
					if reflect.DeepEqual(h, n) {
						return ""
					}
					return "target " + name + " changed"
				}
			}
			return "target " + name + " removed"
		}
	case "k8s":
		if ot.Limits.K8sMaxTTL != nt.Limits.K8sMaxTTL {
			return "k8s_max_ttl limit changed"
		}
		for _, c := range ot.Clusters {
			if c.Name != name {
				continue
			}
			for _, n := range nt.Clusters {
				if n.Name == name {
					if reflect.DeepEqual(c, n) {
						return ""
					}
					return "target " + name + " changed"
				}
			}
			return "target " + name + " removed"
		}
	case "aws":
		for _, a := range ot.Accounts {
			if a.Name != name {
				continue
			}
			for _, n := range nt.Accounts {
				if n.Name == name {
					if reflect.DeepEqual(a, n) {
						return ""
					}
					return "target " + name + " changed"
				}
			}
			return "target " + name + " removed"
		}
	}
	return "target " + name + " not in the old model"
}

// withoutReasons is the policy with every reason pattern removed. A standing
// approval does not know the reason of the request it came from (a later
// request brings its own), so it is evaluated without one.
func withoutReasons(p *policy.Policy) *policy.Policy {
	c := *p
	c.Rules = make([]policy.Rule, len(p.Rules))
	for i, r := range p.Rules {
		r.ReasonPattern, r.ReasonHint = "", ""
		c.Rules[i] = r
	}
	if p.Settings != nil {
		st := *p.Settings
		st.ReasonPattern, st.ReasonHint = "", ""
		c.Settings = &st
	}
	return &c
}

// reevalApproval evaluates req under the new model and compares the outcome
// with what the named rules required under the old one. It returns the new
// requirements (to be stored on a kept item) and "" when identical, else
// what differed.
func (rm reevalModels) reevalApproval(req policy.Request, names []string, ignoreReason, shrinkOK bool, kind, target string) ([]policy.Requirement, string) {
	if !rm.valid() {
		return nil, "model cannot be compared"
	}
	oldReqs, why := requirementsOf(rm.old.Policy, names)
	if why != "" {
		return nil, why
	}
	if d := rm.settingsDiff(); d != "" {
		return nil, d
	}
	if d := rm.targetDiff(kind, target); d != "" {
		return nil, d
	}
	for _, n := range names {
		if d := rm.ruleScopeDiff(n); d != "" {
			return nil, d
		}
		// A standing approval is evaluated without a reason, so a change
		// of the reason pattern is compared here.
		if ignoreReason {
			if d := rm.ruleReasonDiff(n); d != "" {
				return nil, d
			}
		}
	}
	p := rm.new.Policy
	if ignoreReason {
		p = withoutReasons(p)
	}
	res, err := policy.Evaluate(p, req)
	if err != nil {
		return nil, "no longer allowed (" + err.Error() + ")"
	}
	if res.Decision != "approve" {
		return nil, "decision is now " + res.Decision
	}
	if why := rm.sameRequirementSets(oldReqs, res.Requirements, shrinkOK); why != "" {
		return nil, why
	}
	return res.Requirements, ""
}

// charterRuleDiff reports whether a rule is the same in both models for
// everything that decides what it covers and who approves it (the text
// description and the notify flag do not).
func (rm reevalModels) charterRuleDiff(name string) string {
	or, ok1 := ruleByName(rm.old.Policy, name)
	nr, ok2 := ruleByName(rm.new.Policy, name)
	if !ok1 || !ok2 {
		return "rule " + name + " removed"
	}
	a, b := or, nr
	a.Description, b.Description = "", ""
	a.Notify, b.Notify = nil, nil
	if !reflect.DeepEqual(a, b) {
		return "rule " + name + " changed"
	}
	op, ok1 := approverPeople(rm.old.Policy, or.Approvers)
	np, ok2 := approverPeople(rm.new.Policy, nr.Approvers)
	if !ok1 || !ok2 || op != np {
		return "approvers of rule " + name + " changed"
	}
	if d := rm.ruleReasonDiff(name); d != "" {
		return d
	}
	return rm.ruleScopeDiff(name)
}

// ruleReasonDiff reports a change of the effective reason pattern or hint of
// a rule (its own, else the settings default).
func (rm reevalModels) ruleReasonDiff(name string) string {
	or, ok1 := ruleByName(rm.old.Policy, name)
	nr, ok2 := ruleByName(rm.new.Policy, name)
	if !ok1 || !ok2 {
		return "rule " + name + " removed"
	}
	opat, ohint := policy.EffectiveReason(rm.old.Policy, or)
	npat, nhint := policy.EffectiveReason(rm.new.Policy, nr)
	if opat != npat || ohint != nhint {
		return "reason pattern of rule " + name + " changed"
	}
	return ""
}

// settingsDiff reports a change of the settings that shape what an item
// was approved under: the approval window and the two-person rule.
func (rm reevalModels) settingsDiff() string {
	var ow, nw string
	if s := rm.old.Policy.Settings; s != nil {
		ow = s.ApprovalWindow
	}
	if s := rm.new.Policy.Settings; s != nil {
		nw = s.ApprovalWindow
	}
	if ow != nw {
		return "approval_window changed"
	}
	if rm.old.Policy.TwoPerson() != rm.new.Policy.TwoPerson() {
		return "two_person changed"
	}
	return ""
}

// reachedTargets is the sorted list of target names a rule can reach in a
// model, and their kind.
func reachedTargets(m *policy.Model, r policy.Rule) (kind string, names []string) {
	if m.Targets == nil {
		return "", nil
	}
	switch {
	case r.SSH != nil:
		kind = "ssh"
		for _, h := range m.Targets.Hosts {
			for _, g := range r.SSH.Hosts {
				if policy.MatchName(g, h.Name) {
					names = append(names, h.Name)
					break
				}
			}
		}
	case r.K8s != nil:
		kind = "k8s"
		for _, c := range m.Targets.Clusters {
			if c.Name == r.K8s.Cluster || policy.MatchName(r.K8s.Cluster, c.Name) {
				names = append(names, c.Name)
			}
		}
	case r.AWS != nil:
		kind = "aws"
		for _, a := range m.Targets.Accounts {
			if a.Name == r.AWS.Account {
				names = append(names, a.Name)
			}
		}
	}
	sort.Strings(names)
	return kind, names
}

// ruleScopeDiff compares the set of targets a rule reaches before and after
// (old AND new), and each of them. A host that joins a glob is a change as
// much as one that leaves it. The connector TTL limits are compared always.
func (rm reevalModels) ruleScopeDiff(name string) string {
	or, ok1 := ruleByName(rm.old.Policy, name)
	nr, ok2 := ruleByName(rm.new.Policy, name)
	if !ok1 || !ok2 || rm.old.Targets == nil || rm.new.Targets == nil {
		return "rule " + name + " cannot be compared"
	}
	if rm.old.Targets.Limits != rm.new.Targets.Limits {
		return "connector TTL limits changed"
	}
	ok, on := reachedTargets(rm.old, or)
	nk, nn := reachedTargets(rm.new, nr)
	if ok != nk || !reflect.DeepEqual(on, nn) {
		return "targets reached by rule " + name + " changed"
	}
	for _, n := range on {
		if d := rm.targetDiff(ok, n); d != "" {
			return d
		}
	}
	return ""
}

// charterDiff compares the rules of a charter. "" means identical.
func (rm reevalModels) charterDiff(rules []string) string {
	if !rm.valid() || rm.old.Targets == nil || rm.new.Targets == nil {
		return "model cannot be compared"
	}
	if len(rules) == 0 {
		return "charter has no rules"
	}
	if d := rm.settingsDiff(); d != "" {
		return d
	}
	for _, name := range rules {
		if d := rm.charterRuleDiff(name); d != "" {
			return d
		}
	}
	return ""
}

// standingPolicyRequest rebuilds the policy request a standing approval
// stands for. ok is false when its scope cannot be read.
func (s *Server) standingPolicyRequest(st *standingApproval) (req policy.Request, kind, target string, ok bool) {
	req = policy.Request{Agent: st.Agent, Labels: s.agentLabelsLocked(st.Agent), TTLSeconds: st.MaxTTLSeconds}
	switch st.Kind {
	case "ssh":
		var raw struct {
			Host    string `json:"host"`
			Login   string `json:"login"`
			Command string `json:"command"`
		}
		if err := json.Unmarshal(st.Scope, &raw); err != nil || raw.Host == "" {
			return req, "", "", false
		}
		req.Kind, req.Host, req.Login, req.Command, req.HasCommand = "ssh", raw.Host, raw.Login, raw.Command, raw.Command != ""
		return req, "ssh", raw.Host, true
	case "k8s":
		var raw struct {
			Cluster   string          `json:"cluster"`
			Namespace string          `json:"namespace"`
			Rules     []grant.K8sRule `json:"rules"`
		}
		if err := json.Unmarshal(st.Scope, &raw); err != nil || raw.Cluster == "" {
			return req, "", "", false
		}
		req.Kind, req.Cluster, req.Namespace = "k8s", raw.Cluster, raw.Namespace
		req.Rules = k8sPolicyRules(raw.Rules)
		return req, "k8s", raw.Cluster, true
	}
	return req, "", "", false
}

// k8sPolicyRules turns grant rules into the rules of a policy request.
func k8sPolicyRules(in []grant.K8sRule) []policy.K8sRule {
	var out []policy.K8sRule
	for _, rr := range in {
		res := rr.Resource
		if rr.APIGroup != "" {
			res = rr.Resource + "." + rr.APIGroup
		}
		out = append(out, policy.K8sRule{Resource: res, Verbs: rr.Verbs, Names: rr.Names})
	}
	return out
}

// requestKindTarget names the kind and the target of a request.
func requestKindTarget(rec *request) (kind, target string) {
	switch {
	case rec.awsGrant != nil:
		return "aws", rec.awsGrant.Account
	case rec.k8sGrant != nil:
		return "k8s", rec.k8sGrant.Cluster
	}
	return "ssh", rec.grant.Host
}

// requestDiff compares a waiting request under the two models. It returns
// the requirements to store and "" when the request is unchanged.
func (s *Server) requestDiff(rm reevalModels, rec *request) ([]policy.Requirement, string) {
	if rec.legacy() || len(rec.requirements) == 0 {
		return nil, "request cannot be compared"
	}
	if !sameLabels(rec.labels, s.agentLabelsLocked(rec.agentName)) {
		return nil, "agent labels changed"
	}
	if rec.awsGrant == nil && rec.k8sGrant == nil && rec.grantJSON == nil {
		return nil, "request cannot be compared"
	}
	names := make([]string, 0, len(rec.requirements))
	for _, q := range rec.requirements {
		names = append(names, q.Rule)
	}
	// What the request stored must be what the old model gives its rules,
	// or the stored requirements are not the ones it was evaluated under.
	oldReqs, why := requirementsOf(rm.old.Policy, names)
	if why != "" {
		return nil, why
	}
	if !reflect.DeepEqual(normReqs(oldReqs), normReqs(rec.requirements)) {
		return nil, "stored requirements differ from the old model"
	}
	req := s.charterEvalRequestBase(rec, rec.agentName)
	req.Labels = rec.labels
	if rec.awsGrant != nil {
		req.Reason = rec.awsGrant.Reason
	}
	kind, target := requestKindTarget(rec)
	return rm.reevalApproval(req, names, false, true, kind, target)
}

func normReqs(in []policy.Requirement) []policy.Requirement {
	out := make([]policy.Requirement, len(in))
	for i, q := range in {
		q.Approvers = append([]string{}, q.Approvers...)
		out[i] = q
	}
	return out
}

// reconcileAfterApply decides, for every waiting request, standing approval
// and charter, whether it survives the apply of a new model. Caller holds
// s.mu, after the new model is installed and the version moved.
func (s *Server) reconcileAfterApply(rm reevalModels, proposalID string) {
	keptCharters, keptStandings, keptRequests, dropped := 0, 0, 0, 0
	type keptItem struct{ kind, id string }
	var kept []keptItem

	// Charters first: a revoked charter ends its workers' requests, and the
	// approvals a kept request holds through a charter need the verdict.
	// Every loop runs in sorted id order, so the audit order is the same
	// on every run.
	for _, id := range sortedKeys(s.charters) {
		ch := s.charters[id]
		if ch.State != charterPending && ch.State != charterActive {
			continue
		}
		why := rm.charterDiff(ch.Rules)
		if why == "" && !s.charterSupervisorCurrentLocked(ch) {
			why = "supervisor changed"
		}
		if why != "" {
			s.revokeCharterLocked(ch, why)
			continue
		}
		ch.PolicyVersion = s.ps.version
		keptCharters++
		kept = append(kept, keptItem{"charter", ch.ID})
	}

	for _, id := range sortedKeys(s.standings) {
		st := s.standings[id]
		if st.revoked {
			continue
		}
		req, kind, target, ok := s.standingPolicyRequest(st)
		why := "scope cannot be read"
		if ok {
			_, why = rm.reevalApproval(req, st.Rules, true, false, kind, target)
		}
		if why == "" {
			// The rule names are the same (checked above); only the
			// version moves.
			st.PolicyVersion = s.ps.version
			keptStandings++
			kept = append(kept, keptItem{"standing", st.ID})
			continue
		}
		st.revoked = true
		delete(s.standings, id)
		ev := s.standingAuditEvent("standing_revoked", st)
		ev.Error = strPtr("policy_changed: " + why)
		_ = s.audit.Append(ev)
	}

	for _, id := range sortedKeys(s.requests) {
		rec := s.requests[id]
		if s.effectiveState(rec) != statePending {
			continue
		}
		newReqs, why := s.requestDiff(rm, rec)
		if why != "" {
			s.cancelRequestAsLocked(rec, "policy_changed", "policy_changed: "+why)
			continue
		}
		// An operator-mode grant carries its quorum in the signed bytes. If
		// the new policy needs a different number, the signed number is
		// wrong (too low would be unenforced by the operator, too high
		// could never be met), so the request is cancelled: the agent
		// asks again and gets a grant with the new number.
		if rec.operatorMode && rec.k8sGrant != nil {
			if signed, ok := signedApprovalsRequired(rec.grantJSON); ok && signed != approvalsRequired(rm.new.Policy, newReqs) {
				s.cancelRequestAsLocked(rec, "policy_changed", "policy_changed: approvals required changed")
				continue
			}
		}
		// Keep the approvals of people who may still approve it.
		eligible := map[string]bool{}
		for _, q := range newReqs {
			set, _ := policy.ApproverSet(rm.new.Policy, q.Approvers)
			for m := range set {
				eligible[m] = true
			}
		}
		rec.policyVersion = s.ps.version
		rec.policyGen = s.modelGen
		rec.requirements = newReqs
		keep := func(a requestApproval) bool {
			if a.ViaCharter != "" {
				for _, q := range newReqs {
					if s.charterCoversRule(a.ViaCharter, q.Rule) {
						return true
					}
				}
				return false
			}
			return a.Person != "" && eligible[a.Person]
		}
		var droppedHere int
		rec.approvals, rec.assertions, droppedHere = dropApprovals(rec.approvals, rec.assertions, keep)
		dropped += droppedHere
		keptRequests++
		note := "request"
		if droppedHere > 0 {
			note += fmt.Sprintf(" approvals_dropped=%d", droppedHere)
		}
		kept = append(kept, keptItem{note, requestIDOf(rec)})
	}

	if len(kept) == 0 {
		return
	}
	// One event per kept item when there are few, so an auditor sees which
	// ones stayed; the summary event always follows.
	if len(kept) <= 20 {
		for _, k := range kept {
			_ = s.audit.Append(AuditEvent{Event: "kept_after_policy_change", ID: k.id, CredentialName: strPtr(fmt.Sprintf("v%d %s", s.ps.version, k.kind))})
		}
	}
	_ = s.audit.Append(AuditEvent{
		Event:          "kept_after_policy_change",
		ID:             proposalID,
		CredentialName: strPtr(fmt.Sprintf("v%d requests=%d standings=%d charters=%d approvals_dropped=%d", s.ps.version, keptRequests, keptStandings, keptCharters, dropped)),
	})
}

// sortedKeys returns the keys of a map in order.
func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// dropApprovals keeps the approvals keep accepts. The assertions of an
// operator-mode request are parallel to its approvals: a dropped approval
// takes its assertion with it. When they are not parallel the assertions are
// dropped as a whole (fail closed: the operator gets none of them).
func dropApprovals(approvals []requestApproval, assertions []stateAssertion, keep func(requestApproval) bool) ([]requestApproval, []stateAssertion, int) {
	lockstep := len(assertions) == len(approvals)
	outA := approvals[:0:0]
	outS := assertions[:0:0]
	dropped := 0
	for i, a := range approvals {
		if keep(a) {
			outA = append(outA, a)
			if lockstep {
				outS = append(outS, assertions[i])
			}
		} else {
			dropped++
		}
	}
	if dropped == 0 {
		return approvals, assertions, 0
	}
	if !lockstep {
		outS = nil
	}
	return outA, outS, dropped
}

// signedApprovalsRequired reads approvals_required from the signed bytes of
// an operator-mode grant. ok is false for a document without the field.
func signedApprovalsRequired(grantJSON []byte) (int, bool) {
	var d struct {
		N *int `json:"approvals_required"`
	}
	if err := json.Unmarshal(grantJSON, &d); err != nil || d.N == nil {
		return 0, false
	}
	return *d.N, true
}
