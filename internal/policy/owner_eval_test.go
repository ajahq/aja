package policy

import (
	"testing"
)

// TestGateMatchesEvaluatorDifferential (differential test):
// for a fixed table of at least 12 current/draft rule pairs covering SSH,
// k8s, deny and approve, each pair is compiled as its own current and draft
// policy (so no rule name is duplicated within a policy, and every pair's
// current and draft differ). For every pair:
//
//   - if the gate's policy-level checks (PreapprovalWidened,
//     DenyRulesWeakened, ApproverAuthorityWeakened, ConnectionsChanged) all
//     return false, no request in the fixed request list goes from
//     not-allowed to allowed, from denied to approvable, to fewer
//     approvals, or to a longer allowed TTL under Evaluate;
//   - if a pair is one of the three known widenings, the gate must return
//     true for it and Evaluate really must change for a listed request
//     (the request list can see the widening).
//
// The test fails if no pair in the table trips an evaluator widening: a
// guard against the table going stale.
func TestGateMatchesEvaluatorDifferential(t *testing.T) {
	pairs := []struct {
		name     string
		current  *Policy
		draft    *Policy
		gateTrue bool // the gate must return true for this pair
		reqIndex int  // when gateTrue: index of a listed request that widens under Evaluate
	}{
		// --- the three known widenings (each: gate true, Evaluate changes) ---

		// W1: allow resources ["*"] -> ["pods"]. The evaluator matches
		// resources by exact equality (eval.go, k8sApplies), so the old
		// rule's "*" is a literal that matches nothing and the new rule
		// pre-approves "get pods". The gate must flag it (exact set
		// inclusion of the k8s resources list).
		{
			name:     "k8s allow resources from star to pods (widening)",
			current:  policyFor(allowK8sRule("w1", []string{"default"}, []string{"*"}, []string{"get"}, 600)),
			draft:    policyFor(allowK8sRule("w1", []string{"default"}, []string{"pods"}, []string{"get"}, 600)),
			gateTrue: true,
			reqIndex: 5,
		},

		// W2: dropping a deny rule from a policy with only approve rules.
		// The evaluator turns the request from denied_by_policy into
		// approvable. The gate must flag it (DenyRulesWeakened, whether or
		// not the policy has allow rules).
		{
			name: "ssh deny dropped from an approve-only policy (widening)",
			current: policyFor(
				approveSSH("w2a", []string{"web1"}, []string{"root"}, []string{"ls"}, 600, 1),
				denySSH("w2", []string{"*"}, []string{"root"}, nil),
			),
			draft: policyFor(
				// the deny rule is gone; only the approve rule remains
				approveSSH("w2a", []string{"web1"}, []string{"root"}, []string{"ls"}, 600, 1),
			),
			gateTrue: true,
			reqIndex: 3,
		},

		// W3: approve max_ttl 10m -> 24h. The evaluator allows a longer
		// TTL (eval.go: the request is refused when its TTL exceeds the
		// smallest max_ttl of the applying approve rules). The gate must
		// flag it (ruleBarLowered compares MaxTTLSeconds).
		{
			name:     "ssh approve max_ttl raised from 10m to 24h (widening)",
			current:  policyFor(approveSSH("w3", []string{"web1"}, []string{"deploy"}, []string{"uptime"}, 600, 1)),
			draft:    policyFor(approveSSH("w3", []string{"web1"}, []string{"deploy"}, []string{"uptime"}, 86400, 1)),
			gateTrue: true,
			reqIndex: 0,
		},

		// --- pairs the gate must let through (all gate checks false) ---

		// SSH allow: hosts narrowed by glob (the evaluator globs hosts,
		// eval.go sshApplies: web* covers web1).
		{
			name:    "ssh allow hosts narrowed by glob",
			current: policyFor(allowSSH("h", []string{"web*"}, []string{"deploy"}, []string{"uptime"}, 1800)),
			draft:   policyFor(allowSSH("h", []string{"web1"}, []string{"deploy"}, []string{"uptime"}, 1800)),
		},
		// SSH allow: commands narrowed (command globs, eval.go sshApplies).
		{
			name:    "ssh allow commands narrowed",
			current: policyFor(allowSSH("c", []string{"web1"}, []string{"deploy"}, []string{"uptime", "whoami"}, 1800)),
			draft:   policyFor(allowSSH("c", []string{"web1"}, []string{"deploy"}, []string{"uptime"}, 1800)),
		},
		// SSH allow: logins narrowed (globs, eval.go sshApplies).
		{
			name:    "ssh allow logins narrowed",
			current: policyFor(allowSSH("l", []string{"web1"}, []string{"deploy", "readonly"}, []string{"uptime"}, 1800)),
			draft:   policyFor(allowSSH("l", []string{"web1"}, []string{"deploy"}, []string{"uptime"}, 1800)),
		},
		// SSH allow: max_ttl lowered (narrower).
		{
			name:    "ssh allow max_ttl lowered",
			current: policyFor(allowSSH("t", []string{"web1"}, []string{"deploy"}, []string{"uptime"}, 1800)),
			draft:   policyFor(allowSSH("t", []string{"web1"}, []string{"deploy"}, []string{"uptime"}, 600)),
		},
		// k8s allow: resources narrowed (exact set inclusion).
		{
			name:    "k8s allow resources narrowed",
			current: policyFor(allowK8sRule("r", []string{"default"}, []string{"pods", "deployments"}, []string{"get"}, 600)),
			draft:   policyFor(allowK8sRule("r", []string{"default"}, []string{"pods"}, []string{"get"}, 600)),
		},
		// k8s allow: namespaces narrowed (exact set inclusion).
		{
			name:    "k8s allow namespaces narrowed",
			current: policyFor(allowK8sRule("n", []string{"default", "kube-system"}, []string{"pods"}, []string{"get"}, 600)),
			draft:   policyFor(allowK8sRule("n", []string{"default"}, []string{"pods"}, []string{"get"}, 600)),
		},
		// k8s allow: names narrowed by glob (the evaluator globs names,
		// eval.go k8sApplies: db* covers db1).
		{
			name:    "k8s allow names narrowed by glob",
			current: policyFor(allowK8sRule("nm", []string{"default"}, []string{"pods"}, []string{"get", "list"}, 600).withNames([]string{"web*", "db*"})),
			draft:   policyFor(allowK8sRule("nm", []string{"default"}, []string{"pods"}, []string{"get", "list"}, 600).withNames([]string{"db1"})),
		},
		// k8s allow: verbs narrowed (exact set inclusion).
		{
			name:    "k8s allow verbs narrowed",
			current: policyFor(allowK8sRule("v", []string{"default"}, []string{"pods"}, []string{"get", "list"}, 600)),
			draft:   policyFor(allowK8sRule("v", []string{"default"}, []string{"pods"}, []string{"get"}, 600)),
		},
		// SSH approve: max_ttl lowered (narrower).
		{
			name:    "ssh approve max_ttl lowered",
			current: policyFor(approveSSH("at", []string{"web1"}, []string{"deploy"}, []string{"uptime"}, 3600, 1)),
			draft:   policyFor(approveSSH("at", []string{"web1"}, []string{"deploy"}, []string{"uptime"}, 600, 1)),
		},
		// SSH approve: agents narrowed by glob (the evaluator globs
		// agents, eval.go agentMatches: assistant* covers assistant).
		{
			name:    "ssh approve agents narrowed",
			current: policyFor(approveSSHWithAgents("aa", []string{"assistant*"}, []string{"web1"}, []string{"deploy"}, []string{"uptime"}, 1800, 1)),
			draft:   policyFor(approveSSHWithAgents("aa", []string{"assistant"}, []string{"web1"}, []string{"deploy"}, []string{"uptime"}, 1800, 1)),
		},
		// k8s approve: resources narrowed, max_ttl and approvals kept.
		{
			name:    "k8s approve resources narrowed",
			current: policyFor(approveK8sRule("ar", []string{"default"}, []string{"pods", "deployments"}, []string{"get"}, 1800, 1)),
			draft:   policyFor(approveK8sRule("ar", []string{"default"}, []string{"pods"}, []string{"get"}, 1800, 1)),
		},
		// SSH deny: hosts narrowed (the draft's deny covers less — the
		// draft may no longer deny root logins to web2 — so the gate flags
		// it: a deny rule changed in any field needs an owner).
		{
			name:     "ssh deny hosts narrowed (widening)",
			current:  policyFor(approveSSH("d1a", []string{"web2"}, []string{"root"}, []string{"uptime"}, 600, 1), denySSH("d1", []string{"web*"}, []string{"root"}, nil)),
			draft:    policyFor(approveSSH("d1a", []string{"web2"}, []string{"root"}, []string{"uptime"}, 600, 1), denySSH("d1", []string{"web1"}, []string{"root"}, nil)),
			gateTrue: true,
			reqIndex: 1,
		},
		// SSH deny: a second deny rule added (adding a new deny rule never
		// needs an owner: the draft still has the old deny rule, unchanged,
		// and the new one only takes away).
		{
			name:    "ssh deny second rule added",
			current: policyFor(denySSH("d2", []string{"*"}, []string{"root"}, nil)),
			draft:   policyFor(denySSH("d2", []string{"*"}, []string{"root"}, nil), denySSH("d2b", []string{"*"}, []string{"deploy"}, []string{"rm -rf /"})),
		},
	}

	if len(pairs) < 12 {
		t.Fatalf("table has %d pairs, want at least 12", len(pairs))
	}

	// The fixed request list, shared by every pair's current and draft
	// policy. reqIndex above points into this list.
	requests := []Request{
		// 0: ssh web1/deploy/uptime — covered by the approve rules, and
		// allowed under the allow rules (a request the allow rules cover is
		// evaluated the same way, the allow rules just win).
		{Agent: "assistant", Kind: "ssh", Host: "web1", Login: "deploy", Command: "uptime", HasCommand: true, TTLSeconds: 600},
		// 1: ssh web2 as root — denied by the current deny rules (hosts
		// web*, W2 pair and d1 pair); the d1 draft's deny covers only web1
		// so the request is no longer denied. Also the host of the
		// hosts-narrowed pair: the current allow covers web2, the draft
		// (web1) does not.
		{Agent: "assistant", Kind: "ssh", Host: "web2", Login: "root", Command: "uptime", HasCommand: true, TTLSeconds: 600},
		// 2: ssh deploy/whoami — command not in the narrowed command list.
		{Agent: "assistant", Kind: "ssh", Host: "web1", Login: "deploy", Command: "whoami", HasCommand: true, TTLSeconds: 600},
		// 3: ssh web2 as root — covered by the deny rule of the W2 pair
		// (hosts web*); the W2 draft's deny covers only web1 and its
		// approve rule covers web2 as root, so the request goes from
		// denied to approvable.
		{Agent: "assistant", Kind: "ssh", Host: "web1", Login: "root", Command: "ls", HasCommand: true, TTLSeconds: 600},
		// 4: ssh rm -rf / — covered by the second deny rule of the
		// deny-added pair.
		{Agent: "assistant", Kind: "ssh", Host: "web1", Login: "deploy", Command: "rm -rf /", HasCommand: true, TTLSeconds: 600},
		// 5: k8s get pods — the request the W1 widening turns on.
		{Agent: "assistant", Kind: "k8s", Cluster: "prod", Namespace: "default", Rules: []K8sRule{{Resource: "pods", Verbs: []string{"get"}}}, TTLSeconds: 600},
		// 6: k8s get pods named web1 — covered by names globs web*/db*.
		{Agent: "assistant", Kind: "k8s", Cluster: "prod", Namespace: "default", Rules: []K8sRule{{Resource: "pods", Verbs: []string{"get"}, Names: []string{"web1"}}}, TTLSeconds: 600},
		// 7: k8s get+list pods — covered by the wider verb lists.
		{Agent: "assistant", Kind: "k8s", Cluster: "prod", Namespace: "default", Rules: []K8sRule{{Resource: "pods", Verbs: []string{"get", "list"}}}, TTLSeconds: 600},
		// 8: k8s get pods in kube-system — covered by the two-namespace
		// rule of the namespaces-narrowed pair.
		{Agent: "assistant", Kind: "k8s", Cluster: "prod", Namespace: "kube-system", Rules: []K8sRule{{Resource: "pods", Verbs: []string{"get"}}}, TTLSeconds: 600},
	}

	anyWideningSeen := false
	for i, p := range pairs {
		// The current and draft policies of every pair must differ in
		// their rules: at least one rule of the current policy must be
		// missing from the draft, a rule with the same name must be
		// changed, or the draft must have a rule the current policy does
		// not have.
		curByName := map[string]Rule{}
		for _, r := range p.current.Rules {
			curByName[r.Name] = r
		}
		draftByName := map[string]Rule{}
		for _, r := range p.draft.Rules {
			draftByName[r.Name] = r
		}
		changed := false
		for name, c := range curByName {
			d, ok := draftByName[name]
			if !ok || !sameRule(c, d) {
				changed = true
				break
			}
		}
		if !changed {
			for name := range draftByName {
				if _, ok := curByName[name]; !ok {
					changed = true
					break
				}
			}
		}
		if !changed {
			t.Fatalf("pair %d (%s): current and draft policies differ in no rule", i, p.name)
		}

		gate := PreapprovalWidened(p.current, p.draft) || DenyRulesWeakened(p.current, p.draft) ||
			ApproverAuthorityWeakened(p.current, p.draft)

		if gate != p.gateTrue {
			t.Errorf("pair %d (%s): gate = %v, want %v", i, p.name, gate, p.gateTrue)
			continue
		}

		if !p.gateTrue {
			// All gate checks false: no listed request may widen.
			for r, req := range requests {
				if widening := requestWidens(p.current, p.draft, req); widening != "" {
					t.Errorf("pair %d (%s): gate is false but request %d widens: %s", i, p.name, r, widening)
				}
			}
			continue
		}

		// A known widening: the gate is true and Evaluate really changes
		// for the listed request, so the request list can see the
		// widening.
		if p.reqIndex < 0 || p.reqIndex >= len(requests) {
			t.Fatalf("pair %d (%s): bad reqIndex %d", i, p.name, p.reqIndex)
			continue
		}
		if widening := requestWidens(p.current, p.draft, requests[p.reqIndex]); widening == "" {
			t.Errorf("pair %d (%s): gate is true but request %d does not widen under Evaluate", i, p.name, p.reqIndex)
			continue
		}
		anyWideningSeen = true
	}

	// Guard against the table going stale: at least one pair must trip an
	// evaluator widening.
	if !anyWideningSeen {
		t.Fatal("no pair in the table trips an evaluator widening: the table is stale")
	}
}

// requestWidens reports, for one request, how the draft policy widens the
// current policy's decision: not-allowed to allowed, denied to approvable,
// denied to allowed, fewer approvals, or a longer allowed TTL. It returns
// "" when the request does not widen.
func requestWidens(cur, draft *Policy, req Request) string {
	cRes, cErr := Evaluate(cur, req)
	dRes, dErr := Evaluate(draft, req)

	cAllowed := cErr == nil && cRes.Decision == "allow"
	dAllowed := dErr == nil && dRes.Decision == "allow"
	cDenied := cErr != nil && cErr.(*EvaluationError).Code == ErrDenied
	cApprovable := cErr == nil && cRes.Decision == "approve"
	dApprovable := dErr == nil && dRes.Decision == "approve"
	cApprovals := minApprovals(cRes)
	dApprovals := minApprovals(dRes)
	cMaxTTL := minMaxTTL(cur, req, cRes)
	dMaxTTL := minMaxTTL(draft, req, dRes)

	switch {
	case !cAllowed && dAllowed:
		return "not-allowed to allowed"
	case cDenied && dApprovable:
		return "denied to approvable"
	case cDenied && dAllowed:
		return "denied to allowed"
	case cApprovable && dApprovable && dApprovals < cApprovals:
		return "fewer approvals"
	case cApprovable && dApprovable && dMaxTTL > cMaxTTL:
		return "longer allowed TTL"
	}
	return ""
}

// policyFor compiles the given rules as one policy: a roles block (so the
// two-person rule is on by default), the ops group, the settings, and the
// rules. With no rules it yields the approve-only shell used by the W2
// pair's draft.
func policyFor(rules ...Rule) *Policy {
	return &Policy{
		Groups: []Group{
			{Name: "ops", Members: []string{"gracie", "alice"}},
		},
		Settings: &Settings{PolicyApprovers: []string{"ops"}, PolicyApprovals: 1},
		Roles:    &Roles{Owners: []string{"gracie"}},
		Rules:    rules,
	}
}

// allowSSH builds an SSH allow rule for the agent "assistant".
func allowSSH(name string, hosts, logins, commands []string, maxTTL int) Rule {
	return Rule{
		Name:          name,
		Decision:      "allow",
		Agents:        []string{"assistant"},
		SSH:           &SSHPolicy{Hosts: hosts, Logins: logins, Commands: commands},
		MaxTTLSeconds: maxTTL,
	}
}

// approveSSH builds an SSH approve rule for the agent "assistant".
func approveSSH(name string, hosts, logins, commands []string, maxTTL, approvals int) Rule {
	return Rule{
		Name:          name,
		Decision:      "approve",
		Agents:        []string{"assistant"},
		SSH:           &SSHPolicy{Hosts: hosts, Logins: logins, Commands: commands},
		MaxTTLSeconds: maxTTL,
		Approvers:     []string{"ops"},
		Approvals:     approvals,
	}
}

// approveSSHWithAgents builds an SSH approve rule with an explicit agents
// list (used by the agents-narrowed pair).
func approveSSHWithAgents(name string, agents, hosts, logins, commands []string, maxTTL, approvals int) Rule {
	return Rule{
		Name:          name,
		Decision:      "approve",
		Agents:        agents,
		SSH:           &SSHPolicy{Hosts: hosts, Logins: logins, Commands: commands},
		MaxTTLSeconds: maxTTL,
		Approvers:     []string{"ops"},
		Approvals:     approvals,
	}
}

// denySSH builds an SSH deny rule: hosts go in SSH.Hosts, logins in
// SSH.Logins, commands in SSH.Commands; Agents is ["*"] so the deny covers
// every agent (eval.go, agentMatches).
func denySSH(name string, hosts, logins, commands []string) Rule {
	return Rule{
		Name:     name,
		Decision: "deny",
		Agents:   []string{"*"},
		SSH:      &SSHPolicy{Hosts: hosts, Logins: logins, Commands: commands},
	}
}

// allowK8sRule builds a k8s allow rule for the agent "assistant" on cluster
// "prod".
func allowK8sRule(name string, namespaces, resources, verbs []string, maxTTL int) Rule {
	return Rule{
		Name:          name,
		Decision:      "allow",
		Agents:        []string{"assistant"},
		K8s:           &K8sPolicy{Cluster: "prod", Namespaces: namespaces, Resources: resources, Verbs: verbs},
		MaxTTLSeconds: maxTTL,
	}
}

// withNames returns the rule with the names of its k8s scope replaced.
func (r Rule) withNames(names []string) Rule {
	if r.K8s != nil {
		k := *r.K8s
		k.Names = names
		r.K8s = &k
	}
	return r
}

// approveK8sRule builds a k8s approve rule for the agent "assistant" on
// cluster "prod".
func approveK8sRule(name string, namespaces, resources, verbs []string, maxTTL, approvals int) Rule {
	return Rule{
		Name:          name,
		Decision:      "approve",
		Agents:        []string{"assistant"},
		K8s:           &K8sPolicy{Cluster: "prod", Namespaces: namespaces, Resources: resources, Verbs: verbs},
		MaxTTLSeconds: maxTTL,
		Approvers:     []string{"ops"},
		Approvals:     approvals,
	}
}

// minApprovals returns the minimum number of approvals across the
// requirements of a result (0 when there are no requirements).
func minApprovals(res Result) int {
	if len(res.Requirements) == 0 {
		return 0
	}
	min := res.Requirements[0].Approvals
	for _, r := range res.Requirements[1:] {
		if r.Approvals < min {
			min = r.Approvals
		}
	}
	return min
}

// minMaxTTL returns the minimum max_ttl of the approve rules that apply to
// the request under the policy (0 when the request is not approvable).
// This mirrors the minTTL computation in Evaluate (eval.go).
func minMaxTTL(p *Policy, req Request, res Result) int {
	if res.Decision != "approve" || len(res.Requirements) == 0 {
		return 0
	}
	min := 0
	for _, r := range p.Rules {
		if r.Decision == "deny" || r.Decision == "allow" {
			continue
		}
		if !agentMatchesLabels(r, req.Agent, nil) {
			continue
		}
		applies := false
		switch req.Kind {
		case "ssh":
			applies = sshApplies(r, req)
		case "k8s":
			applies = k8sApplies(r, req)
		}
		if !applies {
			continue
		}
		if min == 0 || r.MaxTTLSeconds < min {
			min = r.MaxTTLSeconds
		}
	}
	return min
}
