package server_test

import (
	"encoding/json"
	"strings"
	"testing"
)

const quorumPolicyOps3 = `group "ops" {
  members = ["gracie", "alice", "bob"]
}

group "security" {
  members = ["gracie", "carol"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "lab-pods-ops" {
  agents = ["*"]
  k8s {
    cluster    = "` + k8sCluster + `"
    namespaces = ["` + k8sTargetNS + `"]
    resources  = ["pods", "pods/log", "deployments.apps"]
    verbs      = ["get", "list", "delete", "watch", "patch"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 3
}

rule "lab-pods-sec" {
  agents = ["*"]
  k8s {
    cluster    = "` + k8sCluster + `"
    namespaces = ["` + k8sTargetNS + `"]
    resources  = ["pods", "pods/log", "deployments.apps"]
    verbs      = ["get", "list", "delete", "watch", "patch"]
  }
  max_ttl   = "1h"
  approvers = ["security"]
  approvals = 2
}
`

// grantApprovalsRequired creates an operator-mode request and returns the
// approvals_required of the grant bytes aja stores (the bytes the passkey
// signs), and those bytes.
func grantApprovalsRequired(t *testing.T, env *k8sTestEnv) (float64, string, []byte) {
	t.Helper()
	code, out := env.k8sRequest(t, opBody(nil), env.token)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	gb := k8sGrantBytes(t, env, env.h, id)
	var g map[string]any
	if err := json.Unmarshal(gb, &g); err != nil {
		t.Fatal(err)
	}
	n, ok := g["approvals_required"].(float64)
	if !ok {
		t.Fatalf("grant has no approvals_required: %s", gb)
	}
	return n, id, gb
}

// TestOperatorGrantCarriesApprovalsRequired: the v4 grant carries the number
// of distinct approvers the matching rules require: 1 for the default
// policy; for two rules with disjoint teams (ops 3, security 2, no person in
// common apart from gracie, who is in both) the teams overlap, so 3.
func TestOperatorGrantCarriesApprovalsRequired(t *testing.T) {
	t.Parallel()
	env := setupOperatorK8sServer(t, "")
	if n, _, _ := grantApprovalsRequired(t, env); n != 1 {
		t.Fatalf("default policy: approvals_required = %v, want 1", n)
	}
	env2 := setupOperatorK8sServer(t, quorumPolicyOps3)
	n, _, gb := grantApprovalsRequired(t, env2)
	if n != 3 {
		t.Fatalf("approvals_required = %v, want 3: %s", n, gb)
	}
	if !strings.Contains(string(gb), `"approvals_required":3}`) {
		t.Fatalf("approvals_required is not the last signed field: %s", gb)
	}
}

// TestOperatorGrantApprovalsRequiredDisjointTeams: two matching rules whose
// teams share nobody (ops 3, security 2) need 3 + 2 = 5 distinct people in
// aja, so the grant says 5 (a plain maximum would say 3).
func TestOperatorGrantApprovalsRequiredDisjointTeams(t *testing.T) {
	t.Parallel()
	pol := strings.Replace(quorumPolicyOps3, `members = ["gracie", "carol"]`, `members = ["carol", "dave"]`, 1)
	env := setupOperatorK8sServer(t, pol)
	if n, _, gb := grantApprovalsRequired(t, env); n != 5 {
		t.Fatalf("approvals_required = %v, want 5: %s", n, gb)
	}
}

// TestRequestPageShowsNeedsApprovals: the approval page renders "Needs N
// approvals" from approvals_required in the signed grant bytes.
func TestRequestPageShowsNeedsApprovals(t *testing.T) {
	t.Parallel()
	requestPageNode(t, `
globalThis.__grant.approvals_required = 2;
globalThis.__els["quorum-row"] = mkEl("li");
globalThis.__els["quorum-value"] = mkEl("span");
__domReady();
await wait();
if (globalThis.__els["quorum-value"].textContent !== "Needs 2 approvals") { throw new Error("quorum: " + globalThis.__els["quorum-value"].textContent); }
if (globalThis.__els["quorum-row"].hidden) { throw new Error("quorum row hidden"); }
`)
	requestPageNode(t, `
globalThis.__grant.approvals_required = 1;
globalThis.__els["quorum-row"] = mkEl("li");
globalThis.__els["quorum-value"] = mkEl("span");
__domReady();
await wait();
if (globalThis.__els["quorum-value"].textContent !== "Needs 1 approval") { throw new Error("quorum: " + globalThis.__els["quorum-value"].textContent); }
`)
	requestPageNode(t, `
globalThis.__els["quorum-row"] = mkEl("li");
globalThis.__els["quorum-value"] = mkEl("span");
__domReady();
await wait();
if (!globalThis.__els["quorum-row"].hidden && globalThis.__els["quorum-value"].textContent !== "") { throw new Error("a grant without the field shows a quorum"); }
`)
}
