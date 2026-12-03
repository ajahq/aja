package connector

import (
	"crypto/sha256"
	"encoding/json"
)

// canonicalPlan is the canonical form of a scope: the fields the plan
// digest covers (docs/connectors.md) — the kind, the
// TTL, the per-kind fields, the rule names and the policy version — with
// the two grant-identity fields left out. The fields are in a fixed order
// and the lists keep their order, so the same scope always has the same
// canonical form.
type canonicalPlan struct {
	Kind          Kind      `json:"kind"`
	TTLSeconds    int       `json:"ttl_seconds"`
	RuleNames     []string  `json:"rule_names"`
	PolicyVersion int       `json:"policy_version"`
	AWS           *AWSScope `json:"aws,omitempty"`
}

// canonicalScope returns the canonical form of a scope: the scope without
// the two grant-identity fields, with every list normalised to a non-nil
// list, so that the same scope digests to the same bytes whether it was
// built in code or read from JSON (docs/connectors.md).
func canonicalScope(scope Scope) canonicalPlan {
	plan := canonicalPlan{
		Kind:          scope.Kind,
		TTLSeconds:    scope.TTLSeconds,
		RuleNames:     append(make([]string, 0, len(scope.RuleNames)), scope.RuleNames...),
		PolicyVersion: scope.PolicyVersion,
	}
	if aws := scope.AWS; aws != nil {
		cp := *aws
		cp.Actions = append(make([]string, 0, len(aws.Actions)), aws.Actions...)
		cp.Resources = append(make([]string, 0, len(aws.Resources)), aws.Resources...)
		cp.Regions = append(make([]string, 0, len(aws.Regions)), aws.Regions...)
		// The approver is only known once the approval is given, after
		// Prepare, so it is not part of the plan (like the grant identity).
		cp.Approver = ""
		plan.AWS = &cp
	}
	return plan
}

// canonicalPlanBytes returns the canonical plan of a scope as JSON: the
// fields the digest covers, in a fixed order, with the grant identity left
// out (docs/connectors.md).
func canonicalPlanBytes(scope Scope) []byte {
	// The canonical plan holds only strings, numbers, lists and pointers
	// to structs of those, so encoding it cannot fail.
	b, err := json.Marshal(canonicalScope(scope))
	if err != nil {
		panic("connector: canonical plan: " + err.Error())
	}
	return b
}

// PlanDigest returns the SHA-256 over the canonical plan of the scope: the
// kind, the TTL, the per-kind fields, the rule names and the policy
// version, with the two grant-identity fields left out
// (docs/connectors.md).
//
// The grant identity is left out on purpose. Prepare runs before the
// approval, before the grant exists; the server fills the grant's id and
// digest into the scope only after the grant bytes are built. Leaving the
// two fields out makes the canonical plan the same thing before and after
// the grant is built, so the digest the server checks at issue time is the
// digest it computed before the approval.
//
// The digest is deterministic: the same scope always digests to the same
// bytes, whatever order its fields were set in.
func PlanDigest(scope Scope) [32]byte {
	return sha256.Sum256(canonicalPlanBytes(scope))
}
