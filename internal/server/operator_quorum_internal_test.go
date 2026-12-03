package server

import (
	"encoding/json"
	"github.com/ajahq/aja/internal/policy"
	"testing"
)

// TestApprovalsRequiredFromRequirements: the quorum put in an operator-mode
// grant never exceeds what aja enforces: overlapping requirements need the
// largest Approvals (one person can count for all), requirements with no
// person in common add up. Floor 1, cap 16.
func TestApprovalsRequiredFromRequirements(t *testing.T) {
	t.Parallel()
	pol := &policy.Policy{Groups: []policy.Group{
		{Name: "ops", Members: []string{"a", "b", "c"}},
		{Name: "sec", Members: []string{"d", "e", "f"}},
		{Name: "both", Members: []string{"c", "d"}},
		{Name: "lone", Members: []string{"z"}},
	}}
	req := func(n int, approvers ...string) policy.Requirement {
		return policy.Requirement{Rule: "r", Approvers: approvers, Approvals: n}
	}
	cases := []struct {
		name string
		reqs []policy.Requirement
		want int
	}{
		{"none", nil, 1},
		{"one", []policy.Requirement{req(1, "ops")}, 1},
		{"two person", []policy.Requirement{req(2, "ops")}, 2},
		{"disjoint teams, one each", []policy.Requirement{req(1, "ops"), req(1, "sec")}, 2},
		{"disjoint teams, 2 and 3", []policy.Requirement{req(2, "ops"), req(3, "sec")}, 5},
		{"same team twice", []policy.Requirement{req(1, "ops"), req(2, "ops")}, 2},
		{"overlapping teams", []policy.Requirement{req(2, "ops"), req(1, "both")}, 2},
		{"transitive overlap", []policy.Requirement{req(1, "ops"), req(2, "both"), req(3, "sec")}, 3},
		{"overlap plus disjoint", []policy.Requirement{req(2, "ops"), req(1, "both"), req(1, "lone")}, 3},
		{"capped", []policy.Requirement{req(10, "ops"), req(10, "sec")}, 16},
	}
	for _, c := range cases {
		if got := approvalsRequired(pol, c.reqs); got != c.want {
			t.Errorf("%s: approvalsRequired = %d, want %d", c.name, got, c.want)
		}
	}
}

func TestSignedApprovalsRequired(t *testing.T) {
	t.Parallel()
	if n, ok := signedApprovalsRequired([]byte(`{"version":"aja/k8s-grant/4","approvals_required":2}`)); !ok || n != 2 {
		t.Fatalf("got %d %v", n, ok)
	}
	if _, ok := signedApprovalsRequired([]byte(`{"version":"aja/k8s-grant/3"}`)); ok {
		t.Fatal("v3 document has no approvals_required")
	}
}

// TestRestorePendingV3GrantIsCancelled: a pending v3 operator grant (written
// by 0.4.3 or earlier) can no longer be issued by the operator, so it is
// restored cancelled with grant_format_changed. An approved one is kept.
func TestRestorePendingV3GrantIsCancelled(t *testing.T) {
	t.Parallel()
	doc := func(state string) *stateRequest {
		g, _ := json.Marshal(map[string]any{
			"version": "aja/k8s-grant/3", "id": "req_abc", "agent": "a", "cluster": "lab",
			"api_server": "https://k8s", "namespace": "n", "service_account": "i/aja-abc",
			"rbac_rules": []any{}, "ttl_seconds": 600, "reason": "x", "created_at": 1,
			"approval_expires_at": 2, "policy_version": 1, "rules": []string{"r"}, "recipient_key": "K",
		})
		return &stateRequest{GrantJSON: g, AgentName: "a", Cluster: "lab", State: state}
	}
	rec, err := restoreRequest(doc("pending"), 1)
	if err != nil {
		t.Fatal(err)
	}
	if rec.state != stateCancelled || rec.cancelReason == nil || *rec.cancelReason != "grant_format_changed" {
		t.Fatalf("pending v3: state %v reason %v", rec.state, rec.cancelReason)
	}
	rec, err = restoreRequest(doc("approved"), 1)
	if err != nil || rec.state != stateApproved {
		t.Fatalf("approved v3: %v %v", rec.state, err)
	}
}
