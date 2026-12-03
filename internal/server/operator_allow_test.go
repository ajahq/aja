package server_test

// An allow rule that matches a request for an operator-mode cluster must not
// leave the request pending with no requirement (nobody could approve it).
// aja refuses the request at creation.

import "testing"

func TestOperatorAllowRuleRefusedAtCreation(t *testing.T) {
	t.Parallel()
	env := setupOperatorK8sServer(t, k8sAllowPolicy)
	body := opBody(map[string]any{
		"rules":       []map[string]any{{"resource": "pods", "verbs": []string{"watch"}}},
		"ttl_seconds": 600,
	})
	code, out := env.k8sRequest(t, body, env.token)
	if code != 403 {
		t.Fatalf("status = %d, want 403 (%v)", code, out)
	}
	if out["error"] != "allow_not_supported_in_operator_mode" {
		t.Fatalf("error = %v, want allow_not_supported_in_operator_mode", out["error"])
	}
	if msg, _ := out["message"].(string); msg == "" {
		t.Fatalf("missing message: %v", out)
	}
	if _, ok := out["id"]; ok {
		t.Fatalf("a request was created: %v", out)
	}
}

// A request that no allow rule matches still goes pending on an operator
// cluster, and the direct cluster still auto-approves the same request.
func TestOperatorAllowRuleDoesNotAffectOtherRequests(t *testing.T) {
	t.Parallel()
	env := setupOperatorK8sServer(t, k8sAllowPolicy)
	code, out := env.k8sRequest(t, opBody(nil), env.token)
	if code != 201 || out["state"] != "pending" {
		t.Fatalf("operator delete: status %d, %v", code, out)
	}
	direct := setupK8sServerWithPolicy(t, t.TempDir(), k8sAllowPolicy)
	code, out = direct.k8sRequest(t, opBody(map[string]any{
		"rules":       []map[string]any{{"resource": "pods", "verbs": []string{"watch"}}},
		"ttl_seconds": 600,
	}), direct.token)
	if code != 201 || out["allow_rule"] != "lab-watch" {
		t.Fatalf("direct watch: status %d, %v", code, out)
	}
}
