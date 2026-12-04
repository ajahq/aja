package charts

import (
	"strings"
	"testing"
)

// The 0.5.1 chart: an opt-in issuer ClusterRole for the direct-mode
// Kubernetes connector (rbac.k8sConnector.createClusterRole).

var issuerSets = []string{
	"rbac.k8sConnector.enabled=true",
	"networkPolicy.egress.apiServerCIDRs={10.43.0.1/32}",
}

func issuerRender(t *testing.T, extra ...string) (string, error) {
	t.Helper()
	return helmRender(t, []string{"templates/clusterrole.yaml", "templates/serviceaccount.yaml"}, append(append([]string{}, issuerSets...), extra...)...)
}

func TestChart9IssuerRoleIsOffByDefault(t *testing.T) {
	out, err := helmRender(t, []string{"templates/serviceaccount.yaml"}, append(append([]string{}, issuerSets...), "rbac.k8sConnector.clusterRole=mine")...)
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	if strings.Contains(out, "-issuer") || !strings.Contains(out, "name: mine") {
		t.Errorf("by default the chart makes no ClusterRole and binds the named one:\n%s", out)
	}
	// With the option off, the clusterrole template renders nothing.
	out, _ = helmRender(t, []string{"templates/clusterrole.yaml"}, issuerSets...)
	if strings.Contains(out, "kind: ClusterRole") {
		t.Errorf("a ClusterRole is rendered with createClusterRole off:\n%s", out)
	}
}

func TestChart9IssuerRoleRendersAndIsBound(t *testing.T) {
	out, err := issuerRender(t, "rbac.k8sConnector.createClusterRole=true")
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	for _, want := range []string{
		"kind: ClusterRole\n", "name: t-aja-server-issuer",
		"resources: [serviceaccounts]", "verbs: [create, get, list, delete]",
		"resources: [serviceaccounts/token]", "resources: [roles, rolebindings]",
		"kind: ClusterRoleBinding",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("render lacks %q:\n%s", want, out)
		}
	}
	// The binding names the role the chart made.
	i := strings.Index(out, "roleRef:")
	if i < 0 || !strings.Contains(out[i:], "name: t-aja-server-issuer") {
		t.Errorf("the binding does not name the made role:\n%s", out)
	}
	// With no grantable rules there are exactly the three issuing rules.
	if n := strings.Count(out[:strings.Index(out, "kind: ClusterRoleBinding")], "apiGroups:"); n != 3 {
		t.Errorf("rules = %d, want the 3 issuing rules:\n%s", n, out)
	}
	for _, bad := range []string{"escalate", "bind\n", "impersonate", `"*"`, "'*'"} {
		if strings.Contains(out, bad) {
			t.Errorf("the issuing rules hold %q:\n%s", bad, out)
		}
	}
}

func TestChart9GrantableRulesAreAppended(t *testing.T) {
	out, err := issuerRender(t, "rbac.k8sConnector.createClusterRole=true",
		"rbac.k8sConnector.grantableRules[0].apiGroups={\"\"}",
		"rbac.k8sConnector.grantableRules[0].resources={pods,pods/log}",
		"rbac.k8sConnector.grantableRules[0].verbs={get,list}")
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	role := out[:strings.Index(out, "kind: ClusterRoleBinding")]
	if n := strings.Count(role, "apiGroups:"); n != 4 {
		t.Errorf("rules = %d, want 4 (3 issuing + 1 grantable):\n%s", n, role)
	}
	for _, want := range []string{"- pods/log", "- list"} {
		if !strings.Contains(role, want) {
			t.Errorf("the grantable rule lacks %q:\n%s", want, role)
		}
	}
}

func TestChart9GrantableRulesRefusals(t *testing.T) {
	cases := map[string][]string{
		"verb escalate":     {"verbs={escalate}"},
		"verb bind":         {"verbs={BIND}"},
		"verb impersonate":  {"verbs={impersonate,get}"},
		"wildcard verb":     {"verbs={*}"},
		"wildcard resource": {"verbs={get}", "resources={*}"},
		"wildcard apiGroup": {"verbs={get}", "apiGroups={*}"},
		"no verbs":          {"resources={pods}"},
		"a key it ignores":  {"verbs={get}", "nonResourceURLs={/healthz}"},
	}
	for name, sets := range cases {
		args := []string{"rbac.k8sConnector.createClusterRole=true", "rbac.k8sConnector.grantableRules[0].apiGroups={\"\"}", "rbac.k8sConnector.grantableRules[0].resources={pods}"}
		for _, s := range sets {
			args = append(args, "rbac.k8sConnector.grantableRules[0]."+s)
		}
		out, err := issuerRender(t, args...)
		if err == nil || !strings.Contains(out, "grantableRules[0]") {
			t.Errorf("%s: the render did not fail on the rule: %v\n%s", name, err, out)
		}
	}
}

func TestChart9IssuerRoleRefusals(t *testing.T) {
	out, err := issuerRender(t, "rbac.k8sConnector.createClusterRole=true", "rbac.k8sConnector.clusterRole=mine")
	if err == nil || !strings.Contains(out, "not both") {
		t.Errorf("clusterRole with createClusterRole: %v\n%s", err, out)
	}
	out, err = helmRender(t, []string{"templates/clusterrole.yaml"}, "rbac.k8sConnector.createClusterRole=true")
	if err == nil || !strings.Contains(out, "rbac.k8sConnector.enabled=true") {
		t.Errorf("createClusterRole without enabled: %v\n%s", err, out)
	}
	out, err = helmRender(t, []string{"templates/serviceaccount.yaml"}, issuerSets...)
	if err == nil || !strings.Contains(out, "rbac.k8sConnector.clusterRole") {
		t.Errorf("enabled with no role at all: %v\n%s", err, out)
	}
}
