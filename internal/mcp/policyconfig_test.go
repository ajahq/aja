// Test-policy helpers for the mcp tests: each test
// config needs policy_file, policy_history_dir and bootstrap_person.

package mcp_test

import (
	"os"
	"path/filepath"
	"testing"
)

// testPolicy returns a valid test policy: SSH full access to web1 (logins
// deploy/readonly) and K8s access to the given cluster/namespace, approved
// by the bootstrap person.
func mcpTestPolicy(cluster, ns string) string {
	return `group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-access" {
  agents = ["*"]
  ssh {
    hosts      = ["web1"]
    logins     = ["deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}

` + mcpK8sRule(cluster, ns)
}

func mcpK8sRule(cluster, ns string) string {
	if cluster == "" {
		return ""
	}
	return `rule "lab-pods" {
  agents = ["*"]
  k8s {
    cluster    = "` + cluster + `"
    namespaces = ["` + ns + `"]
    resources  = ["pods"]
    verbs      = ["get", "list", "delete", "watch", "patch"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
}
`
}

// addMCPConfig adds the new required policy config fields to a test config.
// cluster is the configured cluster name ("" for none); ns its target
// namespace ("" for none). policyText overrides the policy file contents
// (empty: mcpTestPolicy).
func addMCPConfig(t *testing.T, cfg map[string]any, dir, cluster, ns string, policyText ...string) {
	t.Helper()
	if _, ok := cfg["policy_file"]; !ok {
		histDir := filepath.Join(dir, "policy-history")
		if err := os.MkdirAll(histDir, 0700); err != nil {
			t.Fatal(err)
		}
		pf := filepath.Join(dir, "policy.aja")
		policy := mcpTestPolicy(cluster, ns)
		if len(policyText) > 0 && policyText[0] != "" {
			policy = policyText[0]
		}
		if err := os.WriteFile(pf, []byte(policy), 0600); err != nil {
			t.Fatal(err)
		}
		cfg["policy_file"] = pf
		cfg["policy_history_dir"] = histDir
	}
	if _, ok := cfg["bootstrap_person"]; !ok {
		cfg["bootstrap_person"] = "gracie"
	}
	if pl, ok := cfg["policy"].(map[string]any); ok {
		delete(pl, "full_shell_logins")
		if _, ok := pl["k8s_max_ttl_seconds"]; !ok {
			pl["k8s_max_ttl_seconds"] = 3600
		}
	}
}
