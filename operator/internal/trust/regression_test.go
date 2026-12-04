package trust

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ajahq/aja/operator/internal/passkey"
)

// Regression tests from a security review: grant id shape, the ceiling denylist, low-order recipient keys and
// empty/"*" names.

// verifyWith signs a grant mutated by mut and verifies it under name.
func verifyWith(t *testing.T, cfg *Config, a approverKey, name string, mut func(*Grant)) error {
	t.Helper()
	b, spec := passing(t, []approverKey{a})
	var g Grant
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatal(err)
	}
	mut(&g)
	b2, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	spec.Grant = base64.StdEncoding.EncodeToString(b2)
	spec.Approvals = []passkey.Assertion{signApprover(t, a, b2)}
	_, err = Verify(cfg, name, spec, testNow)
	return err
}

// Only aja's id shape ("req_" + lower-case base32) is accepted: anything
// else could collide with or diverge from another id's object names.
func TestRegression_GrantIDShape(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	withID := func(id string) func(*Grant) {
		return func(g *Grant) {
			g.ID = id
			g.ServiceAccount = "aja-identities/aja-" + strings.TrimPrefix(id, "req_")
		}
	}
	ajaID := "req_" + strings.Repeat("a2", 13) // 26 base32 chars, as aja generates
	for _, tc := range []struct {
		id, name, code string
	}{
		{"req-ab12", "req-ab12", ErrBadGrant},
		{"ab12", "ab12", ErrBadGrant},
		{"req_AB12", "req-AB12", ErrBadGrant},
		{"req_", "req-", ErrBadGrant},
		{"req_ab.12", "req-ab.12", ErrBadGrant},
		{"req_" + strings.Repeat("a", 41), "req-" + strings.Repeat("a", 41), ErrBadGrant},
		{"req_ab12", "req-ab12", ""},
		{"req_operator", "req-operator", ""},
		{ajaID, strings.ReplaceAll(ajaID, "_", "-"), ""},
	} {
		err := verifyWith(t, cfg, a1, tc.name, withID(tc.id))
		if Code(err) != tc.code {
			t.Errorf("id %q: code %q (err %v), want %q", tc.id, Code(err), err, tc.code)
		}
	}
}

// Empty and "*" resource names are not bounds: outside_ceiling.
func TestRegression_EmptyAndStarNamesRejected(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	for _, names := range [][]string{{""}, {"*"}, {"web-0", ""}, {"web-0", "*"}} {
		err := verifyWith(t, cfg, a1, "req-ab12", func(g *Grant) { g.RBACRules[0].Names = names })
		if Code(err) != ErrOutsideCeiling {
			t.Errorf("names %q: code %q, want outside_ceiling", names, Code(err))
		}
	}
}

// A low-order recipient key (the all-zero key) is bad_recipient_key.
func TestRegression_LowOrderRecipientKeyRejected(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	zero := base64.StdEncoding.EncodeToString(make([]byte, 32))
	err := verifyWith(t, cfg, a1, "req-ab12", func(g *Grant) { g.RecipientKey = zero })
	if Code(err) != ErrBadRecipientKey {
		t.Fatalf("code %q (err %v), want bad_recipient_key", Code(err), err)
	}
}

// The trust file may not grant the denylisted verbs, resources or API
// groups, nor the identity or operator namespace, however it is written.
func TestRegression_CeilingDenylist(t *testing.T) {
	a1 := newApprover(t, "cred1")
	base := func() *Config {
		cfg := newConfig(t, []approverKey{a1}, 1)
		cfg.Namespaces = map[string]map[string][]string{"aja-lab": {"pods": {"get"}}}
		return cfg
	}
	denied := []struct {
		name string
		mut  func(*Config)
	}{
		{"verb escalate", func(c *Config) { c.Namespaces["aja-lab"]["pods"] = []string{"get", "escalate"} }},
		{"verb bind", func(c *Config) { c.Namespaces["aja-lab"]["roles.rbac.authorization.k8s.io"] = []string{"bind"} }},
		{"verb impersonate", func(c *Config) { c.Namespaces["aja-lab"]["users"] = []string{"impersonate"} }},
		{"roles", func(c *Config) { c.Namespaces["aja-lab"]["roles"] = []string{"get"} }},
		{"rolebindings", func(c *Config) { c.Namespaces["aja-lab"]["rolebindings"] = []string{"get"} }},
		{"clusterroles", func(c *Config) { c.Namespaces["aja-lab"]["clusterroles"] = []string{"get"} }},
		{"clusterrolebindings", func(c *Config) { c.Namespaces["aja-lab"]["clusterrolebindings"] = []string{"get"} }},
		{"serviceaccounts/token", func(c *Config) { c.Namespaces["aja-lab"]["serviceaccounts/token"] = []string{"create"} }},
		{"secrets", func(c *Config) { c.Namespaces["aja-lab"]["secrets"] = []string{"get"} }},
		{"pods/exec", func(c *Config) { c.Namespaces["aja-lab"]["pods/exec"] = []string{"create"} }},
		{"pods/attach", func(c *Config) { c.Namespaces["aja-lab"]["pods/attach"] = []string{"create"} }},
		{"pods/portforward", func(c *Config) { c.Namespaces["aja-lab"]["pods/portforward"] = []string{"create"} }},
		{"nodes/proxy", func(c *Config) { c.Namespaces["aja-lab"]["nodes/proxy"] = []string{"get"} }},
		{"rbac group", func(c *Config) { c.Namespaces["aja-lab"]["anything.rbac.authorization.k8s.io"] = []string{"get"} }},
		{"certificates group", func(c *Config) {
			c.Namespaces["aja-lab"]["certificatesigningrequests.certificates.k8s.io"] = []string{"get"}
		}},
		{"identity namespace as ceiling", func(c *Config) { c.Namespaces["aja-identities"] = map[string][]string{"pods": {"get"}} }},
		{"operator namespace as ceiling", func(c *Config) {
			c.OperatorNamespace = "aja-operator"
			c.Namespaces["aja-operator"] = map[string][]string{"pods": {"get"}}
		}},
		{"identity namespace is the operator's", func(c *Config) { c.OperatorNamespace = "aja-identities" }},
	}
	for _, tc := range denied {
		cfg := base()
		tc.mut(cfg)
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s: Validate accepted it", tc.name)
		}
	}
	// What the live config grants stays valid: pods delete, deployments
	// patch, pods/log get, a ceiling that is neither special namespace.
	cfg := base()
	cfg.OperatorNamespace = "aja-operator"
	cfg.Namespaces["aja-lab"] = map[string][]string{
		"pods": {"get", "list", "delete"}, "pods/log": {"get"}, "deployments.apps": {"get", "list", "patch", "delete"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("live-shaped config rejected: %v", err)
	}
}

// LoadFor checks the ceiling against the operator's own namespace and
// refuses an operator_namespace in the file that disagrees with it.
func TestRegression_LoadForOperatorNamespace(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)

	path := writeTrustJSON(t, cfg, nil)
	if _, err := LoadFor(path, "aja-operator"); err != nil {
		t.Fatalf("LoadFor: %v", err)
	}
	if _, err := LoadFor(path, "aja-lab"); err == nil {
		t.Fatal("LoadFor accepted a ceiling in the operator's namespace")
	}
	if _, err := LoadFor(path, "aja-identities"); err == nil {
		t.Fatal("LoadFor accepted the identity namespace as the operator's")
	}
	path = writeTrustJSON(t, cfg, func(m map[string]any) { m["operator_namespace"] = "elsewhere" })
	if _, err := LoadFor(path, "aja-operator"); err == nil {
		t.Fatal("LoadFor accepted an operator_namespace that is not the operator's")
	}
	if _, err := Load(path); err != nil {
		t.Fatalf("Load with an unknown operator namespace: %v", err)
	}
}
