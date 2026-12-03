package grant

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v3FieldOrder is the exact order of the keys of a v3 grant document
// is every field of the v2 document in the v2 order, then
// recipient_key last.
var v3FieldOrder = []string{
	"version", "id", "agent", "cluster", "api_server", "namespace",
	"service_account", "rbac_rules", "ttl_seconds", "reason", "created_at",
	"approval_expires_at", "policy_version", "rules", "decision",
	"allow_rule", "standing_id", "recipient_key",
}

// strictKeys checks that b is a JSON object whose keys are exactly the v3
// grant names (no key outside v3FieldOrder, no key twice) and returns the
// keys in document order.
func strictKeys(t *testing.T, b []byte) []string {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(string(b)))
	tok, err := dec.Token()
	if err != nil {
		t.Fatalf("json: %v", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		t.Fatalf("v3 document is not a JSON object")
	}
	var order []string
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			t.Fatalf("json key: %v", err)
		}
		key, ok := tok.(string)
		if !ok {
			t.Fatalf("non-string key: %v", tok)
		}
		found := false
		for _, k := range v3FieldOrder {
			if k == key {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("unknown v3 key %q in %s", key, b)
		}
		if seen[key] {
			t.Fatalf("duplicate key %q in %s", key, b)
		}
		seen[key] = true
		order = append(order, key)
		// Skip the value.
		var v any
		if err := dec.Decode(&v); err != nil {
			t.Fatalf("json value: %v", err)
		}
	}
	return order
}

// TestK8sGrantV3Vector checks the v3 grant document against the fixed test
// vector: the exact bytes, the digest, and the strict
// key check (every key is one of the v3 names, no key appears twice, and
// the order is the v3 field order).
func TestK8sGrantV3Vector(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "k8s_grant_v3.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vec struct {
		RecipientKey string `json:"recipient_key"`
		Bytes        string `json:"bytes"`
		Digest       string `json:"digest"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatal(err)
	}

	g := K8sGrant{
		Version:        K8sVersion,
		ID:             "req_2A3B4C5D6E7F8G9H",
		Agent:          "assistant",
		Cluster:        "prod",
		APIServer:      "https://api.example.com:6443",
		Namespace:      "aja-lab",
		ServiceAccount: "aja-identities/aja-2A3B4C5D6E7F8G9H",
		Rules: []K8sRule{
			{APIGroup: "", Resource: "pods", Verbs: []string{"delete", "get"}, Names: []string{"web-7d9f"}},
			{APIGroup: "apps", Resource: "deployments", Verbs: []string{"get", "list"}, Names: []string{}},
		},
		TTL:           1800,
		Reason:        "delete one pod and read deployments",
		Created:       1700000000,
		Expires:       1700000600,
		PolicyVersion: 3,
		PolicyRules:   []string{"lab-pods", "lab-read"},
		Decision:      "approve",
	}

	b, digest, err := K8sGrantV3(g, vec.RecipientKey)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != vec.Bytes {
		t.Errorf("v3 bytes:\n got  %s\n want %s", b, vec.Bytes)
	}
	hexDigest, err := hex.DecodeString(vec.Digest)
	if err != nil {
		t.Fatalf("vector digest: %v", err)
	}
	if string(digest) != string(hexDigest) {
		t.Errorf("digest = %x, want %s", digest, vec.Digest)
	}

	// Strict key check: every key is one of the v3 names, no key twice,
	// and the order is the v3 field order (the v2 order, recipient_key
	// last).
	order := strictKeys(t, b)
	// The optional decision/allow_rule/standing_id are omitted unless set;
	// here decision is set, the other two are not.
	wantOrder := []string{}
	for _, k := range v3FieldOrder {
		switch k {
		case "allow_rule", "standing_id":
			continue
		default:
			wantOrder = append(wantOrder, k)
		}
	}
	if strings.Join(order, ",") != strings.Join(wantOrder, ",") {
		t.Errorf("key order = %v, want %v", order, wantOrder)
	}
}

// TestK8sGrantV3OmitsDecision checks that a grant without decision (and
// without allow_rule/standing_id) renders all v3 keys except the optional
// three, still with recipient_key last.
func TestK8sGrantV3OmitsOptionalFields(t *testing.T) {
	g := K8sGrant{
		Version:        K8sVersion,
		ID:             "req_2A3B4C5D6E7F8G9H",
		Agent:          "assistant",
		Cluster:        "prod",
		APIServer:      "https://api.example.com:6443",
		Namespace:      "aja-lab",
		ServiceAccount: "aja-identities/aja-2A3B4C5D6E7F8G9H",
		Rules: []K8sRule{
			{APIGroup: "", Resource: "pods", Verbs: []string{"get"}, Names: []string{"web-7d9f"}},
		},
		TTL:           600,
		Reason:        "read a pod",
		Created:       1700000000,
		Expires:       1700000600,
		PolicyVersion: 1,
		PolicyRules:   []string{"lab-pods"},
	}
	b, _, err := K8sGrantV3(g, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	if err != nil {
		t.Fatal(err)
	}
	order := strictKeys(t, b)
	wantOrder := []string{"version", "id", "agent", "cluster", "api_server", "namespace",
		"service_account", "rbac_rules", "ttl_seconds", "reason", "created_at",
		"approval_expires_at", "policy_version", "rules", "recipient_key"}
	if strings.Join(order, ",") != strings.Join(wantOrder, ",") {
		t.Errorf("key order = %v, want %v", order, wantOrder)
	}
}

func v4TestGrant() K8sGrant {
	return K8sGrant{
		Version: K8sVersion, ID: "req_abc", Agent: "assistant", Cluster: "lab",
		APIServer: "https://k8s.example:6443", Namespace: "aja-lab",
		ServiceAccount: "aja-identities/aja-abc",
		Rules:          []K8sRule{{Resource: "pods", Verbs: []string{"get"}, Names: []string{}}},
		TTL:            600, Reason: "x", Created: 1, Expires: 2, PolicyVersion: 3,
		PolicyRules: []string{"r"}, Decision: "approve",
	}
}

// TestK8sGrantV4 pins the v4 document: version, recipient_key and
// approvals_required last, and approvals_required inside the digested bytes.
func TestK8sGrantV4(t *testing.T) {
	t.Parallel()
	g := v4TestGrant()
	b1, d1, err := K8sGrantV4(g, "KEY", 1)
	if err != nil {
		t.Fatal(err)
	}
	b2, d2, err := K8sGrantV4(g, "KEY", 2)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(b1), `{"version":"aja/k8s-grant/4",`) {
		t.Fatalf("bytes: %s", b1)
	}
	if !strings.HasSuffix(string(b2), `"recipient_key":"KEY","approvals_required":2}`) {
		t.Fatalf("bytes do not end with recipient_key, approvals_required: %s", b2)
	}
	if bytes.Equal(d1, d2) {
		t.Fatal("approvals_required is not in the signed digest")
	}
	sum := sha256.Sum256(b2)
	if !bytes.Equal(sum[:], d2) {
		t.Fatal("digest is not the SHA-256 of the bytes")
	}
	var doc map[string]any
	if err := json.Unmarshal(b2, &doc); err != nil || doc["approvals_required"] != float64(2) {
		t.Fatalf("approvals_required = %v (%v)", doc["approvals_required"], err)
	}
	// v3 has no such field.
	b3, _, err := K8sGrantV3(g, "KEY")
	if err != nil || strings.Contains(string(b3), "approvals_required") {
		t.Fatalf("v3 carries approvals_required: %s (%v)", b3, err)
	}
}

// TestK8sGrantV4Range: approvals_required outside 1..16 is never signed.
func TestK8sGrantV4Range(t *testing.T) {
	t.Parallel()
	for _, n := range []int{-1, 0, 17} {
		if _, _, err := K8sGrantV4(v4TestGrant(), "KEY", n); err == nil {
			t.Fatalf("approvals_required %d accepted", n)
		}
	}
	if _, _, err := K8sGrantV4(v4TestGrant(), "KEY", 16); err != nil {
		t.Fatal(err)
	}
}

// 0.4.5: "*" is not a verb and not a resource, even when the targets list it
// (an old Targets text may). A deny rule compares text, so a requested "*"
// would slip past "delete".
func TestK8sValidateRefusesStar(t *testing.T) {
	v := NewK8sValidator(K8sOptions{
		Clusters: map[string]K8sClusterInfo{"prod": {
			APIServer: "https://api.example.com:6443",
			Namespaces: map[string]map[string][]string{
				"aja-lab": {"pods": {"get", "list", "*"}, "*": {"get"}},
			},
		}},
		MaxTTLSeconds: 3600,
	})
	req := func(resource string, verbs ...string) *K8sRequest {
		return &K8sRequest{
			Cluster: "prod", Namespace: "aja-lab", TTL: 600, TTLSet: true, Reason: "testing",
			Rules: []K8sRuleRequest{{Resource: resource, Verbs: verbs}},
		}
	}
	if err := v.Validate(req("pods", "get")); err != nil {
		t.Fatalf("a named verb: %v", err)
	}
	for _, r := range []*K8sRequest{req("pods", "*"), req("pods", "get", "*"), req("pods", "g*"), req("*", "get"), req("po*", "get")} {
		if err := v.Validate(r); Code(err) != K8sErrBadRequest {
			t.Errorf("%v: code %q, want bad_request", r.Rules, Code(err))
		}
	}
}
