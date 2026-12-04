package trust

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ajahq/aja/operator/internal/passkey"
	"github.com/ajahq/aja/operator/internal/passkey/softkey"
)

const (
	testOrigin = "https://aja.example.com"
	testRPID   = "aja.example.com"
)

var testNow = time.Unix(1700000500, 0)

// approverKey is one generated ES256 approver.
type approverKey struct {
	credentialID string
	spki         string
	key          *ecdsa.PrivateKey
}

func newApprover(t *testing.T, credentialID string) approverKey {
	t.Helper()
	spki, key, err := softkey.NewES256()
	if err != nil {
		t.Fatal(err)
	}
	return approverKey{credentialID: credentialID, spki: spki, key: key}
}

func newConfig(t *testing.T, approvers []approverKey, required int) *Config {
	t.Helper()
	cfg := &Config{
		Cluster:           "prod",
		APIServer:         "https://api.example.com",
		RPID:              testRPID,
		Origin:            testOrigin,
		IdentityNamespace: "aja-identities",
		RequiredApprovals: required,
		MaxTTLSeconds:     3600,
		Namespaces: map[string]map[string][]string{
			"aja-lab": {
				"pods":             {"get", "list", "delete"},
				"pods/log":         {"get"},
				"deployments.apps": {"get", "list", "patch"},
			},
		},
	}
	for _, a := range approvers {
		cfg.Approvers = append(cfg.Approvers, Approver{
			Name:          "approver-" + a.credentialID,
			CredentialID:  a.credentialID,
			PublicKeySPKI: a.spki,
			Alg:           -7,
		})
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("config should be valid: %v", err)
	}
	return cfg
}

// grantDoc builds a grant document within the ceiling.
func grantDoc() *Grant {
	return &Grant{
		Version:        "aja/k8s-grant/4",
		ID:             "req_ab12",
		Agent:          "agent-1",
		Cluster:        "prod",
		APIServer:      "https://api.example.com",
		Namespace:      "aja-lab",
		ServiceAccount: "aja-identities/aja-ab12",
		RBACRules: []Rule{
			{APIGroup: "", Resource: "pods", Verbs: []string{"get", "list"}, Names: []string{"web-0"}},
			{APIGroup: "apps", Resource: "deployments", Verbs: []string{"get"}, Names: []string{"web"}},
		},
		TTLSeconds:        300,
		Reason:            "debug pods",
		CreatedAt:         1700000000,
		ApprovalExpiresAt: 1700001000,
		PolicyVersion:     1,
		Rules:             []string{"lab-pods"},
		Decision:          "approve",
		RecipientKey:      testRecipientKey,
		ApprovalsRequired: 1,
	}
}

// testRecipientKey is a valid X25519 public key (the base point): an all-zero
// key is a low-order point, which Verify rejects.
var testRecipientKey = base64.StdEncoding.EncodeToString(append([]byte{9}, make([]byte, 31)...))

// grantBytes returns a grant document with the given mutations applied.
func grantBytes(t *testing.T, muts ...func(*Grant)) []byte {
	t.Helper()
	g := grantDoc()
	for _, m := range muts {
		m(g)
	}
	b, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func signApprover(t *testing.T, a approverKey, grantBytes []byte) passkey.Assertion {
	t.Helper()
	digest := sha256.Sum256(grantBytes)
	r := softkey.Assert(a.key, a.spki, -7, a.credentialID, digest[:], testOrigin, testRPID, 0x05)
	return passkey.Assertion{
		CredentialID:      r.CredentialID,
		ClientDataJSON:    r.ClientDataJSON,
		AuthenticatorData: r.AuthenticatorData,
		Signature:         r.Signature,
	}
}

// passing returns a grant byte slice and a spec that fully passes verification.
func passing(t *testing.T, approvers []approverKey) ([]byte, Spec) {
	t.Helper()
	b := grantBytes(t)
	spec := Spec{
		Grant:     base64.StdEncoding.EncodeToString(b),
		Approvals: make([]passkey.Assertion, 0, len(approvers)),
	}
	for _, a := range approvers {
		spec.Approvals = append(spec.Approvals, signApprover(t, a, b))
	}
	return b, spec
}

func TestPassingGrant(t *testing.T) {
	a1 := newApprover(t, "cred1")
	a2 := newApprover(t, "cred2")
	cfg := newConfig(t, []approverKey{a1, a2}, 2)
	b, spec := passing(t, []approverKey{a1, a2})
	g, err := Verify(cfg, "req-ab12", spec, testNow)
	if err != nil {
		t.Fatalf("expected passing grant, got %v", err)
	}
	if g.ID != "req_ab12" {
		t.Fatalf("wrong grant id %q", g.ID)
	}
	want := sha256.Sum256(b)
	if g.DigestHex() != hex.EncodeToString(want[:]) {
		t.Fatal("digest mismatch")
	}
	if hex.EncodeToString(g.Bytes()) != hex.EncodeToString(b) {
		t.Fatal("raw bytes mismatch")
	}
}

// Each of checks 1–8 is triggered on its own; the rest pass.
func TestEachCode(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)

	cases := []struct {
		code     string
		mutG     func(*Grant)
		name     string
		flipSpec func(*Spec)
	}{
		{"unsupported_grant_version", func(g *Grant) { g.Version = "aja/k8s-grant/2" }, "", nil},
		// metadata.name is the grant id with "_" replaced by "-": the raw id
		// with "_" is now a mismatch, a different id is a mismatch.
		{"name_mismatch", nil, "req_ab12", nil},
		{"name_mismatch", nil, "req-other", nil},
		{"wrong_cluster", func(g *Grant) { g.Cluster = "staging" }, "", nil},
		{"wrong_cluster", func(g *Grant) { g.ServiceAccount = "aja-identities/aja-other" }, "", nil},
		{"not_human_decision", func(g *Grant) { g.Decision = "pre-approved" }, "", nil},
		{"bad_recipient_key", func(g *Grant) { g.RecipientKey = base64.StdEncoding.EncodeToString(make([]byte, 20)) }, "", nil},
		{"bad_recipient_key", func(g *Grant) { g.RecipientKey = "!!!" }, "", nil},
		{"outside_ceiling", func(g *Grant) { g.Namespace = "other-ns" }, "", nil},
		{"outside_ceiling", func(g *Grant) { g.RBACRules[0].Resource = "secrets" }, "", nil},
		{"outside_ceiling", func(g *Grant) { g.RBACRules[0].Verbs = []string{"create"} }, "", nil},
		{"outside_ceiling", func(g *Grant) {
			g.RBACRules[0].Verbs = []string{"delete"}
			g.RBACRules[0].Names = nil
		}, "", nil},
		{"ttl_too_long", func(g *Grant) { g.TTLSeconds = 7200 }, "", nil},
		{"ttl_too_long", func(g *Grant) { g.TTLSeconds = 30 }, "", nil},
		{"approval_window_expired", func(g *Grant) { g.ApprovalExpiresAt = 1700000400 }, "", nil},
		{"bad_grant", nil, "", func(s *Spec) { s.Grant = "!!!not-base64!!!" }},
	}

	for i, tc := range cases {
		t.Run(tc.code+"/"+tc.name, func(t *testing.T) {
			b, spec := passing(t, []approverKey{a1})
			if tc.mutG != nil {
				var g Grant
				if err := json.Unmarshal(b, &g); err != nil {
					t.Fatal(err)
				}
				tc.mutG(&g)
				b2, err := json.Marshal(g)
				if err != nil {
					t.Fatal(err)
				}
				spec.Grant = base64.StdEncoding.EncodeToString(b2)
				spec.Approvals = []passkey.Assertion{signApprover(t, a1, b2)}
			}
			if tc.flipSpec != nil {
				tc.flipSpec(&spec)
			}
			name := "req-ab12"
			if tc.name != "" {
				name = tc.name
			}
			_, err := Verify(cfg, name, spec, testNow)
			if err == nil {
				t.Fatalf("case %d: expected error %s, got none", i, tc.code)
			}
			if Code(err) != tc.code {
				t.Fatalf("case %d: want code %s, got %s", i, tc.code, Code(err))
			}
		})
	}
}

// signedSpec builds a signed spec for a grant document with the given
// created_at and approval_expires_at.
func signedSpec(t *testing.T, a approverKey, createdAt, expiresAt int64) Spec {
	t.Helper()
	b := grantBytes(t, func(g *Grant) {
		g.CreatedAt = createdAt
		g.ApprovalExpiresAt = expiresAt
	})
	return Spec{
		Grant:     base64.StdEncoding.EncodeToString(b),
		Approvals: []passkey.Assertion{signApprover(t, a, b)},
	}
}

// TestApprovalWindowCap covers the operator's cap on the approval window:
// aja chooses created_at and approval_expires_at, so the operator bounds how
// long one signed grant can be replayed for.
func TestApprovalWindowCap(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	now := testNow.Unix()
	max := int64(cfg.MaxApprovalWindowSeconds)

	t.Run("window_of_max_plus_one_rejected", func(t *testing.T) {
		spec := signedSpec(t, a1, now, now+max+1)
		_, err := Verify(cfg, "req-ab12", spec, testNow)
		if Code(err) != ErrApprovalWindowInvalid {
			t.Fatalf("want %s, got %s", ErrApprovalWindowInvalid, Code(err))
		}
	})
	t.Run("window_of_max_accepted", func(t *testing.T) {
		spec := signedSpec(t, a1, now, now+max)
		if _, err := Verify(cfg, "req-ab12", spec, testNow); err != nil {
			t.Fatalf("window of exactly max must be accepted: %v", err)
		}
	})
	t.Run("expires_equal_to_created_rejected", func(t *testing.T) {
		spec := signedSpec(t, a1, now, now)
		_, err := Verify(cfg, "req-ab12", spec, testNow)
		if Code(err) != ErrApprovalWindowInvalid {
			t.Fatalf("want %s, got %s", ErrApprovalWindowInvalid, Code(err))
		}
	})
	t.Run("expires_before_created_rejected", func(t *testing.T) {
		spec := signedSpec(t, a1, now+10, now)
		_, err := Verify(cfg, "req-ab12", spec, testNow)
		if Code(err) != ErrApprovalWindowInvalid {
			t.Fatalf("want %s, got %s", ErrApprovalWindowInvalid, Code(err))
		}
	})
	t.Run("created_in_the_future_rejected", func(t *testing.T) {
		spec := signedSpec(t, a1, now+301, now+301+600)
		_, err := Verify(cfg, "req-ab12", spec, testNow)
		if Code(err) != ErrApprovalWindowInvalid {
			t.Fatalf("want %s, got %s", ErrApprovalWindowInvalid, Code(err))
		}
	})
	t.Run("created_within_skew_accepted", func(t *testing.T) {
		spec := signedSpec(t, a1, now+300, now+300+600)
		if _, err := Verify(cfg, "req-ab12", spec, testNow); err != nil {
			t.Fatalf("created_at within the clock skew must be accepted: %v", err)
		}
	})
	t.Run("configured_max_is_honoured", func(t *testing.T) {
		small := newConfig(t, []approverKey{a1}, 1)
		small.MaxApprovalWindowSeconds = 600
		if err := small.Validate(); err != nil {
			t.Fatal(err)
		}
		spec := signedSpec(t, a1, now, now+601)
		_, err := Verify(small, "req-ab12", spec, testNow)
		if Code(err) != ErrApprovalWindowInvalid {
			t.Fatalf("want %s, got %s", ErrApprovalWindowInvalid, Code(err))
		}
		spec = signedSpec(t, a1, now, now+600)
		if _, err := Verify(small, "req-ab12", spec, testNow); err != nil {
			t.Fatalf("window of exactly 600 must be accepted: %v", err)
		}
	})
}

// TestApprovalWindowOverflow covers the window check against overflowing
// timestamps: a grant whose created_at is not a plausible unix time must not
// slip through the window check by wrapping the subtraction around.
func TestApprovalWindowOverflow(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	now := testNow.Unix()

	t.Run("created_at_min_int64_rejected", func(t *testing.T) {
		// An expiry ten years ahead: the window is huge, but the
		// subtraction must not wrap around into a small one.
		spec := signedSpec(t, a1, math.MinInt64, now+10*365*24*3600)
		_, err := Verify(cfg, "req-ab12", spec, testNow)
		if Code(err) != ErrApprovalWindowInvalid {
			t.Fatalf("want %s, got %s", ErrApprovalWindowInvalid, Code(err))
		}
	})
	t.Run("created_at_zero_rejected", func(t *testing.T) {
		spec := signedSpec(t, a1, 0, now+600)
		_, err := Verify(cfg, "req-ab12", spec, testNow)
		if Code(err) != ErrApprovalWindowInvalid {
			t.Fatalf("want %s, got %s", ErrApprovalWindowInvalid, Code(err))
		}
	})
	t.Run("created_at_negative_rejected", func(t *testing.T) {
		spec := signedSpec(t, a1, -1, now+600)
		_, err := Verify(cfg, "req-ab12", spec, testNow)
		if Code(err) != ErrApprovalWindowInvalid {
			t.Fatalf("want %s, got %s", ErrApprovalWindowInvalid, Code(err))
		}
	})
	t.Run("expires_max_int64_rejected", func(t *testing.T) {
		// A far future expiry with a normal created_at: the window is far
		// too long.
		spec := signedSpec(t, a1, now, math.MaxInt64)
		_, err := Verify(cfg, "req-ab12", spec, testNow)
		if Code(err) != ErrApprovalWindowInvalid {
			t.Fatalf("want %s, got %s", ErrApprovalWindowInvalid, Code(err))
		}
	})
}

// writeTrustJSON writes the config as a trust.json document, with mutate
// applied to the decoded JSON object, and returns its path.
func writeTrustJSON(t *testing.T, cfg *Config, mutate func(map[string]any)) string {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(doc)
	}
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "trust.json")
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestMaxApprovalWindowConfig covers the configuration field: absent means the
// default, and anything outside 60..86400 fails to load.
func TestMaxApprovalWindowConfig(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)

	t.Run("absent_means_default", func(t *testing.T) {
		path := writeTrustJSON(t, cfg, func(doc map[string]any) {
			delete(doc, "max_approval_window_seconds")
		})
		loaded, err := Load(path)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if loaded.MaxApprovalWindowSeconds != DefaultMaxApprovalWindowSeconds {
			t.Fatalf("max_approval_window_seconds = %d, want %d", loaded.MaxApprovalWindowSeconds, DefaultMaxApprovalWindowSeconds)
		}
	})
	t.Run("zero_means_default", func(t *testing.T) {
		path := writeTrustJSON(t, cfg, func(doc map[string]any) {
			doc["max_approval_window_seconds"] = 0
		})
		loaded, err := Load(path)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if loaded.MaxApprovalWindowSeconds != DefaultMaxApprovalWindowSeconds {
			t.Fatalf("max_approval_window_seconds = %d, want %d", loaded.MaxApprovalWindowSeconds, DefaultMaxApprovalWindowSeconds)
		}
	})
	for _, v := range []int{59, 86401} {
		t.Run(fmt.Sprintf("out_of_range_%d_fails_to_load", v), func(t *testing.T) {
			path := writeTrustJSON(t, cfg, func(doc map[string]any) {
				doc["max_approval_window_seconds"] = v
			})
			if _, err := Load(path); err == nil {
				t.Fatalf("Load must reject max_approval_window_seconds %d", v)
			}
		})
	}
	for _, v := range []int{60, 86400} {
		t.Run(fmt.Sprintf("in_range_%d_loads", v), func(t *testing.T) {
			path := writeTrustJSON(t, cfg, func(doc map[string]any) {
				doc["max_approval_window_seconds"] = v
			})
			loaded, err := Load(path)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if loaded.MaxApprovalWindowSeconds != v {
				t.Fatalf("max_approval_window_seconds = %d, want %d", loaded.MaxApprovalWindowSeconds, v)
			}
		})
	}
}

func TestUnknownCredentialPlusValidApprover(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	b, spec := passing(t, []approverKey{a1})
	unknown := newApprover(t, "credX")
	spec.Approvals = append(spec.Approvals, signApprover(t, unknown, b))
	if _, err := Verify(cfg, "req-ab12", spec, testNow); err != nil {
		t.Fatalf("unknown credential plus one valid approver should pass: %v", err)
	}
}

func TestSameApproverCountsOnce(t *testing.T) {
	a1 := newApprover(t, "cred1")
	// Two assertions from the same approver name with
	// required_approvals 2. The config is invalid (required exceeds distinct
	// approvers), so it is constructed directly and Verify is exercised
	// directly: the two assertions still count as one approver.
	cfg := newConfig(t, []approverKey{a1}, 1)
	cfg.RequiredApprovals = 2
	b, spec := passing(t, []approverKey{a1})
	spec.Approvals = append(spec.Approvals, signApprover(t, a1, b))
	_, err := Verify(cfg, "req-ab12", spec, testNow)
	if err == nil {
		t.Fatal("expected not_enough_approvals")
	}
	if Code(err) != ErrNotEnoughApprovals {
		t.Fatalf("want %s, got %s", ErrNotEnoughApprovals, Code(err))
	}
}

func TestTwoDistinctApproversPass(t *testing.T) {
	a1 := newApprover(t, "cred1")
	a2 := newApprover(t, "cred2")
	cfg := newConfig(t, []approverKey{a1, a2}, 2)
	_, spec := passing(t, []approverKey{a1, a2})
	if _, err := Verify(cfg, "req-ab12", spec, testNow); err != nil {
		t.Fatalf("two distinct approvers with 2 required should pass: %v", err)
	}
}

func TestAnyByteFlipFails(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	b, spec := passing(t, []approverKey{a1})
	for i := range b {
		orig := b[i]
		b[i] = orig ^ 0x01
		flipped := append([]byte(nil), b...)
		b[i] = orig
		s := Spec{
			Grant:     base64.StdEncoding.EncodeToString(flipped),
			Approvals: spec.Approvals, // still signed over the original digest
		}
		if _, err := Verify(cfg, "req-ab12", s, testNow); err == nil {
			t.Fatalf("byte %d: flipping the byte made Verify pass", i)
		}
	}
}

func TestConfigValidation(t *testing.T) {
	a1 := newApprover(t, "cred1")
	a2 := newApprover(t, "cred2")
	valid := func() *Config {
		return newConfig(t, []approverKey{a1, a2}, 1)
	}

	t.Run("required_approvals_zero", func(t *testing.T) {
		cfg := valid()
		cfg.RequiredApprovals = 0
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected error for required_approvals 0")
		}
	})
	t.Run("required_approvals_exceeds_distinct", func(t *testing.T) {
		cfg := valid()
		cfg.RequiredApprovals = 3
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected error for required_approvals > distinct approvers")
		}
	})
	t.Run("bad_key", func(t *testing.T) {
		cfg := valid()
		cfg.Approvers[0].PublicKeySPKI = "!!!not-base64!!!"
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected error for bad key")
		}
	})
	t.Run("max_ttl_seconds_30", func(t *testing.T) {
		cfg := valid()
		cfg.MaxTTLSeconds = 30
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected error for max_ttl_seconds 30")
		}
	})
	t.Run("empty_namespaces", func(t *testing.T) {
		cfg := valid()
		cfg.Namespaces = map[string]map[string][]string{}
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected error for empty namespaces")
		}
	})
}

func TestLoad(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "trust.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Cluster != cfg.Cluster || loaded.RequiredApprovals != cfg.RequiredApprovals {
		t.Fatalf("loaded config mismatch: %+v", loaded)
	}
	// an invalid config file must be rejected at load
	if err := os.WriteFile(path, []byte(`{"required_approvals":0}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load should reject an invalid config")
	}
}

// TestRealShapedGrant decodes the exact grant document shape aja produces
// (policy_version as a JSON number, rules as an array of strings) and
// verifies it.
func TestRealShapedGrant(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)

	recipient := make([]byte, 32)
	copy(recipient, []byte("0123456789abcdef0123456789abcdef"))
	recipientKey := base64.StdEncoding.EncodeToString(recipient)
	doc := `{"version":"aja/k8s-grant/4","id":"req_abc","agent":"assistant","cluster":"prod","api_server":"https://api.example.com","namespace":"aja-lab","service_account":"aja-identities/aja-abc","rbac_rules":[{"api_group":"","resource":"pods","verbs":["delete"],"names":["web-7d9f"]}],"ttl_seconds":600,"reason":"r","created_at":1700000000,"approval_expires_at":1700000600,"policy_version":1,"rules":["lab-pods"],"decision":"approve","recipient_key":"` + recipientKey + `","approvals_required":1}`

	b := []byte(doc)
	assertion := signApprover(t, a1, b)

	spec := Spec{
		Grant:     base64.StdEncoding.EncodeToString(b),
		Approvals: []passkey.Assertion{assertion},
	}
	g, err := Verify(cfg, "req-abc", spec, testNow)
	if err != nil {
		t.Fatalf("real-shaped grant should verify, got %v", err)
	}
	if g.PolicyVersion != 1 {
		t.Fatalf("policy_version = %v, want 1", g.PolicyVersion)
	}
	if len(g.Rules) != 1 || g.Rules[0] != "lab-pods" {
		t.Fatalf("rules = %v, want [lab-pods]", g.Rules)
	}
	want := sha256.Sum256(b)
	if g.DigestHex() != hex.EncodeToString(want[:]) {
		t.Fatal("digest mismatch")
	}
}

// TestStrictKeys covers the strict-decoding rules: case-sensitive, duplicate
// and unknown keys are all rejected.
func TestStrictKeys(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)

	b, spec := passing(t, []approverKey{a1})

	mustFail := func(t *testing.T, raw string) {
		t.Helper()
		s := Spec{
			Grant:     base64.StdEncoding.EncodeToString([]byte(raw)),
			Approvals: spec.Approvals,
		}
		_, err := Verify(cfg, "req-ab12", s, testNow)
		if err == nil {
			t.Fatalf("expected bad_grant for %s", raw)
		}
		if Code(err) != ErrBadGrant {
			t.Fatalf("want %s, got %s (for %s)", ErrBadGrant, Code(err), raw)
		}
	}

	t.Run("upper_case_duplicate_namespace", func(t *testing.T) {
		var g Grant
		if err := json.Unmarshal(b, &g); err != nil {
			t.Fatal(err)
		}
		g.Namespace = "kube-system"
		raw, err := json.Marshal(g)
		if err != nil {
			t.Fatal(err)
		}
		// insert a second, different-case key after the first namespace key
		i := bytes.Index(raw, []byte(`"namespace":"kube-system"`))
		if i < 0 {
			t.Fatal("namespace key not found")
		}
		end := i + len(`"namespace":"kube-system"`)
		inj := append([]byte(nil), raw...)
		inj = append(inj[:end], append([]byte(`,"NAMESPACE":"aja-lab"`), inj[end:]...)...)
		mustFail(t, string(inj))
	})

	t.Run("duplicate_namespace", func(t *testing.T) {
		var g Grant
		if err := json.Unmarshal(b, &g); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(g)
		if err != nil {
			t.Fatal(err)
		}
		i := bytes.Index(raw, []byte(`"namespace":"aja-lab"`))
		if i < 0 {
			t.Fatal("namespace key not found")
		}
		end := i + len(`"namespace":"aja-lab"`)
		inj := append([]byte(nil), raw...)
		inj = append(inj[:end], append([]byte(`,"namespace":"other"`), inj[end:]...)...)
		mustFail(t, string(inj))
	})

	t.Run("unknown_top_level_key", func(t *testing.T) {
		var g Grant
		if err := json.Unmarshal(b, &g); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(g)
		if err != nil {
			t.Fatal(err)
		}
		mustFail(t, string(append(raw[:len(raw)-1], []byte(`,"extra":1}`)...)))
	})

	t.Run("unknown_key_in_rule", func(t *testing.T) {
		var g Grant
		if err := json.Unmarshal(b, &g); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(g)
		if err != nil {
			t.Fatal(err)
		}
		i := bytes.Index(raw, []byte(`"names":["web-0"]}`))
		if i < 0 {
			t.Fatal("names key not found")
		}
		end := i + len(`"names":["web-0"]`)
		inj := append([]byte(nil), raw...)
		inj = append(inj[:end], append([]byte(`,"weird":1`), inj[end:]...)...)
		mustFail(t, string(inj))
	})

	t.Run("duplicate_verbs_in_rule", func(t *testing.T) {
		var g Grant
		if err := json.Unmarshal(b, &g); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(g)
		if err != nil {
			t.Fatal(err)
		}
		i := bytes.Index(raw, []byte(`"verbs":["get","list"]`))
		if i < 0 {
			t.Fatal("verbs key not found")
		}
		end := i + len(`"verbs":["get","list"]`)
		inj := append([]byte(nil), raw...)
		inj = append(inj[:end], append([]byte(`,"verbs":["get"]`), inj[end:]...)...)
		mustFail(t, string(inj))
	})

	// Shapes the strict parser must refuse: each replaces one fragment of
	// the passing document.
	for name, rep := range map[string][2]string{
		"trailing_object":      {`"approvals_required":1}`, `"approvals_required":1}{}`},
		"trailing_garbage":     {`"approvals_required":1}`, `"approvals_required":1} x`},
		"top_level_array":      {`{"version"`, `[{"version"`},
		"rbac_rules_object":    {`"rbac_rules":[`, `"rbac_rules":{"a":[`},
		"rbac_rules_null":      {`"rbac_rules":[{"api_group":"","resource":"pods","verbs":["get","list"],"names":["web-0"]},{"api_group":"apps","resource":"deployments","verbs":["get"],"names":["web"]}]`, `"rbac_rules":null`},
		"rule_not_object":      {`"rbac_rules":[{`, `"rbac_rules":[1,{`},
		"rule_upper_case_key":  {`"resource":"pods"`, `"Resource":"pods"`},
		"rule_missing_close":   {`"names":["web"]}]`, `"names":["web"]]`},
		"duplicate_rbac_rules": {`"rbac_rules":[`, `"rbac_rules":[],"rbac_rules":[`},
		"case_variant_top_key": {`"ttl_seconds"`, `"TTL_seconds"`},
	} {
		t.Run(name, func(t *testing.T) {
			if !bytes.Contains(b, []byte(rep[0])) {
				t.Fatalf("fragment %s not in %s", rep[0], b)
			}
			bad := bytes.Replace(b, []byte(rep[0]), []byte(rep[1]), 1)
			if strictKeys(bad) == nil {
				t.Fatalf("strictKeys accepted %s", bad)
			}
			mustFail(t, string(bad))
		})
	}
	if err := strictKeys(b); err != nil {
		t.Fatalf("strictKeys refused the passing document: %v", err)
	}
	// A number out of float64 range is refused by strictKeys itself, also
	// inside an array.
	for _, rep := range [][2]string{{`"ttl_seconds":300`, `"ttl_seconds":1e999`}, {`"rules":["lab-pods"]`, `"rules":[1e999]`}} {
		bad := bytes.Replace(b, []byte(rep[0]), []byte(rep[1]), 1)
		if bytes.Equal(bad, b) {
			t.Fatalf("fragment %s not in %s", rep[0], b)
		}
		if strictKeys(bad) == nil {
			t.Fatalf("strictKeys accepted %s", bad)
		}
		mustFail(t, string(bad))
	}
	// Nesting deeper than the encoding/json limit is refused by strictKeys
	// itself, as the old parser did.
	// 10000 nested arrays as a value is exactly one level past the limit; a
	// token walk alone accepts it.
	deep := bytes.Replace(b, []byte(`"reason":"debug pods"`), []byte(`"reason":`+strings.Repeat("[", 10000)+strings.Repeat("]", 10000)), 1)
	if bytes.Equal(deep, b) {
		t.Fatal("reason fragment not found")
	}
	if strictKeys(deep) == nil {
		t.Fatal("strictKeys accepted nesting deeper than 10000")
	}
	mustFail(t, string(deep))
}

// TestCeilingRequiresRules covers the rule checks added to outside_ceiling:
// no rules, a rule with no verbs, and a rule with an empty resource.
func TestCeilingRequiresRules(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)

	b, _ := passing(t, []approverKey{a1})

	cases := []struct {
		name string
		mutG func() []byte
	}{
		{"no_rules", func() []byte {
			var g Grant
			if err := json.Unmarshal(b, &g); err != nil {
				t.Fatal(err)
			}
			g.RBACRules = []Rule{}
			raw2, err := json.Marshal(g)
			if err != nil {
				t.Fatal(err)
			}
			return raw2
		}},
		{"no_verbs", func() []byte {
			var g Grant
			if err := json.Unmarshal(b, &g); err != nil {
				t.Fatal(err)
			}
			g.RBACRules[0].Verbs = []string{}
			raw2, err := json.Marshal(g)
			if err != nil {
				t.Fatal(err)
			}
			return raw2
		}},
		{"empty_resource", func() []byte {
			var g Grant
			if err := json.Unmarshal(b, &g); err != nil {
				t.Fatal(err)
			}
			g.RBACRules[0].Resource = ""
			raw2, err := json.Marshal(g)
			if err != nil {
				t.Fatal(err)
			}
			return raw2
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, spec := passing(t, []approverKey{a1})
			b2 := tc.mutG()
			spec.Grant = base64.StdEncoding.EncodeToString(b2)
			spec.Approvals = []passkey.Assertion{signApprover(t, a1, b2)}
			if _, err := Verify(cfg, "req-ab12", spec, testNow); err == nil {
				t.Fatalf("expected outside_ceiling, got none")
			} else if Code(err) != ErrOutsideCeiling {
				t.Fatalf("want %s, got %s", ErrOutsideCeiling, Code(err))
			}
		})
	}
}

// TestConfigValidationExtra covers the additional Validate rules.
func TestConfigValidationExtra(t *testing.T) {
	a1 := newApprover(t, "cred1")
	valid := func() *Config {
		return newConfig(t, []approverKey{a1}, 1)
	}

	t.Run("empty_cluster", func(t *testing.T) {
		cfg := valid()
		cfg.Cluster = ""
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected error for empty cluster")
		}
	})
	t.Run("empty_rp_id", func(t *testing.T) {
		cfg := valid()
		cfg.RPID = ""
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected error for empty rp_id")
		}
	})
	t.Run("empty_origin", func(t *testing.T) {
		cfg := valid()
		cfg.Origin = ""
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected error for empty origin")
		}
	})
	t.Run("origin_not_https", func(t *testing.T) {
		cfg := valid()
		cfg.Origin = "http://aja.example.com"
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected error for non-https origin")
		}
	})
	t.Run("empty_identity_namespace", func(t *testing.T) {
		cfg := valid()
		cfg.IdentityNamespace = ""
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected error for empty identity_namespace")
		}
	})
	t.Run("wildcard_resource", func(t *testing.T) {
		cfg := valid()
		cfg.Namespaces["aja-lab"] = map[string][]string{"*": {"get"}}
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected error for wildcard resource")
		}
	})
	t.Run("wildcard_verb", func(t *testing.T) {
		cfg := valid()
		cfg.Namespaces["aja-lab"] = map[string][]string{"pods": {"*"}}
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected error for wildcard verb")
		}
	})
	t.Run("namespace_no_resources", func(t *testing.T) {
		cfg := valid()
		cfg.Namespaces["aja-lab"] = map[string][]string{}
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected error for namespace with no resources")
		}
	})
	t.Run("duplicate_credential_id", func(t *testing.T) {
		cfg := newConfig(t, []approverKey{a1}, 1)
		dup := Approver{
			Name:          "approver-dup",
			CredentialID:  a1.credentialID,
			PublicKeySPKI: a1.spki,
			Alg:           -7,
		}
		cfg.Approvers = append(cfg.Approvers, dup)
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected error for duplicate credential_id")
		}
	})
}
