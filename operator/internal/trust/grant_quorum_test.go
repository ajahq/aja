package trust

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/ajahq/aja/operator/internal/passkey"
)

// specFor signs the grant (with the given mutations) with each approver.
func specFor(t *testing.T, approvers []approverKey, muts ...func(*Grant)) Spec {
	t.Helper()
	b := grantBytes(t, muts...)
	spec := Spec{Grant: base64.StdEncoding.EncodeToString(b)}
	for _, a := range approvers {
		spec.Approvals = append(spec.Approvals, signApprover(t, a, b))
	}
	return spec
}

// M1: the quorum is max(config required_approvals, grant approvals_required).
func TestQuorumIsMaxOfConfigAndGrant(t *testing.T) {
	a1, a2, a3 := newApprover(t, "cred1"), newApprover(t, "cred2"), newApprover(t, "cred3")
	all := []approverKey{a1, a2, a3}
	grantNeeds := func(n int) func(*Grant) { return func(g *Grant) { g.ApprovalsRequired = n } }

	cases := []struct {
		name    string
		cfgReq  int
		grant   int
		signers []approverKey
		want    string // "" = issued
	}{
		{"one_sig_grant_says_two_refused", 1, 2, []approverKey{a1}, ErrNotEnoughApprovals},
		{"two_sigs_grant_says_two_issued", 1, 2, []approverKey{a1, a2}, ""},
		{"config_higher_than_grant_wins", 2, 1, []approverKey{a1}, ErrNotEnoughApprovals},
		{"config_higher_two_sigs_issued", 2, 1, []approverKey{a1, a2}, ""},
		{"grant_higher_than_config_two_sigs_refused", 2, 3, []approverKey{a1, a2}, ErrNotEnoughApprovals},
		{"three_sigs_grant_three", 1, 3, all, ""},
		{"grant_one_config_one", 1, 1, []approverKey{a1}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := newConfig(t, all, tc.cfgReq)
			spec := specFor(t, tc.signers, grantNeeds(tc.grant))
			_, err := Verify(cfg, "req-ab12", spec, testNow)
			if Code(err) != tc.want || (tc.want == "" && err != nil) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}

// The same approver signing twice does not count twice against the grant's quorum.
func TestGrantQuorumCountsDistinctApprovers(t *testing.T) {
	a1, a2 := newApprover(t, "cred1"), newApprover(t, "cred2")
	cfg := newConfig(t, []approverKey{a1, a2}, 1)
	spec := specFor(t, []approverKey{a1, a1}, func(g *Grant) { g.ApprovalsRequired = 2 })
	if _, err := Verify(cfg, "req-ab12", spec, testNow); Code(err) != ErrNotEnoughApprovals {
		t.Fatalf("want not_enough_approvals, got %v", err)
	}
}

func TestApprovalsRequiredBounds(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	for _, n := range []int{0, -1, 17, 1000} {
		spec := specFor(t, []approverKey{a1}, func(g *Grant) { g.ApprovalsRequired = n })
		if _, err := Verify(cfg, "req-ab12", spec, testNow); Code(err) != ErrBadGrant {
			t.Fatalf("approvals_required %d: want bad_grant, got %v", n, err)
		}
	}
	// 16 is in range (the quorum then fails, not the bound).
	spec := specFor(t, []approverKey{a1}, func(g *Grant) { g.ApprovalsRequired = 16 })
	if _, err := Verify(cfg, "req-ab12", spec, testNow); Code(err) != ErrNotEnoughApprovals {
		t.Fatalf("approvals_required 16: want not_enough_approvals, got %v", err)
	}
}

// A grant without the field (an aja/k8s-grant/3 document, or a /4 one missing
// it) is refused, and v3 is refused whatever else it carries. A v3 grant is
// refused for its version; a /4 one missing the field is a malformed grant.
func TestV3AndMissingFieldRefused(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	spec := specFor(t, []approverKey{a1}, func(g *Grant) { g.Version = "aja/k8s-grant/3" })
	if _, err := Verify(cfg, "req-ab12", spec, testNow); Code(err) != ErrUnsupportedVersion {
		t.Fatalf("v3: want unsupported_grant_version, got %v", err)
	}
	doc := `{"version":"aja/k8s-grant/4","id":"req_ab12","agent":"a","cluster":"prod","api_server":"https://api.example.com","namespace":"aja-lab","service_account":"aja-identities/aja-ab12","rbac_rules":[{"api_group":"","resource":"pods","verbs":["get"],"names":[]}],"ttl_seconds":300,"reason":"r","created_at":1700000000,"approval_expires_at":1700001000,"policy_version":1,"rules":[],"decision":"approve","recipient_key":"` + testRecipientKey + `"}`
	spec = Spec{Grant: base64.StdEncoding.EncodeToString([]byte(doc))}
	spec.Approvals = []passkey.Assertion{signApprover(t, a1, []byte(doc))}
	if _, err := Verify(cfg, "req-ab12", spec, testNow); Code(err) != ErrBadGrant {
		t.Fatalf("missing approvals_required: want bad_grant, got %v", err)
	}
}

// L2: grant.api_server must be this cluster's.
func TestAPIServerMustMatch(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	for _, bad := range []string{"https://other.example.com", "", "http://api.example.com", "https://api.example.com:6443"} {
		spec := specFor(t, []approverKey{a1}, func(g *Grant) { g.APIServer = bad })
		if _, err := Verify(cfg, "req-ab12", spec, testNow); Code(err) != ErrBadGrant {
			t.Fatalf("api_server %q: want bad_grant, got %v", bad, err)
		}
	}
	// A trailing slash is not a different server.
	spec := specFor(t, []approverKey{a1}, func(g *Grant) { g.APIServer = "https://api.example.com/" })
	if _, err := Verify(cfg, "req-ab12", spec, testNow); err != nil {
		t.Fatalf("trailing slash: %v", err)
	}
}

func TestAPIServerConfigRequired(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	cfg.APIServer = ""
	if err := cfg.Validate(); err == nil {
		t.Fatal("empty api_server must be refused")
	}
	cfg.APIServer = "http://api.example.com"
	if err := cfg.Validate(); err == nil {
		t.Fatal("non-https api_server must be refused")
	}
}

// L5: approver entries are schema-checked.
func TestApproverSchema(t *testing.T) {
	a1, a2 := newApprover(t, "cred1"), newApprover(t, "cred2")
	mk := func() *Config { return newConfig(t, []approverKey{a1, a2}, 1) }

	cfg := mk()
	cfg.Approvers[0].Name = ""
	if err := cfg.Validate(); err == nil {
		t.Fatal("empty approver name must be refused")
	}
	cfg = mk()
	cfg.Approvers[0].Name = "  "
	if err := cfg.Validate(); err == nil {
		t.Fatal("blank approver name must be refused")
	}
	for _, id := range []string{"", "has space", "bad/slash", "pad==", strings.Repeat("a", 1401)} {
		cfg = mk()
		cfg.Approvers[1].CredentialID = id
		if err := cfg.Validate(); err == nil {
			t.Fatalf("credential_id %q must be refused", id)
		}
	}
	// One person with two passkeys (same name, different credentials) is fine.
	cfg = mk()
	cfg.Approvers[1].Name = cfg.Approvers[0].Name
	if err := cfg.Validate(); err != nil {
		t.Fatalf("same name on two credentials must stay valid: %v", err)
	}
}
