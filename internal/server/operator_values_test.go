package server_test

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ajahq/aja/internal/passkey"
	"github.com/ajahq/aja/internal/passkey/softkey"
	"github.com/ajahq/aja/internal/policy"
	"github.com/ajahq/aja/internal/server"
)

// opvPasskey makes a stored passkey of a person with a fresh key.
func opvPasskey(t *testing.T, person, name, credID string) passkey.Passkey {
	t.Helper()
	spki, _, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	return passkey.Passkey{Person: person, Name: name, CredentialID: credID, PublicKeySPKI: spki, Alg: -8, SignCount: 7}
}

func opvTargets(mode string) *policy.TargetsDoc {
	return &policy.TargetsDoc{Clusters: []policy.K8sClusterTarget{
		{Name: "prod", API: "https://prod.example.com:6443", Mode: mode, IdentityNamespace: "aja-identities"},
		{Name: "lab", API: "https://lab.example.com:6443", Mode: "direct"},
	}}
}

func opvRule(name, cluster, decision string, approvers []string, approvals int) policy.Rule {
	return policy.Rule{
		Name: name, Decision: decision, Agents: []string{"*"},
		K8s:       &policy.K8sPolicy{Cluster: cluster, Namespaces: []string{"apps"}, Resources: []string{"pods"}, Verbs: []string{"get"}},
		Approvers: approvers, Approvals: approvals, MaxTTLSeconds: 3600,
	}
}

func opvPolicy(rules ...policy.Rule) *policy.Policy {
	return &policy.Policy{
		Groups: []policy.Group{
			{Name: "ops", Members: []string{"alice", "bob", "carol"}, Agents: []string{"bot"}},
			{Name: "sec", Members: []string{"alice", "dave"}},
			{Name: "other", Members: []string{"erin"}},
		},
		Roles: &policy.Roles{Owners: []string{"gracie"}},
		Rules: rules,
	}
}

// opvExport is server.OperatorValues without the warnings, which are also in
// the text.
func opvExport(in server.OperatorValuesInput) (string, error) {
	out, _, err := server.OperatorValues(in)
	return out, err
}

func opvInput(p *policy.Policy, pks ...passkey.Passkey) server.OperatorValuesInput {
	return server.OperatorValuesInput{
		Cluster: "prod", Targets: opvTargets("operator"), Policy: p, Passkeys: pks,
		BootstrapPerson: "alice", RPID: "aja.example.com", Origin: "https://aja.example.com",
	}
}

// approverNames returns the "name:" lines of the approvers in the YAML.
func approverNames(yaml string) []string {
	var out []string
	for _, l := range strings.Split(yaml, "\n") {
		if strings.HasPrefix(l, "    - name: ") {
			out = append(out, strings.Trim(strings.TrimPrefix(l, "    - name: "), `"`))
		}
	}
	return out
}

func TestOperatorValuesApproverSet(t *testing.T) {
	t.Parallel()
	alice1 := opvPasskey(t, "alice", "laptop", "cred-alice-1")
	alice2 := opvPasskey(t, "alice", "phone", "cred-alice-2")
	bob := opvPasskey(t, "bob", "key", "cred-bob")
	dave := opvPasskey(t, "dave", "key", "cred-dave")
	erin := opvPasskey(t, "erin", "key", "cred-erin") // approves for another cluster only
	gracie := opvPasskey(t, "gracie", "key", "cred-gracie")
	// carol has no passkey. bot is an agent: it has no passkey and is no person.
	pol := opvPolicy(
		opvRule("prod-ops", "prod", "", []string{"ops", "sec"}, 2),
		opvRule("lab-other", "lab", "", []string{"other"}, 1),
	)
	out, err := opvExport(opvInput(pol, dave, gracie, erin, alice2, bob, alice1))
	if err != nil {
		t.Fatal(err)
	}
	// alice is in two teams and has two passkeys: two entries, one per passkey.
	// carol has no passkey, bot is an agent, erin approves for another cluster,
	// gracie is an owner but no approver of a rule for this cluster.
	got := strings.Join(approverNames(out), ",")
	if want := "alice,alice,bob,dave"; got != want {
		t.Fatalf("approvers = %s, want %s\n%s", got, want, out)
	}
	for _, bad := range []string{"carol", "bot", "agent:", "erin", "gracie"} {
		if strings.Contains(out, "name: \""+bad) || strings.Contains(out, "agent:") {
			t.Errorf("%q must not be an approver:\n%s", bad, out)
		}
	}
	for _, want := range []string{
		`cluster: "prod"`, `api_server: "https://prod.example.com:6443"`, `rp_id: "aja.example.com"`,
		`origin: "https://aja.example.com"`, `identity_namespace: "aja-identities"`, "required_approvals: 2",
		`credential_id: "cred-alice-1"`, `credential_id: "cred-alice-2"`, "alg: -8",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	// Public keys only: nothing else of the stored passkey is in the text.
	for _, secret := range []string{"sign_count", "created_at", "last_used_at"} {
		if strings.Contains(out, secret) {
			t.Errorf("%q must not be in the export", secret)
		}
	}
	// The same input gives the same text whatever the order of the passkeys.
	again, _ := opvExport(opvInput(pol, alice1, alice2, bob, dave, gracie, erin))
	if again != out {
		t.Errorf("the export depends on the order of the passkeys")
	}
}

// Role entries of an approver list (role:owner, role:admin) stand for people.
func TestOperatorValuesRoleApprovers(t *testing.T) {
	t.Parallel()
	gracie := opvPasskey(t, "gracie", "key", "cred-gracie")
	bob := opvPasskey(t, "bob", "key", "cred-bob")
	out, err := opvExport(opvInput(opvPolicy(opvRule("prod-owner", "prod", "", []string{"role:owner"}, 1)), gracie, bob))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(approverNames(out), ","); got != "gracie" {
		t.Fatalf("approvers = %s, want gracie\n%s", got, out)
	}
}

// An allow rule never approves in operator mode and a deny rule approves
// nothing: their approver lists do not make anyone an approver.
func TestOperatorValuesIgnoresAllowAndDenyRules(t *testing.T) {
	t.Parallel()
	bob := opvPasskey(t, "bob", "key", "cred-bob")
	dave := opvPasskey(t, "dave", "key", "cred-dave")
	pol := opvPolicy(
		opvRule("prod-ops", "prod", "", []string{"ops"}, 1),
		opvRule("prod-allow", "prod", "allow", []string{"sec"}, 1),
		opvRule("prod-deny", "prod", "deny", []string{"sec"}, 1),
	)
	out, err := opvExport(opvInput(pol, bob, dave))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(approverNames(out), ","); got != "bob" {
		t.Fatalf("approvers = %s, want bob\n%s", got, out)
	}
}

// A passkey that names no person belongs to the bootstrap person.
func TestOperatorValuesBootstrapPersonOwnsUnnamedPasskeys(t *testing.T) {
	t.Parallel()
	old := opvPasskey(t, "", "old key", "cred-old")
	out, err := opvExport(opvInput(opvPolicy(opvRule("prod-ops", "prod", "", []string{"ops"}, 1)), old))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(approverNames(out), ","); got != "alice" {
		t.Fatalf("approvers = %s, want alice (the bootstrap person)\n%s", got, out)
	}
}

// required_approvals is the smallest number a rule for the cluster asks for;
// with no rule it is left out and the text says why. No approver with a passkey
// gives an empty list and a comment, not an invented key.
func TestOperatorValuesRequiredApprovalsAndEmptyCases(t *testing.T) {
	t.Parallel()
	bob := opvPasskey(t, "bob", "key", "cred-bob")
	alice := opvPasskey(t, "alice", "key", "cred-alice")
	pol := opvPolicy(
		opvRule("strict", "prod", "", []string{"ops"}, 3),
		opvRule("loose", "prod", "", []string{"sec"}, 1),
	)
	out, err := opvExport(opvInput(pol, bob, alice))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "required_approvals: 3\n") {
		t.Errorf("want the largest number, 3:\n%s", out)
	}

	out, err = opvExport(opvInput(opvPolicy(opvRule("lab-only", "lab", "", []string{"ops"}, 1)), bob))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "required_approvals:") && !strings.Contains(out, "# required_approvals is left out") {
		t.Errorf("no rule covers the cluster: required_approvals must be left out with a comment:\n%s", out)
	}
	if !strings.Contains(out, "approvers: []") || strings.Contains(out, "credential_id") {
		t.Errorf("nobody can approve: want an empty list:\n%s", out)
	}

	// More approvals needed than people with a passkey: the text warns.
	out, _ = opvExport(opvInput(opvPolicy(opvRule("strict", "prod", "", []string{"ops"}, 3)), bob))
	if !strings.Contains(out, "WARNING: 3 approvals are needed but only 1 people") {
		t.Errorf("want a warning:\n%s", out)
	}
}

func TestOperatorValuesErrors(t *testing.T) {
	t.Parallel()
	in := opvInput(opvPolicy())
	in.Cluster = "nope"
	if _, err := opvExport(in); !errors.Is(err, server.ErrOperatorValuesUnknownCluster) {
		t.Errorf("unknown cluster: err = %v", err)
	}
	in.Cluster = "lab"
	if _, err := opvExport(in); !errors.Is(err, server.ErrOperatorValuesNotOperator) {
		t.Errorf("direct-mode cluster: err = %v", err)
	}
}

// A name typed by a person cannot add a YAML line: the names are quoted, and
// the comment holds one line.
func TestOperatorValuesQuotesNames(t *testing.T) {
	t.Parallel()
	pk := opvPasskey(t, "bob", "evil\nrequired_approvals: 9\n- name: \"x", "cred-bob")
	out, err := opvExport(opvInput(opvPolicy(opvRule("prod-ops", "prod", "", []string{"ops"}, 1)), pk))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(out, "\n") {
		if tl := strings.TrimSpace(l); strings.HasPrefix(tl, "required_approvals: 9") || (strings.HasPrefix(tl, "- name:") && !strings.HasPrefix(l, "    - name: \"bob\"")) {
			t.Fatalf("a passkey name changed the document, line %q:\n%s", l, out)
		}
	}
}

// opvServer builds the roles test server with two operator-mode clusters and
// one direct-mode cluster, a second passkey for alice and a passkey for dave.
func opvServer(t *testing.T) (*rolesEnv, http.Handler) {
	t.Helper()
	const pol = `group "ops" {
  members = ["gracie", "alice", "carol"]
}

group "sec" {
  members = ["alice", "bob"]
}

group "later" {
  members = ["dave"]
}

roles {
  owners = ["gracie"]
  admins = ["alice"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
  two_person       = false
}

rule "prod-pods" {
  agents = ["*"]
  k8s {
    cluster    = "prod"
    namespaces = ["apps"]
    resources  = ["pods"]
    verbs      = ["get"]
  }
  max_ttl   = "1h"
  approvers = ["ops", "sec"]
  approvals = 2
}

rule "stage-pods" {
  agents = ["*"]
  k8s {
    cluster    = "stage"
    namespaces = ["apps"]
    resources  = ["pods"]
    verbs      = ["get"]
  }
  max_ttl   = "1h"
  approvers = ["later"]
}
`
	e := rolesSetupWith(t, pol, "", func(cfg map[string]any, dir string) {
		tlsSrv := httptest.NewUnstartedServer(http.NotFoundHandler())
		tlsSrv.TLS = &tls.Config{}
		tlsSrv.StartTLS()
		t.Cleanup(tlsSrv.Close)
		caPath := filepath.Join(dir, "cluster-ca.crt")
		if err := os.WriteFile(caPath, pemEncodeCert(tlsSrv.Certificate().Raw), 0600); err != nil {
			t.Fatal(err)
		}
		tokenFile := filepath.Join(dir, "secrets", "targets", "issuer-token")
		_ = os.MkdirAll(filepath.Dir(tokenFile), 0700)
		if err := os.WriteFile(tokenFile, []byte("issuer-token\n"), 0600); err != nil {
			t.Fatal(err)
		}
		cl := func(mode string) map[string]any {
			return map[string]any{
				"api_server": tlsSrv.URL, "ca_file": caPath, "token_file": tokenFile,
				"identity_namespace": "aja-identities", "mode": mode,
				"namespaces": map[string]any{"apps": map[string]any{"resources": map[string]any{"pods": []string{"get"}}}},
			}
		}
		cfg["clusters"] = map[string]any{"prod": cl("operator"), "stage": cl("operator"), "lab": cl("direct")}
		// The policy file carries the rules for the clusters of this config.
		var pks []map[string]any
		raw, _ := os.ReadFile(filepath.Join(dir, "passkeys.json"))
		if err := json.Unmarshal(raw, &pks); err != nil {
			t.Fatal(err)
		}
		for _, extra := range []struct{ person, cred string }{{"alice", "cred--_-alice-second"}, {"dave", "cred--_-dave"}} {
			spki, _, err := softkey.NewEd25519()
			if err != nil {
				t.Fatal(err)
			}
			pks = append(pks, map[string]any{"person": extra.person, "name": extra.person + "-second", "credential_id": extra.cred, "public_key_spki": spki, "alg": -8, "created_at": 2})
		}
		raw, _ = json.Marshal(pks)
		if err := os.WriteFile(filepath.Join(dir, "passkeys.json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
	})
	return e, e.env.srv.Routes()
}

func opvGet(t *testing.T, h http.Handler, cookie, path string) (int, string, string) {
	t.Helper()
	req := httptest.NewRequest("GET", path, nil)
	if cookie != "" {
		req.Header.Set("Cookie", "aja_session="+cookie)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Header().Get("Content-Type"), rec.Body.String()
}

func TestOperatorValuesAPI(t *testing.T) {
	t.Parallel()
	e, h := opvServer(t)
	gracie := e.cookie(t, h, "gracie")
	alice := e.cookie(t, h, "alice")
	bob := e.cookie(t, h, "bob")
	const path = "/api/targets/k8s/prod/operator-values"

	code, ctype, body := opvGet(t, h, gracie, path)
	if code != 200 {
		t.Fatalf("owner: %d %s", code, body)
	}
	if !strings.HasPrefix(ctype, "text/yaml") {
		t.Errorf("content type = %q, want text/yaml", ctype)
	}
	// ops (gracie, alice, carol) and sec (alice, bob): carol has no passkey,
	// dave belongs to a team of another cluster. alice has two passkeys.
	if got, want := strings.Join(approverNames(body), ","), "alice,alice,bob,gracie"; got != want {
		t.Fatalf("approvers = %s, want %s\n%s", got, want, body)
	}
	for _, want := range []string{`cluster: "prod"`, "required_approvals: 2", `rp_id: "` + testRPID + `"`, `origin: "` + testOrigin + `"`} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q:\n%s", want, body)
		}
	}

	// The fingerprint in the export is the one the person sees on their own
	// passkeys page.
	req := httptest.NewRequest("GET", "/api/passkeys", nil)
	req.Header.Set("Cookie", "aja_session="+alice)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var own []struct {
		CredentialID string `json:"credential_id"`
		Fingerprint  string `json:"fingerprint"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &own); err != nil {
		t.Fatal(err)
	}
	if len(own) != 2 {
		t.Fatalf("alice has %d passkeys, want 2: %s", len(own), rec.Body.String())
	}
	for _, pk := range own {
		if !strings.HasPrefix(pk.Fingerprint, passkey.FingerprintPrefix) {
			t.Errorf("fingerprint of %s = %q", pk.CredentialID, pk.Fingerprint)
		}
		if !strings.Contains(body, "# \"alice\", passkey \"alice-") || !strings.Contains(body, pk.Fingerprint) {
			t.Errorf("the export has no comment with the fingerprint %s:\n%s", pk.Fingerprint, body)
		}
	}

	// An admin may read it. A member may not. Without a session: 401.
	if code, _, _ := opvGet(t, h, alice, path); code != 200 {
		t.Errorf("admin: %d, want 200", code)
	}
	if code, _, _ := opvGet(t, h, bob, path); code != 403 {
		t.Errorf("member: %d, want 403", code)
	}
	if code, _, _ := opvGet(t, h, "", path); code != 401 {
		t.Errorf("no session: %d, want 401", code)
	}
	// Another operator cluster: its own approver set.
	if code, _, b := opvGet(t, h, gracie, "/api/targets/k8s/stage/operator-values"); code != 200 || strings.Join(approverNames(b), ",") != "dave" {
		t.Errorf("stage: %d %s", code, b)
	}
	if code, _, b := opvGet(t, h, gracie, "/api/targets/k8s/lab/operator-values"); code != 409 || !strings.Contains(b, "not_operator_mode") {
		t.Errorf("direct-mode cluster: %d %s", code, b)
	}
	if code, _, _ := opvGet(t, h, gracie, "/api/targets/k8s/nope/operator-values"); code != 404 {
		t.Errorf("unknown cluster: %d, want 404", code)
	}
}

// The cluster enforces one quorum for all of its grants, and the operator takes
// the larger of it and the number in the grant that aja writes. The quorum is
// the largest that a rule asks for. A rule that asks for fewer is named in a
// warning, in the text and in the list that the command prints.
func TestOperatorValuesQuorumIsTheLargestAndWarns(t *testing.T) {
	t.Parallel()
	alice := opvPasskey(t, "alice", "key", "cred-alice")
	bob := opvPasskey(t, "bob", "key", "cred-bob")
	pol := opvPolicy(
		opvRule("quorum-one", "prod", "", []string{"ops"}, 1),
		opvRule("quorum-two", "prod", "", []string{"ops"}, 2),
	)
	out, warnings, err := server.OperatorValues(opvInput(pol, alice, bob))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "required_approvals: 2\n") {
		t.Errorf("want 2, the largest:\n%s", out)
	}
	if len(warnings) != 1 || !strings.HasPrefix(warnings[0], "WARNING:") ||
		!strings.Contains(warnings[0], `"quorum-one" (1)`) || strings.Contains(warnings[0], "quorum-two") {
		t.Fatalf("warnings = %q, want one that names quorum-one and not quorum-two", warnings)
	}
	if !strings.Contains(out, "  # WARNING: the rules for this cluster ask for different numbers") || !strings.Contains(out, "quorum-one") {
		t.Errorf("the warning is not in the text:\n%s", out)
	}
	if strings.Contains(out, "different approvers") {
		t.Errorf("the approvers are the same, but the text warns about them:\n%s", out)
	}
}

func TestOperatorValuesWarnsWhenApproversDiffer(t *testing.T) {
	t.Parallel()
	alice := opvPasskey(t, "alice", "key", "cred-alice")
	bob := opvPasskey(t, "bob", "key", "cred-bob")
	dave := opvPasskey(t, "dave", "key", "cred-dave")
	pol := opvPolicy(
		opvRule("by-ops", "prod", "", []string{"ops"}, 1),
		opvRule("by-sec", "prod", "", []string{"sec"}, 1),
	)
	out, warnings, err := server.OperatorValues(opvInput(pol, alice, bob, dave))
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "different approvers") || !strings.Contains(warnings[0], "cannot tell the rules apart") {
		t.Fatalf("warnings = %q", warnings)
	}
	if !strings.Contains(out, "  # WARNING: the rules for this cluster have different approvers") {
		t.Errorf("the warning is not in the text:\n%s", out)
	}
	// All people of both rules are in the list.
	if got := strings.Join(approverNames(out), ","); got != "alice,bob,dave" {
		t.Errorf("approvers = %s", got)
	}
}

// Rules that agree give no warning, and neither does a single rule.
func TestOperatorValuesNoWarningWhenRulesAgree(t *testing.T) {
	t.Parallel()
	alice := opvPasskey(t, "alice", "key", "cred-alice")
	bob := opvPasskey(t, "bob", "key", "cred-bob")
	for name, rules := range map[string][]policy.Rule{
		"equal rules": {opvRule("one", "prod", "", []string{"ops"}, 2), opvRule("two", "prod", "", []string{"ops"}, 2)},
		"one rule":    {opvRule("one", "prod", "", []string{"ops"}, 2)},
	} {
		out, warnings, err := server.OperatorValues(opvInput(opvPolicy(rules...), alice, bob))
		if err != nil {
			t.Fatal(err)
		}
		if len(warnings) != 0 || strings.Contains(out, "WARNING") {
			t.Errorf("%s: warnings = %q\n%s", name, warnings, out)
		}
	}
}
