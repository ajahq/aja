package server_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ajahq/aja/internal/passkey/softkey"
	"github.com/ajahq/aja/internal/policy"
	"github.com/ajahq/aja/internal/server"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Tests for the owner checks compare a proposal with the last
// policy an owner signed too (the owner baseline), so a weakening cannot be
// split across proposals.
//
// The fixture is the one of the task: the groups ops{gracie,alice,bob} (the
// policy approvers, 1 approval), sec{carol,dave} and devs{mallory}; the
// owners are [gracie]; the approve rule "web" covers the agent "assistant",
// the hosts web1 and web2, the login "deploy" and the command "uptime", and
// asks for two approvals from sec.
//
// The policy has a roles block and no explicit two_person, so the
// two-person rule is on: the proposer (alice) cannot approve their own
// proposal, and bob approves.
//
// Every path of the test config points into t.TempDir().

// ---------------------------------------------------------------------------
// The fixture.

// blPolicy builds the policy text: the groups and the settings of the
// fixture, with the given members of the group "devs" and the given rules.
func blPolicy(devsMembers string, rules ...string) string {
	return blPolicyText(devsMembers, `roles {
  owners = ["gracie"]
}

`, rules...)
}

// blPolicyNoRoles builds the same policy without the roles block: a policy
// with no roles block has no owner, and the bootstrap
// proposal is the one that adds it.
func blPolicyNoRoles(devsMembers string, rules ...string) string {
	return blPolicyText(devsMembers, "", rules...)
}

// blPolicyText builds the policy text: the groups, the roles block, the
// settings and the given rules.
func blPolicyText(devsMembers, roles string, rules ...string) string {
	head := `group "ops" {
  members = ["gracie", "alice", "bob"]
}

group "sec" {
  members = ["carol", "dave"]
}

group "devs" {
  members = [` + devsMembers + `]
}

` + roles + `settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

`
	return head + strings.Join(rules, "\n")
}

// blWebRule returns the approve rule "web": the agent "assistant", the given
// hosts, the login "deploy" and the command "uptime", with the given
// approvers and approvals. An empty description leaves the description out.
func blWebRule(hosts, approvers string, approvals int, description string) string {
	desc := ""
	if description != "" {
		desc = "  description = \"" + description + "\"\n"
	}
	return `rule "web" {
` + desc + `  agents = ["assistant"]
  ssh {
    hosts    = [` + hosts + `]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl   = "1h"
  approvers = [` + approvers + `]
  approvals = ` + strconv.Itoa(approvals) + `
}
`
}

// blWeb2Rule returns the approve rule "web2": the agent "assistant", the
// host "web2", the login "deploy" and the command "uptime", with one
// approval from the group "devs".
func blWeb2Rule() string {
	return `rule "web2" {
  agents = ["assistant"]
  ssh {
    hosts    = ["web2"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl   = "1h"
  approvers = ["devs"]
  approvals = 1
}
`
}

// blDevsRule returns the approve rule "web-devs": the agent "assistant", the
// host "web1", the login "deploy" and the command "whoami", with one
// approval from the group "devs".
func blDevsRule() string {
	return `rule "web-devs" {
  agents = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["whoami"]
  }
  max_ttl   = "1h"
  approvers = ["devs"]
  approvals = 1
}
`
}

// blEnv is the test server: the policy in force, a passkey for gracie,
// alice and bob, and the paths of the config and of the history dir.
type blEnv struct {
	env     *testEnv
	keys    map[string]*softPasskey
	cfgPath string
	histDir string
}

// blSetup builds a server whose policy in force is the fixture's policy,
// with a passkey for gracie (the owner), alice and bob (the policy
// approvers).
func blSetup(t *testing.T) *blEnv {
	t.Helper()
	return blSetupWithPolicy(t, blPolicy(`"mallory"`, blWebRule(`"web1", "web2"`, `"sec"`, 2, "")))
}

// blSetupWithPolicy builds a server whose policy in force is the given text,
// with a passkey for gracie, alice and bob.
func blSetupWithPolicy(t *testing.T, policyText string) *blEnv {
	t.Helper()
	dir := t.TempDir()

	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeOpenSSHKey(caPriv, filepath.Join(dir, "ca_ed25519")); err != nil {
		t.Fatal(err)
	}

	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromSigner(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	hostKeyLine := string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey()))

	// A passkey per person, seeded in the passkeys file.
	type seedPk struct {
		Person        string `json:"person"`
		Name          string `json:"name"`
		CredentialID  string `json:"credential_id"`
		PublicKeySPKI string `json:"public_key_spki"`
		Alg           int    `json:"alg"`
		CreatedAt     int64  `json:"created_at"`
	}
	people := []string{"gracie", "alice", "bob"}
	var pks []seedPk
	keys := map[string]*softPasskey{}
	for _, person := range people {
		spki, priv, err := softkey.NewEd25519()
		if err != nil {
			t.Fatal(err)
		}
		credID := "cred--_-" + person
		pks = append(pks, seedPk{
			Person:        person,
			Name:          person + "-phone",
			CredentialID:  credID,
			PublicKeySPKI: spki,
			Alg:           -8,
			CreatedAt:     1,
		})
		keys[person] = &softPasskey{spki: spki, credID: credID, priv: priv}
	}
	pkRaw, err := json.Marshal(pks)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "passkeys.json"), pkRaw, 0600); err != nil {
		t.Fatal(err)
	}

	histDir := filepath.Join(dir, "policy-history")
	if err := os.MkdirAll(histDir, 0700); err != nil {
		t.Fatal(err)
	}
	// The state file lives in its own directory: a test that makes that
	// directory read-only then fails only the state write, not the write
	// of the policy file.
	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(dir, "policy.aja")
	if err := os.WriteFile(policyPath, []byte(policyText), 0600); err != nil {
		t.Fatal(err)
	}

	token := "agent-token-123"
	cfg := map[string]any{
		"listen":             "127.0.0.1:0",
		"public_url":         testOrigin,
		"rp_id":              testRPID,
		"ca_key_file":        filepath.Join(dir, "ca_ed25519"),
		"passkeys_file":      filepath.Join(dir, "passkeys.json"),
		"audit_file":         filepath.Join(dir, "audit.jsonl"),
		"state_file":         filepath.Join(stateDir, "state.json"),
		"policy_file":        policyPath,
		"policy_history_dir": histDir,
		"bootstrap_person":   "gracie",
		"agents": map[string]any{
			"assistant": map[string]any{"token_sha256": sha256Hex(token)},
		},
		"hosts": map[string]any{
			"web1": map[string]any{
				"address":   "192.0.2.10:22",
				"host_keys": []string{hostKeyLine},
				"logins":    []string{"deploy", "readonly"},
			},
			"web2": map[string]any{
				"address":   "192.0.2.11:22",
				"host_keys": []string{hostKeyLine},
				"logins":    []string{"deploy", "readonly"},
			},
		},
		"policy": map[string]any{
			"max_ttl_seconds":                   3600,
			"max_open_requests_per_agent":       0,
			"max_requests_per_minute_per_agent": 0,
			"approval_window_seconds":           600,
			"k8s_max_ttl_seconds":               3600,
		},
	}
	cfgRaw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "poc.json")
	if err := os.WriteFile(cfgPath, cfgRaw, 0600); err != nil {
		t.Fatal(err)
	}
	s := mustServer(t, cfgPath)
	return &blEnv{
		env:     &testEnv{srv: s, regToken: s.RegistrationToken(), token: token, policyPath: policyPath},
		keys:    keys,
		cfgPath: cfgPath,
		histDir: histDir,
	}
}

// blRestart starts the server again from the same config (a restart): the
// policy file, the history dir and the state file are the ones on disk.
func (e *blEnv) blRestart(t *testing.T) *blEnv {
	t.Helper()
	s := mustServer(t, e.cfgPath)
	return &blEnv{
		env:     &testEnv{srv: s, regToken: s.RegistrationToken(), token: e.env.token, policyPath: e.env.policyPath},
		keys:    e.keys,
		cfgPath: e.cfgPath,
		histDir: e.histDir,
	}
}

// blCookie signs the given person in and returns the session cookie.
func (e *blEnv) blCookie(t *testing.T, h http.Handler, person string) string {
	t.Helper()
	return personSessionCookie(t, e.env, e.keys, h, person)
}

// personSessionCookie signs the given person in with their passkey and
// returns the session cookie.
func personSessionCookie(t *testing.T, env *testEnv, keys map[string]*softPasskey, h http.Handler, person string) string {
	t.Helper()
	key, ok := keys[person]
	if !ok {
		t.Fatalf("no passkey for %q", person)
	}
	return signinSoftPasskeyWithCredential(t, env, h, key, key.credID)
}

// personApprove approves the proposal with the given person's own passkey
// and session (the assertion is over the stored proposal bytes).
func personApprove(t *testing.T, env *testEnv, keys map[string]*softPasskey, h http.Handler, id, person string) (int, map[string]any) {
	t.Helper()
	return proposalDecision(t, env, h, personSessionCookie(t, env, keys, h, person), id, "/approve", keys[person])
}

// blApprove approves the proposal with the given person's passkey (the
// assertion is over the stored proposal bytes).
func (e *blEnv) blApprove(t *testing.T, h http.Handler, id, person string) (int, map[string]any) {
	t.Helper()
	return personApprove(t, e.env, e.keys, h, id, person)
}

// blPropose creates a proposal with the given text and returns the proposal
// id.
func (e *blEnv) blPropose(t *testing.T, h http.Handler, cookie, text, summary string) string {
	t.Helper()
	code, out := rolesPropose(t, h, cookie, text, summary)
	if code != 201 {
		t.Fatalf("proposal %q: %d %v, want 201", summary, code, out)
	}
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatalf("proposal %q: no id in %v", summary, out)
	}
	return id
}

// blExpectApplied expects the approval to have applied the proposal.
func blExpectApplied(t *testing.T, code int, out map[string]any, what string) {
	t.Helper()
	if code != 200 || out["state"] != "applied" {
		t.Fatalf("%s: %d %v, want applied", what, code, out)
	}
	if reason, ok := out["reason"]; ok {
		t.Fatalf("%s: reason = %v, want none", what, reason)
	}
}

// blExpectPendingOwner expects the approval to have left the proposal
// pending, waiting for the signature of an owner.
func blExpectPendingOwner(t *testing.T, code int, out map[string]any, what string) {
	t.Helper()
	if code != 200 || out["state"] != "pending" {
		t.Fatalf("%s: %d %v, want pending", what, code, out)
	}
	if out["reason"] != "owner_approval_required" {
		t.Fatalf("%s: reason = %v, want owner_approval_required", what, out["reason"])
	}
}

// ---------------------------------------------------------------------------
// The three chains of a weakening that is split across proposals.

// TestBaselineSplitWeakening: a weakening split across two proposals. The
// first step takes away (no owner needed) and leaves a policy in force that
// the second step, which lowers the bar, does not look weaker than; only the
// comparison with the owner baseline (the policy an owner signed) catches it.
//
// delete-then-re-add: the approve rule "web" asks for two approvals from
// sec. Deleting the rule takes away; the rule that is added back asks for
// one approval from devs. After the deletion there is no rule at all.
//
// narrow-then-fill-the-gap: the rule "web" covers web1 and web2 with two
// approvals from sec. Narrowing it to web1 takes away; the rule "web2" that
// covers web2 with one approval from devs lowers the bar for web2. The rule
// of the policy in force governs web1 only.
func TestBaselineSplitWeakening(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                string
		step1, step1Summary string
		step2, step2Summary string
		step3               string
	}{
		{
			name:         "delete then re-add weaker",
			step1:        blPolicy(`"mallory"`),
			step1Summary: "delete the approve rule",
			step2:        blPolicy(`"mallory"`, blWebRule(`"web1", "web2"`, `"devs"`, 1, "")),
			step2Summary: "add the rule back, weaker",
			step3:        blPolicy(`"mallory"`, blWebRule(`"web1", "web2"`, `"devs"`, 1, "the web rule")),
		},
		{
			name:         "narrow then fill the gap",
			step1:        blPolicy(`"mallory"`, blWebRule(`"web1"`, `"sec"`, 2, "")),
			step1Summary: "narrow the rule to web1",
			step2:        blPolicy(`"mallory"`, blWebRule(`"web1"`, `"sec"`, 2, ""), blWeb2Rule()),
			step2Summary: "cover web2 with one approval",
			step3:        blPolicy(`"mallory"`, blWebRule(`"web1"`, `"sec"`, 2, "the web rule"), blWeb2Rule()),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := blSetup(t)
			h := e.env.srv.Routes()
			alice := e.blCookie(t, h, "alice")

			// Step 1: it takes away: no owner is needed.
			id := e.blPropose(t, h, alice, tc.step1, tc.step1Summary)
			code, out := e.blApprove(t, h, id, "bob")
			blExpectApplied(t, code, out, "the first step")
			if v := ownerPolicyVersion(t, h, alice); v != 2 {
				t.Fatalf("policy version = %d, want 2", v)
			}

			// Step 2: the weaker rule waits for an owner.
			id = e.blPropose(t, h, alice, tc.step2, tc.step2Summary)
			code, out = e.blApprove(t, h, id, "bob")
			blExpectPendingOwner(t, code, out, "the second step")
			if v := ownerPolicyVersion(t, h, alice); v != 2 {
				t.Fatalf("policy version = %d, want 2: the proposal waits for an owner", v)
			}

			// The owner signs: the proposal is applied.
			code, out = e.blApprove(t, h, id, "gracie")
			blExpectApplied(t, code, out, "the owner's signature")
			if v := ownerPolicyVersion(t, h, alice); v != 3 {
				t.Fatalf("policy version = %d, want 3", v)
			}

			// The baseline moved with the owner's signature: a proposal that
			// changes only the description of the rule needs no owner.
			id = e.blPropose(t, h, alice, tc.step3, "describe the rule")
			code, out = e.blApprove(t, h, id, "bob")
			blExpectApplied(t, code, out, "the third step")
			if v := ownerPolicyVersion(t, h, alice); v != 4 {
				t.Fatalf("policy version = %d, want 4", v)
			}
		})
	}
}

// TestBaselineSeedAGroupThenUseIt: in 0.3 a member could be added to a group
// that was not an approver group yet without an owner, and the rule that then
// used the group as approvers was the split of one weakening. In 0.4 a team
// belongs to the People text, and every change to the People text needs an
// owner, so the first step cannot be taken without one; the owner signs the
// members, and the rule that uses the team afterwards needs none. The
// baseline moves with the owner signature.
func TestBaselineSeedAGroupThenUseIt(t *testing.T) {
	t.Parallel()
	e := blSetup(t)
	h := e.env.srv.Routes()
	alice := e.blCookie(t, h, "alice")

	// Step 1: eve joins the team "devs" (People text). A member of ops
	// approves it, and it waits for an owner.
	code, out := proposePeopleOfLegacy(t, h, alice, blPolicy(`"mallory", "eve"`, blWebRule(`"web1", "web2"`, `"sec"`, 2, "")), "add eve to devs")
	if code != 201 {
		t.Fatalf("people proposal: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	code, out = e.blApprove(t, h, id, "bob")
	blExpectPendingOwner(t, code, out, "the first step")
	if v := ownerPolicyVersion(t, h, alice); v != 1 {
		t.Fatalf("policy version = %d, want 1: a People change waits for an owner", v)
	}
	code, out = e.blApprove(t, h, id, "gracie")
	blExpectApplied(t, code, out, "the owner's signature on the first step")
	if v := ownerPolicyVersion(t, h, alice); v != 2 {
		t.Fatalf("policy version = %d, want 2", v)
	}

	// Step 2: a rule uses "devs" as its approvers. The owner already signed
	// the members of the team in step 1; the new rule itself still needs an
	// owner (any new approve rule does).
	id = e.blPropose(t, h, alice, blPolicy(`"mallory", "eve"`, blWebRule(`"web1", "web2"`, `"sec"`, 2, ""), blDevsRule()), "use devs as approvers")
	// A new approve rule makes access easier, so it needs an owner even though
	// the team was signed by an owner in step 1.
	code, out = e.blApprove(t, h, id, "bob")
	blExpectPendingOwner(t, code, out, "the second step")
	code, out = e.blApprove(t, h, id, "gracie")
	blExpectApplied(t, code, out, "the owner's signature on the second step")
	if v := ownerPolicyVersion(t, h, alice); v != 3 {
		t.Fatalf("policy version = %d, want 3", v)
	}

	// The baseline moved with the owner's signature: a proposal that
	// changes only the description of the rule needs no owner.
	id = e.blPropose(t, h, alice, blPolicy(`"mallory", "eve"`, blWebRule(`"web1", "web2"`, `"sec"`, 2, "the web rule"), blDevsRule()), "describe the rule")
	code, out = e.blApprove(t, h, id, "bob")
	blExpectApplied(t, code, out, "the third step")
	if v := ownerPolicyVersion(t, h, alice); v != 4 {
		t.Fatalf("policy version = %d, want 4", v)
	}
}

// ---------------------------------------------------------------------------
// The baseline itself.

// TestBaselineBootstrapMovesTheBaseline: the bootstrap proposal (the one
// that names the bootstrap person the owner) is applied on that single
// approval, without an owner: it is the policy the owners start from, so it
// is the baseline.
func TestBaselineBootstrapMovesTheBaseline(t *testing.T) {
	t.Parallel()
	rule := blWebRule(`"web1", "web2"`, `"sec"`, 2, "")
	e := blSetupWithPolicy(t, blPolicyNoRoles(`"mallory"`, rule))
	h := e.env.srv.Routes()
	bootstrap := e.blCookie(t, h, "gracie")

	if v := e.env.srv.OwnerBaselineVersionForTest(); v != 1 {
		t.Fatalf("owner baseline version = %d, want 1", v)
	}

	// The bootstrap proposal: the roles block is added, and nothing else.
	code, out := proposePeopleOfLegacy(t, h, bootstrap, blPolicy(`"mallory"`, rule), "name the owner")
	if code != 201 {
		t.Fatalf("bootstrap proposal: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	code, out = e.blApprove(t, h, id, "gracie")
	blExpectApplied(t, code, out, "the bootstrap proposal")
	if v := ownerPolicyVersion(t, h, bootstrap); v != 2 {
		t.Fatalf("policy version = %d, want 2", v)
	}
	if v := e.env.srv.OwnerBaselineVersionForTest(); v != 2 {
		t.Errorf("owner baseline version = %d, want 2: the bootstrap policy is the baseline", v)
	}
}

// TestBaselineAgentRemovalDoesNotMoveTheBaseline: removing an agent
// rewrites the policy text without a proposal (the policy version does not
// move), so the baseline does not move either: the checkpoint stays the
// last policy an owner signed.
func TestBaselineAgentRemovalDoesNotMoveTheBaseline(t *testing.T) {
	t.Parallel()
	e := setupAgentsServer(t)
	e.enrollAgent(t, "helper", "helper-6")

	before := e.srv.OwnerBaselineVersionForTest()
	if before <= 0 {
		t.Fatalf("owner baseline version = %d, want a version", before)
	}
	version := e.srv.PolicyVersionForTest()

	// The owner signs the removal document and removes the agent.
	code, doc := e.fetchDocument(t, e.ownerCookie, "/api/agents/decision-document?name=helper&action=remove")
	if code != 200 {
		t.Fatalf("remove document: %d", code)
	}
	assertion := signDoc(t, e.owner, doc)
	code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/helper/remove", assertion)
	if code != 200 {
		t.Fatalf("remove: %d %v", code, out)
	}

	// The policy text was recompiled against the agents that are left, and
	// the policy version did not move: the baseline, which is a version,
	// did not move either.
	if got := e.srv.PolicyVersionForTest(); got != version {
		t.Errorf("policy version = %d after the removal, want %d", got, version)
	}
	after := e.srv.OwnerBaselineVersionForTest()
	if after != before {
		t.Errorf("owner baseline version = %d after the removal, want %d", after, before)
	}
}

// TestBaselineMissingBaselineFileNeedsAnOwner: when the version file of the
// owner baseline is missing, the check cannot compare the proposal with the
// baseline: it fails closed, so every proposal waits for an owner.
func TestBaselineMissingBaselineFileNeedsAnOwner(t *testing.T) {
	t.Parallel()
	e := blSetup(t)
	h := e.env.srv.Routes()
	alice := e.blCookie(t, h, "alice")

	version := e.env.srv.OwnerBaselineVersionForTest()
	if version <= 0 {
		t.Fatalf("owner baseline version = %d, want a version", version)
	}
	path := filepath.Join(e.histDir, fmt.Sprintf("%06d.aja", version))
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove the baseline file: %v", err)
	}

	// A proposal that changes nothing but a description waits for an
	// owner: the baseline cannot be read.
	id := e.blPropose(t, h, alice, blPolicy(`"mallory"`, blWebRule(`"web1", "web2"`, `"sec"`, 2, "the web rule")), "describe the rule")
	code, out := e.blApprove(t, h, id, "bob")
	blExpectPendingOwner(t, code, out, "the proposal without a baseline")
	if v := ownerPolicyVersion(t, h, alice); v != 1 {
		t.Fatalf("policy version = %d, want 1: the proposal waits for an owner", v)
	}

	// The owner signs: the proposal is applied.
	code, out = e.blApprove(t, h, id, "gracie")
	blExpectApplied(t, code, out, "the owner's signature")
}

// ---------------------------------------------------------------------------
// The baseline survives a restart.

// TestBaselineTheBaselineSurvivesARestartWithoutAnOwner: the baseline
// version is part of the state file: a fresh install writes it at startup,
// and every apply writes the state again. So a restart keeps the
// checkpoint (the policy an owner signed) and does not take the policy in
// force as the baseline: a weakening that is split across the restart
// still waits for an owner.
func TestBaselineTheBaselineSurvivesARestartWithoutAnOwner(t *testing.T) {
	t.Parallel()
	e := blSetup(t)
	h := e.env.srv.Routes()
	alice := e.blCookie(t, h, "alice")

	if got := e.env.srv.OwnerBaselineVersionForTest(); got != 1 {
		t.Fatalf("owner baseline version = %d, want 1", got)
	}

	// Step 1: a non-owner deletes the approve rule. It takes away: no
	// owner is needed.
	id := e.blPropose(t, h, alice, blPolicy(`"mallory"`), "delete the approve rule")
	code, out := e.blApprove(t, h, id, "bob")
	blExpectApplied(t, code, out, "the first step")
	if v := ownerPolicyVersion(t, h, alice); v != 2 {
		t.Fatalf("policy version = %d, want 2", v)
	}
	if got := e.env.srv.OwnerBaselineVersionForTest(); got != 1 {
		t.Fatalf("owner baseline version = %d, want 1: the baseline moves only with an owner's signature", got)
	}

	// The server restarts: the state file is read from the disk.
	e2 := e.blRestart(t)
	h2 := e2.env.srv.Routes()
	alice2 := e2.blCookie(t, h2, "alice")
	if got := e2.env.srv.OwnerBaselineVersionForTest(); got != 1 {
		t.Fatalf("owner baseline version = %d after the restart, want 1", got)
	}

	// Step 2: the rule comes back, weaker. It waits for an owner: the
	// baseline is still the policy of the first version.
	id = e2.blPropose(t, h2, alice2, blPolicy(`"mallory"`, blWebRule(`"web1", "web2"`, `"devs"`, 1, "")), "add the rule back, weaker")
	code, out = e2.blApprove(t, h2, id, "bob")
	blExpectPendingOwner(t, code, out, "the second step")
	if v := ownerPolicyVersion(t, h2, alice2); v != 2 {
		t.Fatalf("policy version = %d, want 2: the proposal waits for an owner", v)
	}

	// The owner signs: the proposal is applied.
	code, out = e2.blApprove(t, h2, id, "gracie")
	blExpectApplied(t, code, out, "the owner's signature")
	if v := ownerPolicyVersion(t, h2, alice2); v != 3 {
		t.Fatalf("policy version = %d, want 3", v)
	}
}

// TestBaselineTheStateFileHoldsTheBaseline: the baseline version is part
// of the state file: a state file without the field (a state file written
// before the baseline existed) gets it at startup, and the file on disk holds it.
func TestBaselineTheStateFileHoldsTheBaseline(t *testing.T) {
	t.Parallel()
	e := blSetup(t)
	statePath := e.env.srv.StateFile()

	// A state file without the field.
	if err := writeStateKeepingAgents(t, statePath, []byte(`{"requests":{}}`)); err != nil {
		t.Fatal(err)
	}

	// The server starts with that state file: the baseline is the policy
	// in force, and it is written to the state file.
	e2 := e.blRestart(t)
	if got := e2.env.srv.OwnerBaselineVersionForTest(); got != 1 {
		t.Fatalf("owner baseline version = %d, want 1", got)
	}
	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	v, ok := doc["owner_baseline_version"]
	if !ok {
		t.Fatalf("the state file has no owner_baseline_version: %s", raw)
	}
	if v != float64(1) {
		t.Fatalf("owner_baseline_version = %v, want 1", v)
	}
}

// TestBaselineApplyReportsAStateWriteFailure: the state file holds the
// owner baseline, so it is written after every apply. When that write fails
// the policy is in force and audited, so the apply is complete and answers
// 200 (the failed write is logged and retried by the sweep).
func TestBaselineApplyReportsAStateWriteFailure(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("running as root; read-only dirs are not enforced")
	}
	e := blSetup(t)
	h := e.env.srv.Routes()
	alice := e.blCookie(t, h, "alice")

	// The state file cannot be written any more.
	makeStateDirReadonly(t, e.env)

	id := e.blPropose(t, h, alice, blPolicy(`"mallory"`, blWebRule(`"web1", "web2"`, `"sec"`, 2, "the web rule")), "describe the rule")
	code, out := e.blApprove(t, h, id, "bob")
	// The Rules text is in the state directory too, so an apply cannot write
	// it: it fails before anything is applied (the version stays 1). A state
	// write that fails after the apply is covered by TestApplyStateWriteRetried.
	if code != http.StatusInternalServerError {
		t.Fatalf("approve with an unwritable state dir: %d %v, want 500", code, out)
	}
	if v := ownerPolicyVersion(t, h, alice); v != 1 {
		t.Errorf("policy version = %d, want 1: nothing was applied", v)
	}
}

// removeHostBlock removes the ssh_host block of one host from a Targets text.
func removeHostBlock(t *testing.T, targets, host string) string {
	t.Helper()
	start := strings.Index(targets, `ssh_host "`+host+`" {`)
	if start < 0 {
		t.Fatalf("no host %s in:\n%s", host, targets)
	}
	end := strings.Index(targets[start:], "\n}\n")
	if end < 0 {
		t.Fatalf("host block of %s has no end", host)
	}
	out := targets[:start] + targets[start+end+3:]
	return strings.TrimLeft(out, "\n")
}

// proposalsOf returns the pending proposals of the list.
func widenListOf(t *testing.T, h http.Handler, cookie string) []map[string]any {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/policy/proposals", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var list []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	return list
}

// TestBaselineTargetsNarrowThenAddAHostThePatternReaches: a rule names the
// hosts web*. Taking web2 out of the Targets text narrows what the rule
// reaches: no owner is needed. Putting web2 back makes the existing pattern
// reach a new host: the proposal waits for an owner, says so in plain words
// and the owner's signature applies it.
func TestBaselineTargetsNarrowThenAddAHostThePatternReaches(t *testing.T) {
	t.Parallel()
	e := blSetupWithPolicy(t, blPolicy(`"mallory"`, blWebRule(`"web*"`, `"sec"`, 2, "")))
	h := e.env.srv.Routes()
	alice := e.blCookie(t, h, "alice")

	targets, _ := getText(t, h, alice, policy.TextTargets)
	narrow := removeHostBlock(t, targets, "web2")
	code, out := proposeText(t, h, alice, policy.TextTargets, narrow, "take web2 out")
	if code != 201 {
		t.Fatalf("narrowing proposal: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	code, out = e.blApprove(t, h, id, "bob")
	blExpectApplied(t, code, out, "the narrowing")
	if v := ownerPolicyVersion(t, h, alice); v != 2 {
		t.Fatalf("model version = %d, want 2", v)
	}

	code, out = proposeText(t, h, alice, policy.TextTargets, targets, "put web2 back")
	if code != 201 {
		t.Fatalf("widening proposal: %d %v", code, out)
	}
	id, _ = out["id"].(string)
	list := widenListOf(t, h, alice)
	if len(list) != 1 || list[0]["owner_needed"] != true || !strings.Contains(fmt.Sprint(list[0]["widenings"]), "ssh host web2 as login deploy") {
		t.Fatalf("the proposal page must say why an owner is needed: %v", list)
	}
	code, out = e.blApprove(t, h, id, "bob")
	blExpectPendingOwner(t, code, out, "the host put back")
	code, out = e.blApprove(t, h, id, "gracie")
	blExpectApplied(t, code, out, "the owner's signature")
	if v := ownerPolicyVersion(t, h, alice); v != 3 {
		t.Fatalf("model version = %d, want 3", v)
	}
}

// TestBaselineUnreadableBaselineFileOfAnyTextNeedsAnOwner: the baseline is a
// model, three version files. When one of them is missing the check fails
// closed, whichever text it is.
func TestBaselineUnreadableBaselineFileOfAnyTextNeedsAnOwner(t *testing.T) {
	for _, name := range []string{policy.TextPeople, policy.TextTargets} {
		t.Run(name, func(t *testing.T) {
			e := blSetup(t)
			h := e.env.srv.Routes()
			alice := e.blCookie(t, h, "alice")
			version := e.env.srv.OwnerBaselineVersionForTest()
			path := filepath.Join(filepath.Dir(e.histDir), "state", name+"-history", fmt.Sprintf("%06d.aja", version))
			if err := os.Remove(path); err != nil {
				t.Fatalf("remove the baseline file: %v", err)
			}
			id := e.blPropose(t, h, alice, blPolicy(`"mallory"`, blWebRule(`"web1", "web2"`, `"sec"`, 2, "the web rule")), "describe the rule")
			code, out := e.blApprove(t, h, id, "bob")
			blExpectPendingOwner(t, code, out, "the proposal without the "+name+" baseline file")
		})
	}
}

// TestBaselineMovedByAnOwnerSurvivesARestart: the owner baseline is the last
// policy an owner signed, and a restart keeps that exact policy (not the
// first one, not the one in force). The policy starts with a weak rule (one
// approval from devs); an owner signs a stronger one (two from sec); a
// non-owner deletes the rule; after the restart the weak rule comes back.
// That lowers the bar the owner signed, so it waits for an owner. A server
// that fell back to the first policy would see the rule it started with and
// apply it; one that fell back to the policy in force would see a rule where
// there is none and apply it.
func TestBaselineMovedByAnOwnerSurvivesARestart(t *testing.T) {
	t.Parallel()
	weak := blPolicy(`"mallory"`, blWebRule(`"web1", "web2"`, `"devs"`, 1, ""))
	strong := blPolicy(`"mallory"`, blWebRule(`"web1", "web2"`, `"sec"`, 2, ""))
	e := blSetupWithPolicy(t, weak)
	h := e.env.srv.Routes()
	alice := e.blCookie(t, h, "alice")

	// The owner signs the stronger rule: the baseline moves to it.
	id := e.blPropose(t, h, alice, strong, "strengthen the rule")
	code, out := e.blApprove(t, h, id, "gracie")
	blExpectApplied(t, code, out, "the owner's signature")

	// A non-owner deletes the rule: the baseline stays where the owner put it.
	id = e.blPropose(t, h, alice, blPolicy(`"mallory"`), "delete the rule")
	code, out = e.blApprove(t, h, id, "bob")
	blExpectApplied(t, code, out, "the deletion")
	if v := ownerPolicyVersion(t, h, alice); v != 3 {
		t.Fatalf("policy version = %d, want 3", v)
	}

	e2 := e.blRestart(t)
	h2 := e2.env.srv.Routes()
	alice2 := e2.blCookie(t, h2, "alice")

	// The weak rule comes back: it lowers what the owner signed.
	id = e2.blPropose(t, h2, alice2, weak, "add the weak rule back")
	code, out = e2.blApprove(t, h2, id, "bob")
	blExpectPendingOwner(t, code, out, "the weak rule after the restart")
	if v := ownerPolicyVersion(t, h2, alice2); v != 3 {
		t.Fatalf("policy version = %d, want 3: the proposal waits for an owner", v)
	}
}

// An owner-signed apply whose state write failed, followed by a restart
// before the retry: the baseline is the owner-signed version (the history
// entry says so), not the older value in the state file.
func TestBaselineSurvivesFailedStateWriteAndRestart(t *testing.T) {
	e := blSetup(t)
	h := e.env.srv.Routes()
	alice := e.blCookie(t, h, "alice")
	server.SetApplyStepHookForTest(t, func(step string) error {
		if step == "state" {
			return errors.New("disk full")
		}
		return nil
	})
	id := e.blPropose(t, h, alice, blPolicy(`"mallory"`, blWebRule(`"web1", "web2"`, `"sec"`, 2, "the web rule")), "describe the rule")
	code, out := e.blApprove(t, h, id, "gracie")
	blExpectApplied(t, code, out, "the owner's signature")
	if got := e.env.srv.OwnerBaselineVersionForTest(); got != 2 {
		t.Fatalf("baseline before the restart = %d, want 2", got)
	}
	s2 := mustServer(t, e.cfgPath)
	if got := s2.OwnerBaselineVersionForTest(); got != 2 {
		t.Errorf("baseline after the restart = %d, want 2", got)
	}
}
