package server_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"github.com/ajahq/aja/internal/passkey/softkey"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Tests for the roles in docs/policy.md: the role of a person (owner,
// admin, member), the recovery owner, the proposal-creation checks for the
// roles block and the invite gating.
//
// Every path of the test config points into t.TempDir().

// rolesRolesBlock is the roles block of the test policy: gracie is the
// owner, alice is an admin.
const rolesRolesBlock = `roles {
  owners = ["gracie"]
  admins = ["alice"]
}

`

// rolesPolicyText is the policy of the roles server: gracie owns it,
// alice is an admin and bob is a member. All three are in the ops team, so
// all three are policy approvers.
const rolesPolicyText = `group "ops" {
  members = ["gracie", "alice", "bob"]
}

` + rolesRolesBlock + `settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-access" {
  agents = ["*"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`

// rolesNoRolesPolicy is a policy without a roles block: one group (the
// policy approvers and the approvers of the rule web-access) and one rule.
func rolesNoRolesPolicy(group, members string) string {
	return `group "` + group + `" {
  members = [` + members + `]
}

settings {
  policy_approvers = ["` + group + `"]
  policy_approvals = 1
}

rule "web-access" {
  agents = ["*"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["` + group + `"]
  approvals = 1
}
`
}

// rolesNoRolesPolicyText is the same policy without the roles block: a
// policy with no roles block has no owner and no admin.
var rolesNoRolesPolicyText = rolesNoRolesPolicy("ops", `"gracie", "alice", "bob"`)

// rolesEnv is the test server: three people with a passkey each (gracie,
// alice and bob) and the policy in force.
type rolesEnv struct {
	env    *testEnv
	keys   map[string]*softPasskey
	policy string
}

// rolesSetup builds a server whose policy is policyText, with a passkey
// for gracie, alice and bob. recoveryOwner is the config's recovery_owner
// ("" for none).
func rolesSetup(t *testing.T, policyText, recoveryOwner string) *rolesEnv {
	t.Helper()
	return rolesSetupWith(t, policyText, recoveryOwner, nil)
}

// rolesSetupWith is rolesSetup that lets the caller change the config map
// and the files in the state directory before the server starts.
func rolesSetupWith(t *testing.T, policyText, recoveryOwner string, prepare func(cfg map[string]any, dir string)) *rolesEnv {
	t.Helper()
	dir := t.TempDir()

	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeOpenSSHKey(caPriv, filepath.Join(dir, "ca_ed25519")); err != nil {
		t.Fatal(err)
	}

	agentPubLine, agentPriv := newAgentKey(t)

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
		"state_file":         filepath.Join(dir, "state.json"),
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
		},
		"policy": map[string]any{
			"max_ttl_seconds":                   3600,
			"max_open_requests_per_agent":       0,
			"max_requests_per_minute_per_agent": 0,
			"approval_window_seconds":           600,
			"k8s_max_ttl_seconds":               3600,
		},
	}
	if recoveryOwner != "" {
		cfg["recovery_owner"] = recoveryOwner
	}
	if prepare != nil {
		prepare(cfg, dir)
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
	return &rolesEnv{
		env: &testEnv{
			srv:        s,
			regToken:   s.RegistrationToken(),
			token:      token,
			agentPub:   agentPubLine,
			agentPriv:  agentPriv,
			policyPath: policyPath,
			auditFile:  filepath.Join(dir, "audit.jsonl"),
		},
		keys:   keys,
		policy: policyText,
	}
}

// cookie signs the given person in and returns the session cookie.
func (e *rolesEnv) cookie(t *testing.T, h http.Handler, person string) string {
	t.Helper()
	return personSessionCookie(t, e.env, e.keys, h, person)
}

// getPage fetches a page with the session cookie and returns the body.
func rolesGetPage(t *testing.T, h http.Handler, path, cookie string) (int, string) {
	t.Helper()
	req := httptest.NewRequest("GET", path, nil)
	if cookie != "" {
		req.Header.Set("Cookie", "aja_session="+cookie)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body, _ := io.ReadAll(rec.Body)
	return rec.Code, string(body)
}

// rolesPropose posts a policy proposal with the given text (and the
// current base version) and returns the status code and the body.
func rolesPropose(t *testing.T, h http.Handler, cookie, text, summary string) (int, map[string]any) {
	t.Helper()
	text = rulesOfLegacy(t, h, cookie, text)
	req := httptest.NewRequest("GET", "/api/policy", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("get policy: %d %s", rec.Code, rec.Body.String())
	}
	var pol struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pol); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{
		"text":         text,
		"base_version": pol.Version,
		"summary":      summary,
	})
	if err != nil {
		t.Fatal(err)
	}
	req2 := httptest.NewRequest("POST", "/api/policy/proposals", strings.NewReader(string(body)))
	req2.Header.Set("Cookie", "aja_session="+cookie)
	req2.Header.Set("X-Aja", "1")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	var out map[string]any
	_ = json.Unmarshal(rec2.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec2.Code, out
}

// rolesErrorCodes returns the codes of the error list of a proposal
// response.
func rolesErrorCodes(out map[string]any) []string {
	var codes []string
	errs, _ := out["errors"].([]any)
	for _, e := range errs {
		m, _ := e.(map[string]any)
		code, _ := m["code"].(string)
		codes = append(codes, code)
	}
	return codes
}

// rolesCreateInvite creates an invite and returns the status code.
func rolesCreateInvite(t *testing.T, h http.Handler, cookie, person string) int {
	t.Helper()
	body, err := json.Marshal(map[string]any{"person": person})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/invites", strings.NewReader(string(body)))
	req.Header.Set("Cookie", "aja_session="+cookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

// TestRolesRoleOf: the role of a person is a function of the policy in
// force: an owner, an admin or a member. The recovery
// owner is an owner for this run, in addition to the policy's
// owners.
func TestRolesRoleOf(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, rolesPolicyText, "")
	srv := e.env.srv

	if got := srv.RoleOfForTest("gracie"); got != "owner" {
		t.Errorf("gracie role = %q, want owner", got)
	}
	if got := srv.RoleOfForTest("alice"); got != "admin" {
		t.Errorf("alice role = %q, want admin", got)
	}
	if got := srv.RoleOfForTest("bob"); got != "member" {
		t.Errorf("bob role = %q, want member", got)
	}
	if got := srv.RoleOfForTest("stranger"); got != "member" {
		t.Errorf("stranger role = %q, want member", got)
	}

	// A policy with no roles block has no owner and no admin.
	e2 := rolesSetup(t, rolesNoRolesPolicyText, "")
	if got := e2.env.srv.RoleOfForTest("gracie"); got != "member" {
		t.Errorf("gracie role without a roles block = %q, want member", got)
	}

	// The recovery owner is an owner for this run.
	e3 := rolesSetup(t, rolesPolicyText, "bob")
	if got := e3.env.srv.RoleOfForTest("bob"); got != "owner" {
		t.Errorf("recovery owner role = %q, want owner", got)
	}
	if got := e3.env.srv.RoleOfForTest("alice"); got != "admin" {
		t.Errorf("alice role with a recovery owner = %q, want admin", got)
	}
}

// TestRolesMeReturnsRole: GET /api/me returns the person and their role,
// and every page carries the aja-role meta tag.
func TestRolesMeReturnsRole(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, rolesPolicyText, "")
	h := e.env.srv.Routes()

	for _, tc := range []struct {
		person string
		role   string
	}{
		{"gracie", "owner"},
		{"alice", "admin"},
		{"bob", "member"},
	} {
		cookie := e.cookie(t, h, tc.person)
		req := httptest.NewRequest("GET", "/api/me", nil)
		req.Header.Set("Cookie", "aja_session="+cookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("%s GET /api/me: %d %s", tc.person, rec.Code, rec.Body.String())
		}
		var me map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &me); err != nil {
			t.Fatal(err)
		}
		if me["person"] != tc.person {
			t.Errorf("%s: person = %v, want %q", tc.person, me["person"], tc.person)
		}
		if me["role"] != tc.role {
			t.Errorf("%s: role = %v, want %q", tc.person, me["role"], tc.role)
		}
	}

	// The role is on the page too: the aja-role meta tag.
	cookie := e.cookie(t, h, "gracie")
	code, body := rolesGetPage(t, h, "/people", cookie)
	if code != 200 {
		t.Fatalf("GET /teams: %d", code)
	}
	if !strings.Contains(body, `<meta name="aja-role" content="owner">`) {
		t.Errorf("GET /teams: no aja-role meta tag with the owner role")
	}
}

// TestRolesCheckerUnknownPerson: a proposal whose roles block names a
// person who does not exist is refused with 400 and the error list.
func TestRolesCheckerUnknownPerson(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, rolesPolicyText, "")
	h := e.env.srv.Routes()
	cookie := e.cookie(t, h, "gracie")

	text := strings.Replace(rolesPolicyText, `admins = ["alice"]`, `admins = ["alice", "stranger"]`, 1)
	code, out := proposePeopleOfLegacy(t, h, cookie, text, "add an admin")
	if code != 400 {
		t.Fatalf("proposal: %d %v, want 400", code, out)
	}
	codes := rolesErrorCodes(out)
	if len(codes) != 1 || codes[0] != "unknown_person" {
		t.Fatalf("errors = %v, want [unknown_person]", codes)
	}
}

// TestRolesCheckerNoOwner: a proposal that removes the roles block while
// the policy in force has one is refused with 400 and the error list.
func TestRolesCheckerNoOwner(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, rolesPolicyText, "")
	h := e.env.srv.Routes()
	cookie := e.cookie(t, h, "gracie")

	text := strings.Replace(rolesPolicyText, rolesRolesBlock, "", 1)
	code, out := proposePeopleOfLegacy(t, h, cookie, text, "drop the roles")
	if code != 400 {
		t.Fatalf("proposal: %d %v, want 400", code, out)
	}
	codes := rolesErrorCodes(out)
	if len(codes) != 1 || codes[0] != "no_owner" {
		t.Fatalf("errors = %v, want [no_owner]", codes)
	}
}

// TestRolesCheckerNotAnOwner: only an owner of the policy in force may
// propose a change of the roles: an admin gets 403.
func TestRolesCheckerNotAnOwner(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, rolesPolicyText, "")
	h := e.env.srv.Routes()

	// alice is an admin, not an owner.
	cookie := e.cookie(t, h, "alice")
	text := strings.Replace(rolesPolicyText, `admins = ["alice"]`, `admins = ["alice", "bob"]`, 1)
	code, out := proposePeopleOfLegacy(t, h, cookie, text, "add bob as an admin")
	if code != 403 {
		t.Fatalf("proposal: %d %v, want 403", code, out)
	}
	if out["error"] != "not_an_owner" {
		t.Fatalf("error = %v, want not_an_owner", out["error"])
	}

	// The owner may.
	cookie = e.cookie(t, h, "gracie")
	code, out = proposePeopleOfLegacy(t, h, cookie, text, "add bob as an admin")
	if code != 201 {
		t.Fatalf("owner proposal: %d %v, want 201", code, out)
	}
}

// TestRolesBootstrapRolesProposal: while the policy in force has no roles
// block, the bootstrap person may propose the one proposal that adds it;
// nobody else may.
func TestRolesBootstrapRolesProposal(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, rolesNoRolesPolicyText, "")
	h := e.env.srv.Routes()

	// The bootstrap person adds the roles block naming himself.
	cookie := e.cookie(t, h, "gracie")
	text := strings.Replace(rolesNoRolesPolicyText, "settings {", rolesRolesBlock+"settings {", 1)
	code, out := proposePeopleOfLegacy(t, h, cookie, text, "name the owner")
	if code != 201 {
		t.Fatalf("bootstrap proposal: %d %v, want 201", code, out)
	}

	// Another person may not.
	cookie = e.cookie(t, h, "alice")
	code, out = proposePeopleOfLegacy(t, h, cookie, text, "name the owner")
	if code != 403 {
		t.Fatalf("alice proposal: %d %v, want 403", code, out)
	}
	if out["error"] != "not_an_owner" {
		t.Fatalf("error = %v, want not_an_owner", out["error"])
	}
}

// TestRolesInviteGating: creating and cancelling invites needs an admin.
// While the policy has no roles block the invite
// endpoints are closed to everybody, except the bootstrap person, so a
// live install is not locked out before the setup is finished.
func TestRolesInviteGating(t *testing.T) {
	t.Parallel()
	// A policy with a roles block: alice is an admin, bob is a member.
	e := rolesSetup(t, rolesPolicyText, "")
	h := e.env.srv.Routes()

	if code := rolesCreateInvite(t, h, e.cookie(t, h, "alice"), "carol"); code != 200 {
		t.Errorf("admin invite: %d, want 200", code)
	}
	if code := rolesCreateInvite(t, h, e.cookie(t, h, "bob"), "dave"); code != 403 {
		t.Errorf("member invite: %d, want 403", code)
	}

	// Cancelling an invite needs an admin too.
	req := httptest.NewRequest("DELETE", "/api/invites/carol", nil)
	req.Header.Set("Cookie", "aja_session="+e.cookie(t, h, "bob"))
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Errorf("member cancels an invite: %d, want 403", rec.Code)
	}

	// A policy with no roles block: nobody is an admin, but the bootstrap
	// person may still create invites.
	e2 := rolesSetup(t, rolesNoRolesPolicyText, "")
	h2 := e2.env.srv.Routes()
	if code := rolesCreateInvite(t, h2, e2.cookie(t, h2, "gracie"), "carol"); code != 200 {
		t.Errorf("bootstrap invite: %d, want 200", code)
	}
	if code := rolesCreateInvite(t, h2, e2.cookie(t, h2, "alice"), "dave"); code != 403 {
		t.Errorf("invite without a roles block: %d, want 403", code)
	}
}

// TestRolesRecoveryOwner: with recovery_owner in the config, that person
// is an owner for this run, the audit log records it once at startup, and
// every page shows the recovery banner.
func TestRolesRecoveryOwner(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, rolesPolicyText, "bob")
	h := e.env.srv.Routes()

	// The audit event, with the person, written once at startup.
	raw, err := os.ReadFile(e.env.auditFile)
	if err != nil {
		t.Fatal(err)
	}
	var events []map[string]any
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatal(err)
		}
		events = append(events, ev)
	}
	found := 0
	for _, ev := range events {
		if ev["event"] == "owner_recovery_enabled" {
			found++
			if ev["person"] != "bob" {
				t.Errorf("owner_recovery_enabled person = %v, want bob", ev["person"])
			}
		}
	}
	if found != 1 {
		t.Errorf("owner_recovery_enabled events = %d, want 1", found)
	}

	// The banner is on every page, for everybody.
	want := "Owner recovery is on for bob. Remove recovery_owner from the config and restart when done."
	for _, page := range []string{"/signin", "/docs"} {
		code, body := rolesGetPage(t, h, page, "")
		if code != 200 {
			t.Fatalf("GET %s: %d", page, code)
		}
		if !strings.Contains(body, want) {
			t.Errorf("GET %s: no recovery banner", page)
		}
	}
	// Signed in as somebody else: the banner is there too.
	code, body := rolesGetPage(t, h, "/people", e.cookie(t, h, "alice"))
	if code != 200 {
		t.Fatalf("GET /teams: %d", code)
	}
	if !strings.Contains(body, want) {
		t.Errorf("GET /teams: no recovery banner for a signed-in person")
	}
}

// TestRolesModelKeepsTheRoles: a proposal built from the JSON model (the
// shape the policy editor sends) keeps the roles block: the model -> text
// conversion writes it, or the proposal would drop the roles of the policy.
func TestRolesModelKeepsTheRoles(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, rolesPolicyText, "")
	h := e.env.srv.Routes()
	cookie := e.cookie(t, h, "gracie")

	req := httptest.NewRequest("GET", "/api/policy", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("get policy: %d %s", rec.Code, rec.Body.String())
	}
	var pol struct {
		Version int            `json:"version"`
		Model   map[string]any `json:"model"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pol); err != nil {
		t.Fatal(err)
	}

	// The check endpoint turns the model into the canonical text.
	body, err := json.Marshal(map[string]any{"model": pol.Model})
	if err != nil {
		t.Fatal(err)
	}
	req2 := httptest.NewRequest("POST", "/api/policy/check", strings.NewReader(string(body)))
	req2.Header.Set("Cookie", "aja_session="+cookie)
	req2.Header.Set("X-Aja", "1")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	var checked struct {
		OK     bool   `json:"ok"`
		Text   string `json:"text"`
		Errors []struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &checked); err != nil {
		t.Fatal(err)
	}
	if !checked.OK {
		t.Fatalf("check: not ok: %+v", checked.Errors)
	}
	// The model is the compiled Rules text: it carries the roles of the
	// People text, but the text it makes holds the rules only.
	if !strings.Contains(checked.Text, `rule "web-access"`) || strings.Contains(checked.Text, "owners") {
		t.Errorf("the canonical text of the model is not the Rules text:\n%s", checked.Text)
	}
	if roles, _ := pol.Model["roles"].(map[string]any); roles == nil {
		t.Errorf("the model of the policy has no roles: %v", pol.Model)
	}

	// A proposal built from the model keeps the roles, so it is accepted.
	body2, err := json.Marshal(map[string]any{
		"model":        pol.Model,
		"base_version": pol.Version,
		"summary":      "the same policy",
	})
	if err != nil {
		t.Fatal(err)
	}
	req3 := httptest.NewRequest("POST", "/api/policy/proposals", strings.NewReader(string(body2)))
	req3.Header.Set("Cookie", "aja_session="+cookie)
	req3.Header.Set("X-Aja", "1")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != 201 {
		t.Fatalf("proposal from the model: %d %s", rec3.Code, rec3.Body.String())
	}

	// A model that changes the roles is refused: roles are in the People text.
	pol.Model["roles"] = map[string]any{"owners": []string{"gracie", "alice"}}
	body3, _ := json.Marshal(map[string]any{"model": pol.Model, "base_version": pol.Version, "summary": "sneak a role in"})
	req4 := httptest.NewRequest("POST", "/api/policy/proposals", strings.NewReader(string(body3)))
	req4.Header.Set("Cookie", "aja_session="+cookie)
	req4.Header.Set("X-Aja", "1")
	rec4 := httptest.NewRecorder()
	h.ServeHTTP(rec4, req4)
	if rec4.Code != 400 || !strings.Contains(rec4.Body.String(), "people_in_rules") {
		t.Fatalf("a model with other roles: %d %s, want 400 people_in_rules", rec4.Code, rec4.Body.String())
	}
}

// TestRolesConfiguredAgentCannotBeOwner: an agent can never hold a role:
// the compiler refuses it, and the server passes
// the configured agent names to the compiler.
func TestRolesConfiguredAgentCannotBeOwner(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, rolesPolicyText, "")
	h := e.env.srv.Routes()
	cookie := e.cookie(t, h, "gracie")

	text := strings.Replace(rolesPolicyText, `owners = ["gracie"]`, `owners = ["assistant"]`, 1)
	code, out := proposePeopleOfLegacy(t, h, cookie, text, "an agent as owner")
	if code != 400 {
		t.Fatalf("proposal: %d %v, want 400", code, out)
	}
	codes := rolesErrorCodes(out)
	if len(codes) == 0 || codes[0] != "agent_cannot_be_admin" {
		t.Fatalf("errors = %v, want agent_cannot_be_admin", codes)
	}
}

// bootstrapTwoPersonPolicyText is a one-person install: the only member of the
// policy-approver group (and the only person at all) is gracie, the
// bootstrap person. The policy has no roles block, so two_person defaults
// to false until the bootstrap proposal adds the roles block — and then the
// default would flip to true and the only approver could never approve a
// proposal again (the deadlock this prevents).
var bootstrapTwoPersonPolicyText = rolesNoRolesPolicy("ops", `"gracie"`)

// bootstrapFollowUpText is the follow-up proposal of the one-person install:
// the policy in force with the rule's ttl narrowed, the roles block of the
// bootstrap person and two_person = false written out explicitly.
//
// The setting must be kept: with one policy approver and the two-person
// rule on, the policy is one that nobody can change again (the proposer
// cannot approve their own change and there is nobody else), and the
// server refuses such a proposal with the "unsatisfiable" error of the
// two-person check (internal/server/roles.go, checkRoles).
func bootstrapFollowUpText(ttl string) string {
	text := strings.Replace(bootstrapTwoPersonPolicyText, "settings {",
		"settings {\n  two_person       = false", 1)
	text = strings.Replace(text, "max_ttl   = \"1h\"", "max_ttl   = \""+ttl+"\"", 1)
	return text + "\n\nroles {\n  owners = [\"gracie\"]\n}\n"
}

// TestRolesBootstrapOnePersonInstall: a bootstrap proposal in an install
// with fewer than two distinct people in the policy-approver groups also
// writes two_person = false in settings explicitly, so the
// single approver may keep approving their own proposals once the roles
// block exists. The bootstrap exception stays exact: the proposal differs
// from the policy in force by the roles block plus this one setting only.
func TestRolesBootstrapOnePersonInstall(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, bootstrapTwoPersonPolicyText, "")
	h := e.env.srv.Routes()
	cookie := e.cookie(t, h, "gracie")

	// The bootstrap text the one-person card proposes (the same text
	// inbox.js's bootstrapText builds): the roles block plus the explicit
	// two_person = false in the settings block, nothing else changed.
	bootstrapText := strings.Replace(bootstrapTwoPersonPolicyText, "settings {",
		"settings {\n  two_person       = false", 1) +
		"\n\nroles {\n  owners = [\"gracie\"]\n}\n"

	// The card proposes the People text (POST with text_name "people").
	code, out := proposePeopleOfLegacy(t, h, cookie, bootstrapText, "Make myself the owner")
	if code != 201 {
		t.Fatalf("bootstrap proposal: %d %v, want 201", code, out)
	}
	created := struct{ ID string }{}
	created.ID, _ = out["id"].(string)
	if created.ID == "" {
		t.Fatal("no proposal id")
	}

	// The bootstrap person approves with their passkey: it is applied on
	// that single approval (the bootstrap exception).
	code, out = ownerApprove(t, e, h, cookie, created.ID, "gracie")
	if code != 200 {
		t.Fatalf("bootstrap approval: %d %v, want 200", code, out)
	}
	if out["state"] != "applied" {
		t.Fatalf("state = %v, want applied", out["state"])
	}
	if v := ownerPolicyVersion(t, h, cookie); v != 2 {
		t.Fatalf("policy version = %d, want 2", v)
	}

	// The policy in force writes two_person = false explicitly, so the
	// single owner may approve their own proposals: no deadlock. The
	// follow-up proposal narrows one rule attribute (the ttl) only — not
	// the roles block — and keeps two_person = false: a draft that leaves
	// the policy with one approver and the two-person rule on is a policy
	// nobody can change again, and the server refuses it. So gracie (the
	// owner) may approve it himself.
	code, out = rolesPropose(t, h, cookie, bootstrapFollowUpText("30m"),
		"narrow the ttl")
	if code != 201 {
		t.Fatalf("follow-up proposal: %d %v, want 201", code, out)
	}
	id, _ := out["id"].(string)
	code, out = ownerApprove(t, e, h, cookie, id, "gracie")
	if code != 200 {
		t.Fatalf("the owner approves their own proposal: %d %v, want 200 (two_person must be false)", code, out)
	}
	if out["state"] != "applied" {
		t.Fatalf("state = %v, want applied", out["state"])
	}
}

// TestRolesTwoPersonFalseNotClobberedByCheck (end to end): merely checking
// the bootstrap exception of a proposal must not clear the proposed
// two_person setting: differsOnlyByTwoPersonFalse copies the draft before
// clearing it (a shallow copy of the struct shares the Settings pointer, so
// clearing draft.Settings.TwoPerson in place would wipe the stored
// proposal's two_person = false merely by checking it). After the bootstrap
// proposal of a one-person install is approved, the policy in force writes
// two_person = false explicitly, and the single owner may approve their own
// proposals afterwards (no deadlock).
func TestRolesTwoPersonFalseNotClobberedByCheck(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, bootstrapTwoPersonPolicyText, "")
	s := e.env.srv
	h := s.Routes()
	cookie := e.cookie(t, h, "gracie")

	bootstrapText := strings.Replace(bootstrapTwoPersonPolicyText, "settings {",
		"settings {\n  two_person       = false", 1) +
		"\n\nroles {\n  owners = [\"gracie\"]\n}\n"
	code, out := proposePeopleOfLegacy(t, h, cookie, bootstrapText, "Make myself the owner")
	if code != 201 {
		t.Fatalf("bootstrap proposal: %d %v, want 201", code, out)
	}
	id, _ := out["id"].(string)

	// Check the bootstrap exception on the stored proposal, as the approval
	// path does: it must be true.
	if !s.BootstrapApprovalForTest(id, "gracie") {
		t.Fatal("the stored bootstrap proposal does not match the bootstrap exception")
	}
	// Checking it must not have cleared the stored two_person = false:
	// a second check still sees the explicit setting, and the stored model
	// still writes two_person = false.
	if !s.BootstrapApprovalForTest(id, "gracie") {
		t.Fatal("the stored bootstrap proposal no longer matches the bootstrap exception after the first check: two_person = false was wiped")
	}
	m := s.ProposalPeopleDraftForTest(id)
	if m == nil || m.Governance == nil || m.Governance.TwoPerson == nil {
		t.Fatalf("the stored draft's two_person was cleared: %+v", m)
	}
	if *m.Governance.TwoPerson {
		t.Fatal("the stored draft's two_person must still be false")
	}

	// The bootstrap person approves with their passkey: applied on the
	// single approval.
	code, out = ownerApprove(t, e, h, cookie, id, "gracie")
	if code != 200 {
		t.Fatalf("bootstrap approval: %d %v, want 200", code, out)
	}
	if out["state"] != "applied" {
		t.Fatalf("state = %v, want applied", out["state"])
	}

	// The People text in force writes two_person = false explicitly.
	pplText, _ := getText(t, h, cookie, "people")
	if !strings.Contains(pplText, "two_person        = false") && !strings.Contains(pplText, "two_person = false") {
		t.Fatalf("the People text in force does not write two_person = false explicitly:\n%s", pplText)
	}

	// No deadlock: the single owner may approve their own follow-up
	// proposal (two_person is written false, not defaulted true). The
	// follow-up keeps two_person = false: a draft that leaves the policy
	// with one approver and the two-person rule on is a policy nobody can
	// change again, and the server refuses it.
	code, out = rolesPropose(t, h, cookie, bootstrapFollowUpText("30m"),
		"narrow the ttl")
	if code != 201 {
		t.Fatalf("follow-up proposal: %d %v, want 201", code, out)
	}
	fid, _ := out["id"].(string)
	code, out = ownerApprove(t, e, h, cookie, fid, "gracie")
	if code != 200 {
		t.Fatalf("the owner approves their own follow-up proposal: %d %v, want 200 (two_person must be false)", code, out)
	}
	if out["state"] != "applied" {
		t.Fatalf("state = %v, want applied", out["state"])
	}
}

// TestRolesBootstrapTwoPersonInstall: with two distinct people in the
// policy-approver groups, the bootstrap proposal must NOT write
// two_person: the bootstrap exception stays exact (roles block only), and
// the two-person rule's default (true once the roles block exists) applies.
func TestRolesBootstrapTwoPersonInstall(t *testing.T) {
	t.Parallel()
	two := bootstrapTwoApproversPolicyText
	e := rolesSetup(t, two, "") // gracie and alice in ops
	h := e.env.srv.Routes()
	cookie := e.cookie(t, h, "gracie")

	// The bootstrap text with two more changes (two_person = false and a
	// changed team description): more than the roles block, so it is not the
	// bootstrap proposal: the server refuses it for the bootstrap person
	// (mayProposeRoles).
	withTwoPerson := strings.Replace(two, "settings {",
		"settings {\n  two_person       = false", 1)
	withTwoPerson = strings.Replace(withTwoPerson, `group "ops" {`, "group \"ops\" {\n  description = \"x\"", 1) +
		"\n\nroles {\n  owners = [\"gracie\"]\n}\n"
	code, out := proposePeopleOfLegacy(t, h, cookie, withTwoPerson, "Make myself the owner")
	if code != 400 || len(rolesErrorCodes(out)) != 1 || rolesErrorCodes(out)[0] != "owner_first" {
		t.Fatalf("bootstrap proposal with two_person: %d %v, want 400 owner_first (not the bootstrap proposal, and no owner yet)", code, out)
	}

	// The roles-only bootstrap proposal is accepted.
	rolesOnly := two + "\n\nroles {\n  owners = [\"gracie\"]\n}\n"
	code, out = proposePeopleOfLegacy(t, h, cookie, rolesOnly, "Make myself the owner")
	if code != 201 {
		t.Fatalf("roles-only bootstrap proposal: %d %v, want 201", code, out)
	}
	var created struct{ ID string }
	created.ID, _ = out["id"].(string)
	code, out = ownerApprove(t, e, h, cookie, created.ID, "gracie")
	if code != 200 {
		t.Fatalf("bootstrap approval: %d %v, want 200", code, out)
	}
	if out["state"] != "applied" {
		t.Fatalf("state = %v, want applied", out["state"])
	}

	// two_person now defaults to true (the policy has a roles block and
	// never wrote the setting), so the owner may not approve their own
	// proposal: the two-person rule is on. The follow-up writes
	// two_person = false (a draft that leaves the policy with one approver
	// and the two-person rule on is a policy nobody can change again, and
	// the server refuses it) — the rule that applies to the approval is
	// the one of the policy in force, which has it on.
	code, out = rolesPropose(t, h, cookie, strings.Replace(two, "max_ttl   = \"1h\"", "max_ttl   = \"30m\"", 1)+"\n\nroles {\n  owners = [\"gracie\"]\n}\n",
		"narrow the ttl")
	if code != 201 {
		t.Fatalf("follow-up proposal: %d %v, want 201", code, out)
	}
	id, _ := out["id"].(string)
	code, out = ownerApprove(t, e, h, cookie, id, "gracie")
	if code != 403 {
		t.Fatalf("the owner approves their own proposal: %d %v, want 403 (two_person must default to true)", code, out)
	}
	if out["error"] != "own_proposal" {
		t.Fatalf("error = %v, want own_proposal", out["error"])
	}
}

// TestRolesTwoPersonNoteOnTeamsPage: an owner of a policy whose settings
// block writes two_person = false explicitly sees the note on the Teams
// page ("The two-person rule is off because only one person can approve
// policy changes. Add a second approver, then turn it on in Rules.", with a
// link to /docs/roles). An owner of a policy with the default two_person
// (or none written) does not see it.
func TestRolesTwoPersonNoteOnTeamsPage(t *testing.T) {
	t.Parallel()
	const note = "The two-person rule is off because only one person can approve changes. Add a second approver, then turn it on in the People text."

	// A one-person install after the bootstrap proposal: two_person =
	// false is written explicitly, and gracie is the owner.
	twoPersonFalse := strings.Replace(bootstrapTwoPersonPolicyText, "settings {",
		"settings {\n  two_person       = false", 1) +
		"\n\nroles {\n  owners = [\"gracie\"]\n}\n"
	e := rolesSetup(t, twoPersonFalse, "")
	h := e.env.srv.Routes()
	code, body := rolesGetPage(t, h, "/people", e.cookie(t, h, "gracie"))
	if code != 200 {
		t.Fatalf("GET /teams (owner, two_person = false): %d", code)
	}
	if !strings.Contains(body, note) {
		t.Errorf("the owner's Teams page has no two-person note: %q", note)
	}
	if !strings.Contains(body, `<a href="/docs/roles">`) {
		t.Error("the two-person note has no link to /docs/roles")
	}
	if !strings.Contains(body, `id="two-person-note"`) {
		t.Error("the two-person note element is not rendered")
	}

	// A member of the same policy does not see the note (it is for owners).
	code, body = rolesGetPage(t, h, "/people", e.cookie(t, h, "bob"))
	if code != 200 {
		t.Fatalf("GET /teams (member): %d", code)
	}
	if strings.Contains(body, note) {
		t.Error("the member's Teams page shows the two-person note: only an owner sees it")
	}

	// An owner of a policy without a written two_person (the default, true
	// once the roles block exists) does not see the note.
	e2 := rolesSetup(t, rolesPolicyText, "")
	h2 := e2.env.srv.Routes()
	code, body = rolesGetPage(t, h2, "/people", e2.cookie(t, h2, "gracie"))
	if code != 200 {
		t.Fatalf("GET /teams (owner, default two_person): %d", code)
	}
	if strings.Contains(body, note) {
		t.Error("the owner's Teams page shows the two-person note: two_person is not written false")
	}
}

// TestRolesPendingReasonFromCreation: the proposal list carries the pending
// reason from creation, not only after an approval: a proposal that needs
// an owner's signature shows owner_approval_required right after it is
// created, and a proposal that needs no owner shows no reason (the
// two-person rule is not a pending reason, so it stays
// absent).
func TestRolesPendingReasonFromCreation(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, ownerPolicyText, "") // gracie owner, two_person = false, one approver group
	h := e.env.srv.Routes()
	cookie := e.cookie(t, h, "gracie")

	// A roles change: it needs an owner's signature from creation.
	text := strings.Replace(ownerPolicyText, `owners = ["gracie"]`, `owners = ["gracie", "alice"]`, 1)
	code, out := proposePeopleOfLegacy(t, h, cookie, text, "make alice an owner")
	if code != 201 {
		t.Fatalf("proposal: %d %v, want 201", code, out)
	}
	id, _ := out["id"].(string)

	req := httptest.NewRequest("GET", "/api/policy/proposals", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /api/policy/proposals: %d", rec.Code)
	}
	var list []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("proposals = %d, want 1", len(list))
	}
	if list[0]["id"] != id {
		t.Fatalf("proposal id = %v, want %s", list[0]["id"], id)
	}
	if reason, _ := list[0]["reason"].(string); reason != "owner_approval_required" {
		t.Fatalf("reason from creation = %v, want owner_approval_required", list[0]["reason"])
	}

	// A change that adds an approver: it weakens who approves, so it
	// needs an owner's signature from creation too.
	other := strings.Replace(ownerPolicyText, `members = ["gracie", "alice", "bob"]`, `members = ["gracie", "alice", "bob", "carol"]`, 1)
	code, out = proposePeopleOfLegacy(t, h, cookie, other, "add carol")
	if code != 201 {
		t.Fatalf("proposal: %d %v, want 201", code, out)
	}
	otherID, _ := out["id"].(string)

	// A change that needs no owner: a description on a rule.
	third := strings.Replace(ownerPolicyText, `rule "web-access" {`, "rule \"web-access\" {\n  description = \"x\"", 1)
	code, out = rolesPropose(t, h, cookie, third, "describe the rule")
	if code != 201 {
		t.Fatalf("proposal: %d %v, want 201", code, out)
	}
	thirdID, _ := out["id"].(string)

	req = httptest.NewRequest("GET", "/api/policy/proposals", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /api/policy/proposals: %d", rec.Code)
	}
	list = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	var sawOther, sawThird bool
	for _, p := range list {
		switch p["id"] {
		case otherID:
			sawOther = true
			if reason, _ := p["reason"].(string); reason != "owner_approval_required" {
				t.Fatalf("reason of the approver proposal = %v, want owner_approval_required", p["reason"])
			}
		case thirdID:
			sawThird = true
			if _, ok := p["reason"]; ok {
				t.Fatalf("no-owner proposal has a reason %v from creation", p["reason"])
			}
		}
	}
	if !sawOther || !sawThird {
		t.Fatalf("proposals = %v, want the approver proposal and the no-owner proposal", list)
	}
}

// TestRolesUnknownSkillPathIsNotFound: an unknown skill path
// (/skills/<x>/SKILL.md) returns 404 text/plain without a session — not a
// redirect to sign-in and not the app's page.
func TestRolesUnknownSkillPathIsNotFound(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	for _, path := range []string{
		"/skills/nope/SKILL.md",
		"/skills/nope/other.md",
		"/skills/nope",
		"/skills/aja/other.md",
	} {
		req := httptest.NewRequest("GET", path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 404 {
			t.Errorf("GET %s: status %d, want 404", path, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "text/plain; charset=utf-8" {
			t.Errorf("GET %s: Content-Type = %q, want text/plain; charset=utf-8", path, ct)
		}
		if loc := rec.Header().Get("Location"); loc != "" {
			t.Errorf("GET %s: Location = %q, want none (no redirect)", path, loc)
		}
		if body, _ := io.ReadAll(rec.Body); strings.Contains(string(body), "signin") || strings.Contains(string(body), "<!DOCTYPE") {
			t.Errorf("GET %s: the body is not a plain-text 404: %q", path, string(body[:min(len(body), 80)]))
		}
	}

	// The known skill paths keep working, without a session.
	for _, path := range []string{"/skills", "/skills/aja/SKILL.md"} {
		req := httptest.NewRequest("GET", path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Errorf("GET %s: status %d, want 200", path, rec.Code)
		}
	}
}

// bootstrapTwoApproversPolicyText is bootstrapTwoPersonPolicyText with a second
// person in the approver team: not a one-person install.
var bootstrapTwoApproversPolicyText = strings.Replace(bootstrapTwoPersonPolicyText, `members = ["gracie"]`, `members = ["gracie", "alice"]`, 1)

// Tests for the bootstrap one-person check (docs/policy.md): it reads the approver count the
// server computes (policy_approver_count in /api/me), the pending reason is
// present from creation on the proposal list and the single-proposal API,
// and the friendly error text stands alone (no "Error: " prefix).
//
// Every path of the test config points into t.TempDir().

// approverCountTwoApproversPolicyText is a policy with two distinct members in the
// policy-approver group: the bootstrap one-person check must count 2 (not
// fewer) so the bootstrap proposal does not write two_person = false.
var approverCountTwoApproversPolicyText = rolesNoRolesPolicy("admins", `"gracie", "sam"`)

// approverCountOneApproverPolicyText is a policy with one member in the
// policy-approver group: the bootstrap one-person check must count 1.
var approverCountOneApproverPolicyText = rolesNoRolesPolicy("admins", `"gracie"`)

// TestRolesMeReturnsPolicyApproverCount: GET /api/me returns the
// policy_approver_count computed with distinctPolicyApproverCount (the
// distinct members of every group named in policy_approvers). Two members
// in the group give 2; one member gives 1. The client (inbox.js) uses this
// value instead of parsing the policy text.
func TestRolesMeReturnsPolicyApproverCount(t *testing.T) {
	t.Parallel()
	// Two approvers: /api/me returns 2.
	e := rolesSetup(t, approverCountTwoApproversPolicyText, "")
	h := e.env.srv.Routes()
	cookie := e.cookie(t, h, "gracie")

	req := httptest.NewRequest("GET", "/api/me", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /api/me (two approvers): %d %s", rec.Code, rec.Body.String())
	}
	var me map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &me); err != nil {
		t.Fatal(err)
	}
	if got, _ := me["policy_approver_count"].(float64); got != 2 {
		t.Errorf("policy_approver_count = %v, want 2 (two distinct members in the admins group)", me["policy_approver_count"])
	}

	// One approver: /api/me returns 1.
	e2 := rolesSetup(t, approverCountOneApproverPolicyText, "")
	h2 := e2.env.srv.Routes()
	cookie2 := e2.cookie(t, h2, "gracie")

	req2 := httptest.NewRequest("GET", "/api/me", nil)
	req2.Header.Set("Cookie", "aja_session="+cookie2)
	rec2 := httptest.NewRecorder()
	h2.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("GET /api/me (one approver): %d %s", rec2.Code, rec2.Body.String())
	}
	var me2 map[string]any
	if err := json.Unmarshal(rec2.Body.Bytes(), &me2); err != nil {
		t.Fatal(err)
	}
	if got, _ := me2["policy_approver_count"].(float64); got != 1 {
		t.Errorf("policy_approver_count = %v, want 1 (one member in the admins group)", me2["policy_approver_count"])
	}
}

// TestRolesPendingReasonFromCreationOnList: a proposal that adds an allow
// rule needs an owner's signature. The list returns the pending reason from creation, before anyone
// approves.
func TestRolesPendingReasonFromCreationOnList(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, rolesPolicyText, "")
	h := e.env.srv.Routes()
	cookie := e.cookie(t, h, "gracie")

	// A proposal that adds an allow rule: it widens the allow rules, so it
	// needs an owner's signature from creation (PreapprovalWidened).
	newRule := `rule "db-access" {
  agents   = ["*"]
  decision = "allow"
  max_ttl  = "30m"
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["ls"]
  }
}

`
	text := rolesPolicyText + "\n" + newRule
	code, out := rolesPropose(t, h, cookie, text, "add an allow rule")
	if code != 201 {
		t.Fatalf("proposal: %d %v, want 201", code, out)
	}
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatal("no proposal id")
	}

	// The list: the entry has the pending reason from creation.
	req := httptest.NewRequest("GET", "/api/policy/proposals", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /api/policy/proposals: %d", rec.Code)
	}
	var list []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	var entry map[string]any
	for _, p := range list {
		if p["id"] == id {
			entry = p
		}
	}
	if entry == nil {
		t.Fatalf("the proposal is not in the list")
	}
	if reason, _ := entry["reason"].(string); reason != "owner_approval_required" {
		t.Errorf("list: reason = %v, want owner_approval_required (from creation, before any approval)", entry["reason"])
	}
}
