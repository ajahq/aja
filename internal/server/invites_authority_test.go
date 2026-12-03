package server_test

import (
	"encoding/json"
	"github.com/ajahq/aja/internal/passkey/softkey"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Tests for a name that carries authority in the policy gets its
// first passkey only through an invite created by an owner.
//
// The rule closes two holes. An admin could create an invite for a name the
// policy gives approval rights to (an owner, an admin, a member of an
// approver group, the recovery owner) and redeem the link with their own
// key: the passkey would be stored under that name and the redeemer would
// hold that person's role and approval rights. An OIDC session could take
// the first passkey of a name that carries authority: whoever holds the
// linked IdP account would become that person's approver signature.
//
// The names that carry authority are the ones the policy in force names as
// an owner or an admin in the roles block, the members of the groups the
// policy uses as approvers (a rule's approvers or
// settings.policy_approvers) and the config's recovery_owner.

// authorityPolicy: gracie is an owner, alice is an admin, frank is an owner who
// has no passkey yet, dave is a member of the group the rule uses as
// approvers and erin is a member of the group the settings block uses as
// policy approvers. alice is in the policy-approver group too, so she may
// propose and approve a policy change.
const authorityPolicy = `group "ops" {
  members = ["gracie", "alice", "dave"]
}

group "sec" {
  members = ["alice", "erin"]
}

group "founders" {
  members = ["frank"]
}

roles {
  owners = ["gracie", "frank"]
  admins = ["alice"]
}

settings {
  policy_approvers = ["sec"]
  policy_approvals = 1
  two_person       = false
}

rule "web-access" {
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`

// authorityPlainPolicy: newcomer is in a group the policy never uses as
// approvers, so the name carries no authority at all.
const authorityPlainPolicy = `group "ops" {
  members = ["gracie", "dave"]
}

group "plain" {
  members = ["newcomer"]
}

group "sec" {
  members = ["alice"]
}

roles {
  owners = ["gracie"]
  admins = ["alice"]
}

settings {
  policy_approvers = ["sec"]
  policy_approvals = 1
  two_person       = false
}

rule "web-access" {
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`

// authorityBootstrapPolicy: no roles block, so the bootstrap person (gracie) is
// the installation's owner and the only person who
// may create an invite.
const authorityBootstrapPolicy = `group "ops" {
  members = ["gracie", "dave"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-access" {
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`

// setupAuthorityServer starts a server with the given policy and seeds one soft
// passkey for each of the given people (the keys are returned, so the test
// can sign in as them). mutate may add config keys (the recovery owner, for
// instance); it runs before the server starts.
func setupAuthorityServer(t *testing.T, policyText string, people []string, mutate func(cfg map[string]any)) (*testEnv, map[string]*softPasskey) {
	t.Helper()
	dir := t.TempDir()

	keys := map[string]*softPasskey{}
	var pks []map[string]any
	for _, p := range people {
		spki, priv, err := softkey.NewEd25519()
		if err != nil {
			t.Fatal(err)
		}
		keys[p] = &softPasskey{spki: spki, credID: "cred--_-" + p, priv: priv}
		pks = append(pks, map[string]any{
			"person":          p,
			"name":            p + "-phone",
			"credential_id":   "cred--_-" + p,
			"public_key_spki": spki,
			"alg":             -8,
			"created_at":      1,
		})
	}
	raw, err := json.Marshal(pks)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "passkeys.json"), raw, 0600); err != nil {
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

	env := setupServerInDir(t, dir, func(cfg map[string]any) {
		cfg["policy_file"] = policyPath
		cfg["policy_history_dir"] = histDir
		if mutate != nil {
			mutate(cfg)
		}
	})
	return env, keys
}

// setupAuthorityOIDCServer starts a server with the OIDC sign-in configured
// against the fake provider and the given policy.
func setupAuthorityOIDCServer(t *testing.T, prov *fakeProvider, subjects map[string]string, policyText string) *oidcEnv {
	t.Helper()
	dir := t.TempDir()
	secretFile := filepath.Join(dir, "oidc-secret")
	if err := os.WriteFile(secretFile, []byte(oidcTestSecret), 0600); err != nil {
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
	env := setupServerInDir(t, dir, func(cfg map[string]any) {
		cfg["policy_file"] = policyPath
		cfg["policy_history_dir"] = histDir
		cfg["oidc"] = map[string]any{
			"issuer":             prov.issuer(),
			"client_id":          oidcTestClientID,
			"client_secret_file": secretFile,
			"subjects":           subjects,
		}
	})
	// The fake provider serves HTTPS with its own certificate: the client
	// that trusts it is the one the server uses for the provider's calls.
	env.srv.SetOIDCClient(prov.srv.Client())
	return &oidcEnv{env: env, h: env.srv.Routes(), prov: prov}
}

// authorityInvite creates an invite for the given name with the given session
// and returns the status code and the decoded answer.
func authorityInvite(t *testing.T, h http.Handler, cookie, person string) (int, map[string]any) {
	t.Helper()
	return postJSONWithCookie(t, h, "POST", "/api/invites", cookie, map[string]any{"person": person})
}

// authorityRedeem redeems an invite with a fresh soft key and returns the
// response.
func authorityRedeem(t *testing.T, h http.Handler, token, name, credID string) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(withAtt(map[string]any{
		"token": token,
		"name":  name,
	}, attest(t, h, "invite", token, freshKey(t), credID)))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/invites/redeem", strings.NewReader(string(raw)))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// authorityErrorCode returns the error code of a response body ("" when the
// body carries none).
func authorityErrorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("bad JSON body %q: %v", rec.Body.String(), err)
	}
	code, _ := out["error"].(string)
	return code
}

// TestAdminCannotInviteAuthorityName: an admin (an admin, not an
// owner) may not create an invite for a name the policy gives approval
// rights to. The invite link is a bearer token: whoever creates one can
// redeem it, so an admin would become that person -- and hold that
// person's role. The refusal is 409 needs_owner_invite.
func TestAdminCannotInviteAuthorityName(t *testing.T) {
	t.Parallel()
	env, keys := setupAuthorityServer(t, authorityPolicy, []string{"gracie", "alice"}, func(cfg map[string]any) {
		cfg["recovery_owner"] = "hank"
	})
	h := env.srv.Routes()
	aliceCookie := signinSoftPasskey(t, env, h, keys["alice"])

	for _, tc := range []struct {
		name   string
		person string
		why    string
	}{
		{"owner", "frank", "an owner in the roles block"},
		{"rule approver", "dave", "a member of the group the rule uses as approvers"},
		{"policy approver", "erin", "a member of the group in settings.policy_approvers"},
		{"recovery owner", "hank", "the recovery owner of the config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out := authorityInvite(t, h, aliceCookie, tc.person)
			if code != http.StatusConflict {
				t.Fatalf("invite for %s (%s): status = %d, want 409; body %v", tc.person, tc.why, code, out)
			}
			if out["error"] != "needs_owner_invite" {
				t.Fatalf("error = %v, want needs_owner_invite", out["error"])
			}
			want := "Only an owner can invite " + tc.person + ": that name already has approval rights in the policy."
			if out["message"] != want {
				t.Fatalf("message = %v, want %q", out["message"], want)
			}
		})
	}
}

// TestOwnerCanInviteAuthorityName: an owner may create the invite for
// a name that carries authority, and the invitee redeems it: the first
// passkey of that name is then the invitee's.
func TestOwnerCanInviteAuthorityName(t *testing.T) {
	t.Parallel()
	env, keys := setupAuthorityServer(t, authorityPolicy, []string{"gracie", "alice"}, nil)
	h := env.srv.Routes()
	gracieCookie := signinSoftPasskey(t, env, h, keys["gracie"])

	code, out := authorityInvite(t, h, gracieCookie, "dave")
	if code != http.StatusOK {
		t.Fatalf("owner's invite: status = %d, want 200; body %v", code, out)
	}
	url, _ := out["url"].(string)
	token := inviteToken(url)
	if token == "" {
		t.Fatalf("no token in the invite URL %q", url)
	}

	rec := authorityRedeem(t, h, token, "dave-phone", "cred-dave-_-")
	if rec.Code != http.StatusOK {
		t.Fatalf("redeem: status = %d, want 200; body %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["state"] != "registered" {
		t.Fatalf("state = %v, want registered", body["state"])
	}
	// The passkey belongs to the invited person: the redeem signs him in.
	cookie := ""
	if c := findCookie(rec, "aja_session"); c != nil {
		cookie = c.Value
	}
	if cookie == "" {
		t.Fatal("the redeem set no session cookie")
	}
	code, me := meGet(t, h, cookie)
	if code != http.StatusOK {
		t.Fatalf("GET /api/me: status = %d, want 200; body %v", code, me)
	}
	if me["person"] != "dave" {
		t.Fatalf("person = %v, want dave", me["person"])
	}
}

// TestAdminCanInvitePlainName: an admin may still create an invite for
// a name that carries no authority: the rule only names the people the
// policy gives approval rights to.
func TestAdminCanInvitePlainName(t *testing.T) {
	t.Parallel()
	env, keys := setupAuthorityServer(t, authorityPolicy, []string{"gracie", "alice"}, nil)
	h := env.srv.Routes()
	aliceCookie := signinSoftPasskey(t, env, h, keys["alice"])

	code, out := authorityInvite(t, h, aliceCookie, "newcomer")
	if code != http.StatusOK {
		t.Fatalf("admin's invite for a plain name: status = %d, want 200; body %v", code, out)
	}
	url, _ := out["url"].(string)
	token := inviteToken(url)
	if token == "" {
		t.Fatalf("no token in the invite URL %q", url)
	}
	rec := authorityRedeem(t, h, token, "newcomer-phone", "cred-newcomer-_-")
	if rec.Code != http.StatusOK {
		t.Fatalf("redeem: status = %d, want 200; body %s", rec.Code, rec.Body.String())
	}
}

// TestRedeemRefusedWhenPolicyGivesAuthority: an invite created while
// the name carried no authority is refused at redeem time when the policy
// has changed since: the name carries authority now, and the invite was not
// created by an owner.
func TestRedeemRefusedWhenPolicyGivesAuthority(t *testing.T) {
	t.Parallel()
	env, keys := setupAuthorityServer(t, authorityPolicy, []string{"gracie", "alice"}, nil)
	h := env.srv.Routes()
	aliceCookie := signinSoftPasskey(t, env, h, keys["alice"])

	// carol carries no authority yet: the admin may invite her.
	code, out := authorityInvite(t, h, aliceCookie, "carol")
	if code != http.StatusOK {
		t.Fatalf("admin's invite for carol: status = %d, want 200; body %v", code, out)
	}
	url, _ := out["url"].(string)
	token := inviteToken(url)
	if token == "" {
		t.Fatalf("no token in the invite URL %q", url)
	}

	// The policy now gives carol approval rights: she joins the group the
	// rule uses as approvers.
	canon, _ := getText(t, h, aliceCookie, "people")
	const oldMembers = `  members = ["gracie", "alice", "dave"]`
	const newMembers = `  members = ["gracie", "alice", "carol", "dave"]`
	if strings.Count(canon, oldMembers) != 1 {
		t.Fatalf("canonical People text: want exactly one ops members line, got:\n%s", canon)
	}
	text := strings.Replace(canon, oldMembers, newMembers, 1)
	pcode, pout := proposeText(t, h, aliceCookie, "people", text, "carol to ops")
	if pcode != http.StatusCreated {
		t.Fatalf("proposal: status = %d, want 201; body %v", pcode, pout)
	}
	var pr struct {
		ID string `json:"id"`
	}
	pr.ID, _ = pout["id"].(string)
	// alice (a policy approver) approves her own proposal: two_person is
	// off. Adding a person to an approver group weakens who approves, so
	// the change also needs an owner's signature: gracie signs.
	code, out = proposalDecision(t, env, h, aliceCookie, pr.ID, "/approve", keys["alice"])
	if code != http.StatusOK {
		t.Fatalf("approve: status = %d, want 200; body %v", code, out)
	}
	gracieCookie := signinSoftPasskey(t, env, h, keys["gracie"])
	code, out = proposalDecision(t, env, h, gracieCookie, pr.ID, "/approve", keys["gracie"])
	if code != http.StatusOK {
		t.Fatalf("owner approve: status = %d, want 200; body %v", code, out)
	}
	if out["state"] != "applied" {
		t.Fatalf("approve: state = %v, want applied", out["state"])
	}

	// The redeem is refused: the name carries authority now and the invite
	// was created by an admin, not by an owner.
	rec := authorityRedeem(t, h, token, "carol-phone", "cred-carol_-")
	if rec.Code != http.StatusConflict {
		t.Fatalf("redeem after the policy change: status = %d, want 409; body %s", rec.Code, rec.Body.String())
	}
	if got := authorityErrorCode(t, rec); got != "needs_owner_invite" {
		t.Fatalf("redeem after the policy change: error = %q, want needs_owner_invite", got)
	}
}

// TestOIDCFirstPasskeyRefusedForAuthorityName: an OIDC session for a
// person with no passkey may take their first one within ten minutes, but
// not when the name carries authority in the policy: whoever holds the
// linked IdP account would become that person's approver signature. Such a
// person uses an owner's invite instead.
func TestOIDCFirstPasskeyRefusedForAuthorityName(t *testing.T) {
	t.Parallel()
	prov := newFakeProvider(t)
	env := setupAuthorityOIDCServer(t, prov, map[string]string{oidcTestSubject: "dave"}, authorityPolicy)

	base := time.Now()
	env.env.srv.SetNow(func() time.Time { return base })
	token := signInOIDC(t, env, base)

	// Seven minutes after the OIDC sign-in the ten-minute window is open,
	// but dave's name carries authority (he is in the group the rule uses
	// as approvers), so the first passkey is refused.
	env.env.srv.SetNow(func() time.Time { return base.Add(7 * time.Minute) })
	rec := addPasskey(t, env, token, "first-passkey")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("add passkey: status = %d, want 403; body %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "reauth_required") {
		t.Fatalf("body = %q, want the reauth_required error", rec.Body.String())
	}
}

// TestOIDCFirstPasskeyAllowedForPlainName: the OIDC first-passkey path
// is unchanged for a person whose name carries no authority: they may
// register their first passkey within ten minutes of the OIDC sign-in.
func TestOIDCFirstPasskeyAllowedForPlainName(t *testing.T) {
	t.Parallel()
	prov := newFakeProvider(t)
	env := setupAuthorityOIDCServer(t, prov, map[string]string{oidcTestSubject: "newcomer"}, authorityPlainPolicy)
	// The installation is set up: the bootstrap person has a passkey.
	registerSoftPasskey(t, env.env, env.h, "sec3a-bootstrap-")

	base := time.Now()
	env.env.srv.SetNow(func() time.Time { return base })
	token := signInOIDC(t, env, base)

	env.env.srv.SetNow(func() time.Time { return base.Add(7 * time.Minute) })
	if code := addPasskey(t, env, token, "first-passkey").Code; code != http.StatusOK {
		t.Fatalf("add passkey: status = %d, want 200", code)
	}
}

// TestBootstrapPersonCanInvite: while the policy has no roles block
// the bootstrap person is the installation's owner
// and the only person who may create an invite, so they may invite a name
// that carries authority: the rule must not lock the installation out of
// its own administration.
func TestBootstrapPersonCanInvite(t *testing.T) {
	t.Parallel()
	env, keys := setupAuthorityServer(t, authorityBootstrapPolicy, []string{"gracie"}, nil)
	h := env.srv.Routes()
	gracieCookie := signinSoftPasskey(t, env, h, keys["gracie"])

	code, out := authorityInvite(t, h, gracieCookie, "dave")
	if code != http.StatusOK {
		t.Fatalf("bootstrap person's invite: status = %d, want 200; body %v", code, out)
	}
	url, _ := out["url"].(string)
	token := inviteToken(url)
	if token == "" {
		t.Fatalf("no token in the invite URL %q", url)
	}
	rec := authorityRedeem(t, h, token, "dave-phone", "cred-dave-_-")
	if rec.Code != http.StatusOK {
		t.Fatalf("redeem: status = %d, want 200; body %s", rec.Code, rec.Body.String())
	}
}
