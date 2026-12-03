// Tests of the permanent retired names: a name used by an agent or a person
// is never used again (retirednames.go).

package server_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/server"
)

// retEnrol enrols an agent with the owner's approval; it fails the test when
// the enrolment is refused.
func (e *siteEnv) retEnrol(t *testing.T, name, token string) {
	t.Helper()
	code, out := enrollPost(t, e.h, "10.9.0.1", enrollBody(name, token))
	if code != 202 {
		t.Fatalf("enrol %s: %d %v", name, code, out)
	}
	id, _ := out["id"].(string)
	doc := enrollDocument(t, e.h, e.ownerC, id)
	code, out, _ = e.req(t, e.ownerC, "POST", "/api/agents/enrollments/"+id+"/approve", signDoc(t, e.owner, doc))
	if code != 200 {
		t.Fatalf("approve %s: %d %v", name, code, out)
	}
}

// retRemove removes an enrolled agent with the owner's passkey.
func (e *siteEnv) retRemove(t *testing.T, name string) {
	t.Helper()
	_, _, doc := e.req(t, e.ownerC, "GET", "/api/agents/decision-document?action=remove&name="+name, nil)
	code, out, _ := e.req(t, e.ownerC, "POST", "/api/agents/"+name+"/remove", signDoc(t, e.owner, doc))
	if code != 200 {
		t.Fatalf("remove %s: %d %v", name, code, out)
	}
}

func (e *siteEnv) retEnrolRefused(t *testing.T, name string) {
	t.Helper()
	code, out := enrollPost(t, e.h, "10.9.0.2", enrollBody(name, "tok-"+name))
	// The anonymous join cannot tell a retired name from a name in use.
	if code != 409 || out["error"] != "not_available" {
		t.Errorf("enrol %q: %d %v, want 409 not_available", name, code, out)
	}
}

func (e *siteEnv) retEditState(t *testing.T, edit func(doc map[string]any)) {
	t.Helper()
	p := filepath.Join(e.dir, "state.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	edit(doc)
	raw, _ = json.Marshal(doc)
	if err := os.WriteFile(p, raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestRetiredAgentNameIsNeverReused(t *testing.T) {
	e := setupPools(t)
	e.retEnrol(t, "helper", "tok-helper-1")
	e.retRemove(t, "helper")
	e.retEnrolRefused(t, "helper")
	// Another name is still fine.
	e.retEnrol(t, "helper2", "tok-helper-2")
	// The list survives a restart.
	e2 := navRestartSite(t, e)
	e2.retEnrolRefused(t, "helper")
}

func TestRetiredNameIsRefusedAtApproval(t *testing.T) {
	e := setupPools(t)
	// A join request waits while the name is retired by another route: the
	// approval re-checks.
	code, out := enrollPost(t, e.h, "10.9.0.3", enrollBody("later", "tok-later"))
	if code != 202 {
		t.Fatalf("enrol: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	e.srv.RetireNameForTest("later", "agent")
	doc := enrollDocument(t, e.h, e.ownerC, id)
	code, out, _ = e.req(t, e.ownerC, "POST", "/api/agents/enrollments/"+id+"/approve", signDoc(t, e.owner, doc))
	if code != 409 || out["error"] != "name_retired" {
		t.Errorf("approve: %d %v, want 409 name_retired", code, out)
	}
}

func TestRetiredPersonNameCannotBeInvited(t *testing.T) {
	e := setupPools(t)
	// bob's passkeys are removed from the passkeys file (an operator edit).
	p := filepath.Join(e.dir, "passkeys.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var list []map[string]any
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	var kept []map[string]any
	for _, pk := range list {
		if pk["person"] != "bob" {
			kept = append(kept, pk)
		}
	}
	if len(kept) == len(list) {
		t.Fatal("bob has no passkey in the file")
	}
	raw, _ = json.Marshal(kept)
	if err := os.WriteFile(p, raw, 0600); err != nil {
		t.Fatal(err)
	}
	e2 := navRestartSite(t, e)
	for _, name := range []string{"bob"} {
		code, out, _ := e2.req(t, e2.ownerC, "POST", "/api/invites", map[string]any{"person": name})
		if code != 409 || out["error"] != "name_retired" {
			t.Errorf("invite %q: %d %v, want 409 name_retired", name, code, out)
		}
	}
	// A new name is fine.
	if code, out, _ := e2.req(t, e2.ownerC, "POST", "/api/invites", map[string]any{"person": "carol"}); code != 200 {
		t.Errorf("invite carol: %d %v", code, out)
	}
}

func TestPoolNeverMakesARetiredName(t *testing.T) {
	e := setupPools(t)
	e.srv.RetireNameForTest("ci-abcdef", "agent")
	if !e.srv.PoolNameInUseForTest("ci-abcdef") || !e.srv.PoolNameInUseForTest("CI-ABCDEF") {
		t.Error("a pool may generate a retired name")
	}
	if e.srv.PoolNameInUseForTest("ci-abcdeg") {
		t.Error("an unused name is refused")
	}
}

func TestRetiredNamesAreSeededFromTombstones(t *testing.T) {
	e := setupPools(t)
	e.retEnrol(t, "oldone", "tok-oldone")
	e.retRemove(t, "oldone")
	// The state file of the version before: tombstones, no retired list.
	e.retEditState(t, func(doc map[string]any) {
		delete(doc, "retired_names")
		delete(doc, "names_seeded")
		delete(doc, "seen_names")
	})
	e2 := navRestartSite(t, e)
	e2.retEnrolRefused(t, "oldone")
}

func TestRetiredNamesAreNotCapped(t *testing.T) {
	e := setupPools(t)
	const n = 650 // more than the 500 tombstones
	e.retEditState(t, func(doc map[string]any) {
		var list []map[string]any
		for i := 0; i < n; i++ {
			list = append(list, map[string]any{"name": fmt.Sprintf("gone%d", i), "kind": "agent", "at": 1})
		}
		doc["retired_names"] = list
		doc["names_seeded"] = true
	})
	e2 := navRestartSite(t, e)
	for _, i := range []int{0, 1, n - 1} {
		e2.retEnrolRefused(t, fmt.Sprintf("gone%d", i))
	}
	// A write after the restart keeps all of them.
	e2.retEnrol(t, "fresh", "tok-fresh")
	e3 := navRestartSite(t, e2)
	e3.retEnrolRefused(t, "gone0")
	e3.retEnrolRefused(t, fmt.Sprintf("gone%d", n-1))
}

// releaseRetiredNamesInState drops the retired list from a state file (and
// marks it seeded), for the tests that bring a removed name back.
func releaseRetiredNamesInState(t *testing.T, path string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	delete(doc, "retired_names")
	delete(doc, "seen_names")
	doc["names_seeded"] = json.RawMessage("true")
	raw, _ = json.Marshal(doc)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
}

// setConfig edits the config file of the site.
func (e *siteEnv) setConfig(t *testing.T, mutate func(cfg map[string]any)) {
	t.Helper()
	raw, err := os.ReadFile(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	mutate(cfg)
	raw, _ = json.Marshal(cfg)
	if err := os.WriteFile(e.cfgPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
}

// dropPasskeysOf removes the passkeys of the given people from the file; an
// empty list wipes the file.
func (e *siteEnv) dropPasskeysOf(t *testing.T, people ...string) {
	t.Helper()
	p := filepath.Join(e.dir, "passkeys.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var list []map[string]any
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	kept := []map[string]any{}
	for _, pk := range list {
		drop := len(people) == 0
		for _, n := range people {
			if pk["person"] == n {
				drop = true
			}
		}
		if !drop {
			kept = append(kept, pk)
		}
	}
	raw, _ = json.Marshal(kept)
	if err := os.WriteFile(p, raw, 0600); err != nil {
		t.Fatal(err)
	}
}

// startNew starts a server on the config of the site.
func (e *siteEnv) startNew(t *testing.T) (*server.Server, error) {
	t.Helper()
	c, err := config.Load(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s, err := server.New(c)
	if err == nil {
		t.Cleanup(s.Stop)
	}
	return s, err
}

func hasName(list []string, name string) bool {
	for _, n := range list {
		if n == name {
			return true
		}
	}
	return false
}

// H1: an OIDC subject mapped to a retired person stops the start.
func TestOIDCSubjectOfRetiredPersonStopsTheStart(t *testing.T) {
	e := setupPools(t)
	e.dropPasskeysOf(t, "bob")
	if s, err := e.startNew(t); err != nil || !hasName(s.RetiredNamesForTest(), "bob") {
		t.Fatalf("restart: %v", err)
	}
	secret := filepath.Join(e.dir, "oidc-secret")
	if err := os.WriteFile(secret, []byte("s3cret-value-for-test"), 0600); err != nil {
		t.Fatal(err)
	}
	e.setConfig(t, func(cfg map[string]any) {
		cfg["oidc"] = map[string]any{
			"issuer": "https://idp.example", "client_id": "aja", "client_secret_file": secret,
		}
	})
	// The link of the subject to the person is in the People text (an sso
	// block), not in the config.
	peoplePath := filepath.Join(e.dir, "people.aja")
	people, err := os.ReadFile(peoplePath)
	if err != nil {
		t.Fatal(err)
	}
	people = append(people, []byte("\nsso \"sub-of-newhire\" {\n  person = \"bob\"\n}\n")...)
	if err := os.WriteFile(peoplePath, people, 0600); err != nil {
		t.Fatal(err)
	}
	s, err := e.startNew(t)
	if err == nil {
		s.Stop()
		t.Fatal("the server started with an OIDC subject mapped to a retired person")
	}
	if !strings.Contains(err.Error(), "sub-of-newhire") || !strings.Contains(err.Error(), `"bob"`) {
		t.Errorf("error = %v", err)
	}
}

// H1: at runtime an OIDC sign-in under a retired name is refused, and so is
// the first passkey of such a session.
func TestOIDCRetiredPersonCannotSignInOrAddPasskey(t *testing.T) {
	t.Parallel()
	prov := newFakeProvider(t)
	env := setupAuthorityOIDCServer(t, prov, map[string]string{oidcTestSubject: "newcomer"}, authorityPlainPolicy)
	registerSoftPasskey(t, env.env, env.h, "sec3a-bootstrap-")
	base := time.Now()
	env.env.srv.SetNow(func() time.Time { return base })

	// A session that exists when the name is retired cannot add the first passkey.
	token := signInOIDC(t, env, base)
	env.env.srv.RetireNameForTest("newcomer", "person")
	env.env.srv.SetNow(func() time.Time { return base.Add(time.Minute) })
	if rec := addPasskey(t, env, token, "first-passkey"); rec.Code != http.StatusForbidden {
		t.Errorf("add passkey: %d, want 403 (%s)", rec.Code, rec.Body.String())
	}
	// A new sign-in is refused.
	st := startOIDC(t, env.h, "")
	env.prov.setToken(env.prov.claimsFor(oidcTestSubject, st.nonce), "RS256")
	rec := callbackOIDC(t, env.h, st, "the-code")
	if rec.Code == http.StatusFound || sessionCookie(rec) != "" {
		t.Errorf("callback: %d, want a refusal (%s)", rec.Code, rec.Body.String())
	}
}

// M3: after a wipe of the passkeys file the other people are retired, the
// bootstrap person is not; an earlier build's entry for it is ignored.
func TestPasskeysWipeKeepsAnchorNames(t *testing.T) {
	e := setupPools(t)
	e.retEditState(t, func(doc map[string]any) {
		doc["retired_names"] = []map[string]any{{"name": "gracie", "kind": "person", "at": 1}}
	})
	e.dropPasskeysOf(t)
	s, err := e.startNew(t)
	if err != nil {
		t.Fatal(err)
	}
	got := s.RetiredNamesForTest()
	if hasName(got, "gracie") || !hasName(got, "alice") || !hasName(got, "bob") {
		t.Errorf("retired = %v, want alice and bob but not gracie", got)
	}
}

// Lows: a null or blank entry in the list does not stop the start.
func TestNilRetiredEntriesAreSkipped(t *testing.T) {
	e := setupPools(t)
	e.retEditState(t, func(doc map[string]any) {
		doc["retired_names"] = []any{nil, map[string]any{"name": " ", "kind": "agent"}, map[string]any{"name": "kept", "kind": "agent", "at": 1}}
		doc["names_seeded"] = true
	})
	e2 := navRestartSite(t, e)
	e2.retEnrolRefused(t, "kept")
}

// M2: pool churn does not grow the retired list.
func TestPoolChurnDoesNotGrowRetiredNames(t *testing.T) {
	e := setupPools(t)
	fleet, keyID := e.readyPool(t, "ci", nil, map[string]any{"max_agents": 50, "joins_per_hour": 600})
	before := len(e.srv.RetiredNamesForTest())
	for i := 0; i < 5; i++ {
		if code, out := e.newJoin(t, "ci", fleet, keyID).send(t); code != 200 {
			t.Fatalf("join %d: %d %v", i, code, out)
		}
	}
	if code, out := e.poolAct(t, "remove_agents", "ci", "remove-agents"); code != 200 || out["removed"] != float64(5) {
		t.Fatalf("remove all: %d %v", code, out)
	}
	if got := len(e.srv.RetiredNamesForTest()); got != before {
		t.Errorf("retired names grew from %d to %d", before, got)
	}
	// Nor are the tombstones of pool agents seeded by an upgrade.
	e.retEditState(t, func(doc map[string]any) {
		delete(doc, "retired_names")
		delete(doc, "names_seeded")
		delete(doc, "seen_names")
	})
	s, err := e.startNew(t)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range s.RetiredNamesForTest() {
		if strings.HasPrefix(n, "ci-") {
			t.Errorf("pool name %s was retired", n)
		}
	}
}
