// Tests for deleting a pool (0.3.21): only a revoked pool with no agents goes,
// a passkey confirms it, and the name stays reserved for ever.

package server_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// poolDelete signs and posts a delete as the given person.
func (e *siteEnv) poolDelete(t *testing.T, cookie string, reg *softPasskey, pool string) (int, map[string]any) {
	t.Helper()
	code, _, doc := e.req(t, cookie, "GET", "/api/pools/document?action=delete&name="+pool, nil)
	if code != 200 {
		var out map[string]any
		_ = json.Unmarshal(doc, &out)
		return code, out
	}
	code, out, _ := e.req(t, cookie, "POST", "/api/pools/"+pool+"/delete", map[string]any{"assertion": siteAssert(reg, doc)})
	return code, out
}

func TestPoolDeleteRefusedWhileOpen(t *testing.T) {
	e := setupPools(t)
	e.readyPool(t, "ci", nil, nil)
	if code, out := e.poolDelete(t, e.ownerC, e.owner, "ci"); code != 409 || out["error"] != "pool_not_revoked" {
		t.Errorf("delete an open pool: %d %v, want 409 pool_not_revoked", code, out)
	}
	if code, _, _ := e.req(t, e.ownerC, "GET", "/api/pools/ci", nil); code != 200 {
		t.Errorf("the open pool is gone: %d", code)
	}
}

func TestPoolDeleteRefusedWithAgentsLiveOrSuspended(t *testing.T) {
	e := setupPools(t)
	fleet, keyID := e.readyPool(t, "ci", nil, nil)
	_, o1 := e.newJoin(t, "ci", fleet, keyID).send(t)
	_, o2 := e.newJoin(t, "ci", fleet, keyID).send(t)
	if code, out := e.poolAct(t, "revoke", "ci", "revoke"); code != 200 {
		t.Fatalf("revoke: %d %v", code, out)
	}
	if code, out := e.poolDelete(t, e.ownerC, e.owner, "ci"); code != 409 || out["error"] != "pool_has_agents" || out["count"] != float64(2) {
		t.Errorf("delete with two agents: %d %v, want 409 pool_has_agents count 2", code, out)
	}
	// A suspended agent still counts.
	name := o2["name"].(string)
	_, _, doc := e.req(t, e.adminC, "GET", "/api/agents/decision-document?action=suspend&name="+name, nil)
	if code, o, _ := e.req(t, e.adminC, "POST", "/api/agents/"+name+"/suspend", withReason(signDoc(t, e.admin, doc), "test")); code != 200 {
		t.Fatalf("suspend: %d %v", code, o)
	}
	e.removeAgent(t, o1["name"].(string))
	if code, out := e.poolDelete(t, e.ownerC, e.owner, "ci"); code != 409 || out["error"] != "pool_has_agents" || out["count"] != float64(1) {
		t.Errorf("delete with a suspended agent: %d %v, want 409 pool_has_agents count 1", code, out)
	}
	e.removeAgent(t, name)
	if code, out := e.poolDelete(t, e.ownerC, e.owner, "ci"); code != 200 {
		t.Errorf("delete once empty: %d %v", code, out)
	}
}

func (e *siteEnv) removeAgent(t *testing.T, name string) {
	t.Helper()
	_, _, rdoc := e.req(t, e.ownerC, "GET", "/api/agents/decision-document?action=remove&name="+name, nil)
	if code, o, _ := e.req(t, e.ownerC, "POST", "/api/agents/"+name+"/remove", signDoc(t, e.owner, rdoc)); code != 200 {
		t.Fatalf("remove %s: %d %v", name, code, o)
	}
}

func TestPoolDeleteRemovesThePoolAndKeepsTheNameForEver(t *testing.T) {
	e := setupPools(t)
	fleet, keyID := e.readyPool(t, "ci", nil, nil)
	e.readyPool(t, "keep", nil, nil)
	_, out := e.newJoin(t, "ci", fleet, keyID).send(t)
	e.removeAgent(t, out["name"].(string))
	if code, o := e.poolAct(t, "revoke", "ci", "revoke"); code != 200 {
		t.Fatalf("revoke: %d %v", code, o)
	}
	// A stray key file, as a failed revoke cleanup leaves one: delete removes it.
	kf := filepath.Join(e.dir, "pool-keys", keyID+".key")
	if err := os.WriteFile(kf, []byte("x\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if code, o := e.poolDelete(t, e.ownerC, e.owner, "ci"); code != 200 || o["deleted"] != "ci" {
		t.Fatalf("delete: %d %v", code, o)
	}
	if _, err := os.Stat(kf); !os.IsNotExist(err) {
		t.Errorf("the key file is still there: %v", err)
	}
	check := func(e *siteEnv, when string) {
		t.Helper()
		_, list, _ := e.req(t, e.ownerC, "GET", "/api/pools", nil)
		pools, _ := list["pools"].([]any)
		if len(pools) != 1 || pools[0].(map[string]any)["name"] != "keep" || list["deleted"] != float64(2) {
			t.Errorf("%s: pool list %v, want only keep and deleted 2", when, list)
		}
		code, gone, _ := e.req(t, e.ownerC, "GET", "/api/pools/ci", nil)
		if code != 410 || gone["error"] != "pool_deleted" {
			t.Errorf("%s: GET deleted pool: %d %v, want 410 pool_deleted", when, code, gone)
		}
		if code, _, _ := e.req(t, e.ownerC, "GET", "/api/pools/nosuch", nil); code != 404 {
			t.Errorf("%s: unknown pool: %d, want 404", when, code)
		}
		// The name is reserved: no pool and no agent can take it.
		if code, o := e.poolCreate(t, "ci", nil, nil); code != 409 || o["error"] != "name_taken" {
			t.Errorf("%s: new pool ci: %d %v, want 409 name_taken", when, code, o)
		}
		for _, n := range []string{"ci", "ci-abcdef"} {
			sum := sha256.Sum256([]byte("tok-" + n))
			code, o, _ := e.req(t, "", "POST", "/api/agents/enroll", map[string]any{
				"name": n, "description": "x", "token": "tok-" + n, "token_sha256": hex.EncodeToString(sum[:]),
			})
			if code != 409 || o["error"] != "not_available" {
				t.Errorf("%s: agent %q: %d %v, want 409 not_available", when, n, code, o)
			}
		}
		// A join to the deleted pool has nothing to join.
		if code, _ := e.newJoin(t, "ci", fleet, keyID).send(t); code == 200 {
			t.Errorf("%s: joined a deleted pool", when)
		}
		// Old events keep the pool name and the history still answers.
		_, au, _ := e.req(t, e.ownerC, "GET", "/api/audit?pool=ci", nil)
		var seen = map[string]bool{}
		evs, _ := au["events"].([]any)
		for _, x := range evs {
			seen[x.(map[string]any)["event"].(string)] = true
		}
		if !seen["pool_created"] || !seen["pool_revoked"] || !seen["pool_deleted"] {
			t.Errorf("%s: audit ?pool=ci events %v, want created, revoked and deleted", when, seen)
		}
	}
	// A pool that never had an agent leaves no agent tombstone: the name is
	// kept by the pool's own tombstone alone.
	e.readyPool(t, "zz", nil, nil)
	if code, o := e.poolAct(t, "revoke", "zz", "revoke"); code != 200 {
		t.Fatalf("revoke zz: %d %v", code, o)
	}
	if code, o := e.poolDelete(t, e.ownerC, e.owner, "zz"); code != 200 {
		t.Fatalf("delete zz: %d %v", code, o)
	}
	if code, o := e.poolCreate(t, "zz", nil, nil); code != 409 || o["error"] != "name_taken" {
		t.Errorf("new pool zz: %d %v, want 409 name_taken", code, o)
	}
	check(e, "live")
	check(navRestartSite(t, e), "after restart")
}

// A passkey document binds the pool: one signed for another pool is refused,
// and spends its nonce, so the document cannot be used again.
func TestPoolDeleteDocumentIsBoundAndSingleUse(t *testing.T) {
	e := setupPools(t)
	e.readyPool(t, "aa", nil, nil)
	e.readyPool(t, "bb", nil, nil)
	for _, n := range []string{"aa", "bb"} {
		if code, o := e.poolAct(t, "revoke", n, "revoke"); code != 200 {
			t.Fatalf("revoke %s: %d %v", n, code, o)
		}
	}
	sd := e.poolSign(t, e.ownerC, e.owner, "action=delete&name=aa")
	if code, out, _ := e.req(t, e.ownerC, "POST", "/api/pools/bb/delete", map[string]any{"assertion": sd}); code != 403 {
		t.Errorf("document for aa used on bb: %d %v, want 403", code, out)
	}
	if code, out, _ := e.req(t, e.ownerC, "POST", "/api/pools/aa/delete", map[string]any{"assertion": sd}); code != 403 {
		t.Errorf("replayed document: %d %v, want 403", code, out)
	}
	// A revoke document is not a delete document.
	rv := e.poolSign(t, e.ownerC, e.owner, "action=revoke&name=aa")
	if code, out, _ := e.req(t, e.ownerC, "POST", "/api/pools/aa/delete", map[string]any{"assertion": rv}); code != 403 {
		t.Errorf("revoke document used to delete: %d %v, want 403", code, out)
	}
	if code, out := e.poolDelete(t, e.ownerC, e.owner, "aa"); code != 200 {
		t.Errorf("a fresh document: %d %v", code, out)
	}
	// No assertion at all.
	if code, _, _ := e.req(t, e.ownerC, "POST", "/api/pools/bb/delete", map[string]any{}); code != 403 {
		t.Errorf("delete without a passkey: %d, want 403", code)
	}
}

func TestPoolDeleteRoles(t *testing.T) {
	e := setupPools(t)
	e.readyPool(t, "aa", nil, nil)
	e.readyPool(t, "bb", nil, nil)
	for _, n := range []string{"aa", "bb"} {
		if code, o := e.poolAct(t, "revoke", n, "revoke"); code != 200 {
			t.Fatalf("revoke %s: %d %v", n, code, o)
		}
	}
	if code, _ := e.poolDelete(t, e.memberC, e.member, "aa"); code != 403 {
		t.Errorf("member deletes: %d, want 403", code)
	}
	if code, _, _ := e.req(t, "", "POST", "/api/pools/aa/delete", map[string]any{}); code != 401 {
		t.Errorf("signed out: %d, want 401", code)
	}
	if code, out := e.poolDelete(t, e.adminC, e.admin, "aa"); code != 200 {
		t.Errorf("admin deletes: %d %v", code, out)
	}
	if code, out := e.poolDelete(t, e.ownerC, e.owner, "bb"); code != 200 {
		t.Errorf("owner deletes: %d %v", code, out)
	}
}
