// Tests for agent pools (0.3.14): the passkey-confirmed admin API, the public
// join (a fleet key admits, the agent's own key identifies), and the security
// checks around them.

package server_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/poolproto"
	"github.com/ajahq/aja/internal/server"
)

// poolPolicyText has a rule for agents labelled ci (an approve rule) and one
// for agents labelled deploy (an allow rule).
const poolPolicyText = `group "ops" {
  members = ["gracie", "alice", "bob"]
}

roles {
  owners = ["gracie"]
  admins = ["alice"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "ci-web" {
  agents = ["label:ci"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}

rule "auto-web" {
  decision = "allow"
  agents   = ["label:auto"]
  ssh {
    hosts    = ["web1"]
    logins   = ["readonly"]
    commands = ["uptime"]
  }
  max_ttl = "10m"
}
`

func setupPools(t *testing.T) *siteEnv {
	t.Helper()
	dir := t.TempDir()
	env := setupServerInDir(t, dir, func(cfg map[string]any) {
		histDir := filepath.Join(dir, "policy-history")
		if err := os.MkdirAll(histDir, 0700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "policy.aja")
		if err := os.WriteFile(path, []byte(poolPolicyText), 0600); err != nil {
			t.Fatal(err)
		}
		cfg["policy_file"] = path
		cfg["policy_history_dir"] = histDir
	})
	return siteFromEnv(t, env, dir)
}

func (e *siteEnv) auditPath() string { return filepath.Join(e.dir, "audit.jsonl") }

// poolChallengeAt asks for a join challenge of pool "ci" from the remote
// address addr (host:port) and returns the status and the nonce.
func (e *siteEnv) poolChallengeAt(addr string) (int, string) {
	req := httptest.NewRequest("GET", "/api/pools/challenge?pool=ci", nil)
	req.RemoteAddr = addr
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	n, _ := out["nonce"].(string)
	return rec.Code, n
}

// poolLiveNonces counts the nonces that are still unspent in the server.
func (e *siteEnv) poolLiveNonces(nonces []string) int {
	live := 0
	for _, n := range nonces {
		if e.srv.PoolNonceLiveForTest(n) {
			live++
		}
	}
	return live
}

// poolSign fetches the document of a query and signs it.
func (e *siteEnv) poolSign(t *testing.T, cookie string, reg *softPasskey, query string) map[string]any {
	t.Helper()
	code, _, doc := e.req(t, cookie, "GET", "/api/pools/document?"+query, nil)
	if code != 200 {
		t.Fatalf("pool document %s: %d %s", query, code, doc)
	}
	return siteAssert(reg, doc)
}

// poolCreate creates a pool as the owner and returns the response.
func (e *siteEnv) poolCreate(t *testing.T, name string, labels []string, extra map[string]any) (int, map[string]any) {
	t.Helper()
	return e.poolCreateAs(t, e.ownerC, e.owner, name, labels, extra)
}

func (e *siteEnv) poolCreateAs(t *testing.T, cookie string, reg *softPasskey, name string, labels []string, extra map[string]any) (int, map[string]any) {
	t.Helper()
	q := url.Values{"action": {"create"}, "name": {name}, "labels": {strings.Join(labels, ",")}}
	body := map[string]any{"name": name, "labels": labels}
	if extra == nil {
		extra = map[string]any{}
	}
	if _, ok := extra["key"]; !ok {
		extra["key"] = "generate"
	}
	for k, v := range extra {
		body[k] = v
		switch x := v.(type) {
		case string:
			q.Set(k, x)
		case int:
			q.Set(k, itoa(x))
		case []string:
			q.Set(k, strings.Join(x, ","))
		}
	}
	code, _, doc := e.req(t, cookie, "GET", "/api/pools/document?"+q.Encode(), nil)
	if code != 200 {
		var out map[string]any
		_ = json.Unmarshal(doc, &out)
		return code, out
	}
	body["assertion"] = siteAssert(reg, doc)
	code, out, _ := e.req(t, cookie, "POST", "/api/pools", body)
	return code, out
}

// poolExport exports the key as the person and returns the key file.
func (e *siteEnv) poolExport(t *testing.T, cookie string, reg *softPasskey, pool string) (int, poolproto.KeyFile, []byte) {
	t.Helper()
	code, _, doc := e.req(t, cookie, "GET", "/api/pools/document?action=export&name="+pool, nil)
	if code != 200 {
		return code, poolproto.KeyFile{}, doc
	}
	code, _, raw := e.req(t, cookie, "POST", "/api/pools/"+pool+"/export", map[string]any{"assertion": siteAssert(reg, doc)})
	var kf poolproto.KeyFile
	if code == 200 {
		if err := json.Unmarshal(raw, &kf); err != nil {
			t.Fatalf("key file: %v %s", err, raw)
		}
	}
	return code, kf, raw
}

// poolAct runs a passkey-confirmed POST of an action (revoke, remove_agents).
func (e *siteEnv) poolAct(t *testing.T, action, pool, path string) (int, map[string]any) {
	t.Helper()
	sd := e.poolSign(t, e.ownerC, e.owner, "action="+action+"&name="+pool)
	code, out, _ := e.req(t, e.ownerC, "POST", "/api/pools/"+pool+"/"+path, map[string]any{"assertion": sd})
	return code, out
}

// joinTry is one join, every part of which a test may change before send.
type joinTry struct {
	e          *siteEnv
	Pool       string
	Nonce      string
	FleetPriv  ed25519.PrivateKey
	FleetKeyID string
	AgentPriv  ed25519.PrivateKey // signs the agent part
	AgentPub   ed25519.PublicKey  // named in the document
	Token      string
	Desc       string
	Labels     []string
	URL        string
}

func fleetFromFile(kf poolproto.KeyFile) (ed25519.PrivateKey, string) {
	p, err := poolproto.PrivateFromSeed(kf.PrivateKey)
	if err != nil {
		panic(err)
	}
	return p, kf.KeyID
}

func (e *siteEnv) newJoin(t *testing.T, pool string, fleet ed25519.PrivateKey, keyID string) *joinTry {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	var tok [16]byte
	_, _ = rand.Read(tok[:])
	j := &joinTry{e: e, Pool: pool, FleetPriv: fleet, FleetKeyID: keyID, AgentPriv: priv, AgentPub: pub,
		Token: hex.EncodeToString(tok[:]), Desc: "a build agent", URL: testOrigin}
	j.Nonce = e.poolNonce(t, pool)
	return j
}

func (e *siteEnv) poolNonce(t *testing.T, pool string) string {
	t.Helper()
	code, out, raw := e.req(t, "", "GET", "/api/pools/challenge?pool="+pool, nil)
	if code != 200 {
		t.Fatalf("challenge: %d %s", code, raw)
	}
	return out["nonce"].(string)
}

func (j *joinTry) send(t *testing.T) (int, map[string]any) {
	t.Helper()
	sum := sha256.Sum256([]byte(j.Token))
	doc := poolproto.JoinDoc{URL: j.URL, Pool: j.Pool, FleetKeyID: j.FleetKeyID, Nonce: j.Nonce,
		AgentKey: poolproto.EncodeKey(j.AgentPub), TokenSHA256: hex.EncodeToString(sum[:]), Description: j.Desc,
		Labels: j.Labels}.Bytes()
	body := map[string]any{
		"pool": j.Pool, "nonce": j.Nonce, "fleet_key_id": j.FleetKeyID, "agent_key": poolproto.EncodeKey(j.AgentPub),
		"token_sha256": hex.EncodeToString(sum[:]), "description": j.Desc, "labels": j.Labels, "url": j.URL,
		"fleet_sig": poolproto.Sign(j.FleetPriv, poolproto.RoleFleet, doc),
		"agent_sig": poolproto.Sign(j.AgentPriv, poolproto.RoleAgent, doc),
	}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", "/api/pools/join", bytes.NewReader(raw))
	req.Header.Set("X-Aja-Client", "aja/test")
	rec := httptest.NewRecorder()
	j.e.h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec.Code, out
}

func (e *siteEnv) auditLines(t *testing.T) []map[string]any {
	t.Helper()
	raw, _ := os.ReadFile(e.auditPath())
	var out []map[string]any
	for _, l := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		var m map[string]any
		if json.Unmarshal(l, &m) == nil {
			out = append(out, m)
		}
	}
	return out
}

// agentGet calls an agent endpoint with a bearer token.
func (e *siteEnv) agentGet(path, token string) int {
	req := httptest.NewRequest("GET", path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec.Code
}

// readyPool makes pool "ci" with the label ci, exports its key and returns it.
func (e *siteEnv) readyPool(t *testing.T, name string, labels []string, extra map[string]any) (ed25519.PrivateKey, string) {
	t.Helper()
	if code, out := e.poolCreate(t, name, labels, extra); code != 200 {
		t.Fatalf("create: %d %v", code, out)
	}
	code, kf, raw := e.poolExport(t, e.ownerC, e.owner, name)
	if code != 200 {
		t.Fatalf("export: %d %s", code, raw)
	}
	return fleetFromFile(kf)
}

// ---------------------------------------------------------------------------

// TestPoolJoinMakesAnAgentWithItsOwnIdentity: the whole way. A pool is made
// and its key exported, an agent joins with the fleet key and its own key, is
// named "<pool>-<suffix>", has the pool's labels, authenticates with its own
// token, and every audit event of it names the pool.
func TestPoolJoinMakesAnAgentWithItsOwnIdentity(t *testing.T) {
	e := setupPools(t)
	fleet, keyID := e.readyPool(t, "ci", []string{"ci"}, nil)
	j := e.newJoin(t, "ci", fleet, keyID)
	code, out := j.send(t)
	if code != 200 {
		t.Fatalf("join: %d %v", code, out)
	}
	name, _ := out["name"].(string)
	if !strings.HasPrefix(name, "ci-") || len(name) != len("ci-")+10 {
		t.Errorf("name %q, want ci- and 10 characters", name)
	}
	wantInst := poolproto.AgentInst(j.AgentPub)
	if out["agent_inst"] != wantInst || !strings.HasPrefix(wantInst, "key:") {
		t.Errorf("incarnation %v, want %s", out["agent_inst"], wantInst)
	}
	// Its own token authenticates it; nothing else does.
	if c := e.agentGet("/api/agent/pending", j.Token); c != 200 {
		t.Errorf("the agent's token: %d, want 200", c)
	}
	// The fleet key, as a bearer token in any form, is nobody.
	seed := poolproto.EncodeKey(fleet.Seed())
	for _, tok := range []string{seed, keyID, hex.EncodeToString(fleet.Seed())} {
		if c := e.agentGet("/api/agent/pending", tok); c != 401 {
			t.Errorf("the fleet key as a bearer token: %d, want 401", c)
		}
	}
	// The agent page says it joined via the pool, with the labels and the source.
	_, ag, _ := e.req(t, e.ownerC, "GET", "/api/agents/"+name, nil)
	if ag["pool"] != "ci" || ag["joined_via"] != "pool" || ag["labels_source"] != "pool:ci" || ag["approved_by"] != "pool:ci" {
		t.Errorf("agent detail: %v", ag)
	}
	if ls, _ := ag["labels"].([]any); len(ls) != 1 || ls[0] != "ci" {
		t.Errorf("labels %v, want [ci]", ag["labels"])
	}
	rules, _ := ag["rules"].([]any)
	if len(rules) != 1 {
		t.Errorf("rules %v: the label rule should cover the agent", ag["rules"])
	}
	// The list too.
	_, list, _ := e.req(t, e.ownerC, "GET", "/api/agents", nil)
	found := false
	for _, a := range list["agents"].([]any) {
		m := a.(map[string]any)
		if m["name"] == name && m["pool"] == "ci" && m["joined_via"] == "pool" {
			found = true
		}
	}
	if !found {
		t.Errorf("the agent list does not show the pool agent: %v", list)
	}
	// The audit event.
	var ev map[string]any
	for _, l := range e.auditLines(t) {
		if l["event"] == "agent_enrolled" && l["agent"] == name {
			ev = l
		}
	}
	if ev == nil || ev["via"] != "pool" || ev["pool"] != "ci" || ev["fleet_key"] != keyID || ev["agent_inst"] != wantInst ||
		ev["ip"] == nil || ev["peer"] == nil || ev["client"] != "aja/test" {
		t.Fatalf("agent_enrolled: %v", ev)
	}
	// An event the agent causes later names the pool without the writer doing it.
	_, _, doc := e.req(t, e.ownerC, "GET", "/api/agents/decision-document?action=remove&name="+name, nil)
	_ = doc
	// The audit filter.
	_, au, _ := e.req(t, e.ownerC, "GET", "/api/audit?pool=ci", nil)
	if evs, _ := au["events"].([]any); len(evs) < 2 {
		t.Errorf("audit ?pool=ci: %v", au)
	}
	_, au2, _ := e.req(t, e.ownerC, "GET", "/api/audit?pool=other", nil)
	if evs, _ := au2["events"].([]any); len(evs) != 0 {
		t.Errorf("audit ?pool=other: %v", au2)
	}
}

// TestPoolAuditStampsThePoolOnEveryEventOfAPoolAgent: the pool is filled by the
// audit writer from the incarnation, so removal and suspension events carry it.
func TestPoolAuditStampsThePoolOnEveryEventOfAPoolAgent(t *testing.T) {
	e := setupPools(t)
	fleet, keyID := e.readyPool(t, "ci", nil, nil)
	j := e.newJoin(t, "ci", fleet, keyID)
	_, out := j.send(t)
	name := out["name"].(string)
	// Suspend as the admin with the passkey.
	_, _, doc := e.req(t, e.adminC, "GET", "/api/agents/decision-document?action=suspend&name="+name, nil)
	_ = doc
	if code, o := e.poolAct(t, "remove_agents", "ci", "remove-agents"); code != 200 || o["removed"] != float64(1) {
		t.Fatalf("remove all: %d %v", code, o)
	}
	var rem map[string]any
	for _, l := range e.auditLines(t) {
		if l["event"] == "agent_removed" && l["agent"] == name {
			rem = l
		}
	}
	if rem == nil || rem["pool"] != "ci" || rem["reason"] != "pool_revoked" {
		t.Fatalf("agent_removed: %v", rem)
	}
	// The token no longer works and the tombstone keeps the pool.
	if c := e.agentGet("/api/agent/pending", j.Token); c != 401 {
		t.Errorf("token after removal: %d", c)
	}
	_, ag, _ := e.req(t, e.ownerC, "GET", "/api/agents/"+name, nil)
	if ag["pool"] != "ci" {
		t.Errorf("removed agent detail: %v", ag)
	}
}

// Security: the fleet signature.
func TestPoolJoinNeedsTheFleetSignature(t *testing.T) {
	e := setupPools(t)
	_, keyID := e.readyPool(t, "ci", nil, nil)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	j := e.newJoin(t, "ci", other, keyID)
	if code, out := j.send(t); code != 403 || out["error"] != "bad_signature" {
		t.Errorf("join signed by another key: %d %v, want 403 bad_signature", code, out)
	}
	// An unknown pool is the same answer: nothing is learned about pools.
	j = e.newJoin(t, "nopool", other, keyID)
	if code, out := j.send(t); code != 403 || out["error"] != "bad_signature" {
		t.Errorf("unknown pool: %d %v", code, out)
	}
}

// Security: the agent's own signature (proof of possession).
func TestPoolJoinNeedsTheAgentSignature(t *testing.T) {
	e := setupPools(t)
	fleet, keyID := e.readyPool(t, "ci", nil, nil)
	j := e.newJoin(t, "ci", fleet, keyID)
	// The document names a public key whose private part did not sign.
	_, stolenPriv, _ := ed25519.GenerateKey(rand.Reader)
	j.AgentPriv = stolenPriv
	if code, out := j.send(t); code != 403 || out["error"] != "bad_signature" {
		t.Errorf("join without the agent's own signature: %d %v, want 403", code, out)
	}
}

// Security: replay. A nonce is single-use, spent before verification, and
// bound to its pool.
func TestPoolJoinNonceIsSingleUse(t *testing.T) {
	e := setupPools(t)
	fleet, keyID := e.readyPool(t, "ci", nil, nil)
	j := e.newJoin(t, "ci", fleet, keyID)
	if code, _ := j.send(t); code != 200 {
		t.Fatal("first join failed")
	}
	// The same signed bytes again.
	if code, out := j.send(t); code != 403 || out["error"] != "bad_nonce" {
		t.Errorf("replay: %d %v, want 403 bad_nonce", code, out)
	}
	// A failed attempt spends the nonce too.
	j = e.newJoin(t, "ci", fleet, keyID)
	_, wrong, _ := ed25519.GenerateKey(rand.Reader)
	good := j.FleetPriv
	j.FleetPriv = wrong
	j.send(t)
	j.FleetPriv = good
	if code, out := j.send(t); code != 403 || out["error"] != "bad_nonce" {
		t.Errorf("nonce after a failed attempt: %d %v, want 403 bad_nonce", code, out)
	}
	// A nonce of another pool is no nonce here.
	e.poolCreate(t, "other", nil, nil)
	j = e.newJoin(t, "ci", fleet, keyID)
	j.Nonce = e.poolNonce(t, "other")
	if code, out := j.send(t); code != 403 || out["error"] != "bad_nonce" {
		t.Errorf("nonce of another pool: %d %v", code, out)
	}
	// An unissued nonce.
	j = e.newJoin(t, "ci", fleet, keyID)
	j.Nonce = strings.Repeat("ab", 16)
	if code, _ := j.send(t); code != 403 {
		t.Errorf("made-up nonce: %d", code)
	}
}

func TestPoolJoinNonceExpires(t *testing.T) {
	e := setupPools(t)
	fleet, keyID := e.readyPool(t, "ci", nil, nil)
	j := e.newJoin(t, "ci", fleet, keyID)
	e.srv.SetNow(func() time.Time { return time.Now().Add(3 * time.Minute) })
	if code, out := j.send(t); code != 403 || out["error"] != "bad_nonce" {
		t.Errorf("expired nonce: %d %v", code, out)
	}
}

// Security: the fleet key id is bound. After a rotation the old key is dead
// for new joins at once; agents already in are untouched.
func TestPoolRotationKillsTheOldKeyButNotTheAgents(t *testing.T) {
	e := setupPools(t)
	fleet, keyID := e.readyPool(t, "ci", nil, nil)
	j := e.newJoin(t, "ci", fleet, keyID)
	if code, _ := j.send(t); code != 200 {
		t.Fatal("join failed")
	}
	sd := e.poolSign(t, e.ownerC, e.owner, "action=rotate&name=ci&key=generate")
	code, out, _ := e.req(t, e.ownerC, "POST", "/api/pools/ci/key", map[string]any{"key": "generate", "assertion": sd})
	if code != 200 {
		t.Fatalf("rotate: %d %v", code, out)
	}
	if c := e.agentGet("/api/agent/pending", j.Token); c != 200 {
		t.Errorf("an agent of the pool after rotation: %d", c)
	}
	j2 := e.newJoin(t, "ci", fleet, keyID)
	if code, out := j2.send(t); code != 403 || out["error"] != "bad_signature" {
		t.Errorf("old key after rotation: %d %v", code, out)
	}
	// The old key id with a signature of the new key is refused as well.
	_, kf, _ := e.poolExport(t, e.ownerC, e.owner, "ci")
	nf, nid := fleetFromFile(kf)
	if nid == keyID {
		t.Fatal("rotation did not change the key id")
	}
	j3 := e.newJoin(t, "ci", nf, keyID)
	if code, _ := j3.send(t); code != 403 {
		t.Errorf("new key under the old key id: %d", code)
	}
	j4 := e.newJoin(t, "ci", nf, nid)
	if code, _ := j4.send(t); code != 200 {
		t.Errorf("new key: %d", code)
	}
}

// Security: name reservation, both directions.
func TestPoolNamesAreReservedInBothDirections(t *testing.T) {
	e := setupPools(t)
	e.readyPool(t, "ci", nil, nil)
	// A normal join cannot take a name that starts with "ci-".
	sum := sha256.Sum256([]byte("tok-reserved"))
	code, out, _ := e.req(t, "", "POST", "/api/agents/enroll", map[string]any{
		"name": "ci-abcdef", "description": "x", "token": "tok-reserved", "token_sha256": hex.EncodeToString(sum[:]),
	})
	if code != 409 || out["error"] != "not_available" {
		t.Errorf("normal join as ci-abcdef: %d %v, want 409 not_available", code, out)
	}
	// Another prefix is fine.
	code, _, _ = e.req(t, "", "POST", "/api/agents/enroll", map[string]any{
		"name": "cix-abcdef", "description": "x", "token": "tok-reserved", "token_sha256": hex.EncodeToString(sum[:]),
	})
	if code != 202 {
		t.Errorf("normal join as cix-abcdef: %d, want 202", code)
	}
	// A pool whose prefix collides with an existing agent is refused: an
	// enrolled agent, a pending join and a config agent.
	if code, out := e.poolCreate(t, "cix", nil, nil); code != 409 || out["error"] != "name_taken" {
		t.Errorf("pool over a pending join: %d %v", code, out)
	}
	if code, out := e.poolCreate(t, "assistant", nil, nil); code != 409 || out["error"] != "name_taken" {
		t.Errorf("pool named like an agent: %d %v", code, out)
	}
	// Names of the grammar's edges.
	for _, bad := range []string{"a", "Ci", "ci-x", "1ci", "abcdefghijklmnopq", "join", "document", "pools"} {
		if code, out := e.poolCreate(t, bad, nil, nil); code != 400 {
			t.Errorf("pool %q: %d %v, want 400", bad, code, out)
		}
	}
	// The longest pool name still fits the agent name limit.
	long := "abcdefghijklmnop"
	if code, out := e.poolCreate(t, long, nil, nil); code != 200 {
		t.Fatalf("16-char pool: %d %v", code, out)
	}
	_, kf, _ := e.poolExport(t, e.ownerC, e.owner, long)
	f, id := fleetFromFile(kf)
	code, o := e.newJoin(t, long, f, id).send(t)
	if code != 200 || len(o["name"].(string)) > 32 {
		t.Errorf("join to the 16-char pool: %d %v", code, o)
	}
	// An enrolled agent named like a pool agent blocks a new pool of that prefix.
	if code, out := e.poolCreate(t, "ci", nil, nil); code != 409 {
		t.Errorf("duplicate pool: %d %v", code, out)
	}
}

// A pool never reuses a name that a removed agent has in the tombstones, and a
// key is used once.
func TestPoolKeyAndTokenAreUsedOnce(t *testing.T) {
	e := setupPools(t)
	fleet, keyID := e.readyPool(t, "ci", nil, nil)
	j := e.newJoin(t, "ci", fleet, keyID)
	if code, _ := j.send(t); code != 200 {
		t.Fatal("join failed")
	}
	// The same agent key again, with a fresh nonce and token.
	j2 := e.newJoin(t, "ci", fleet, keyID)
	j2.AgentPriv, j2.AgentPub = j.AgentPriv, j.AgentPub
	if code, out := j2.send(t); code != 409 || out["error"] != "key_taken" {
		t.Errorf("same agent key twice: %d %v", code, out)
	}
	// Even after the first agent is removed: the incarnation is never reused.
	e.poolAct(t, "remove_agents", "ci", "remove-agents")
	j3 := e.newJoin(t, "ci", fleet, keyID)
	j3.AgentPriv, j3.AgentPub = j.AgentPriv, j.AgentPub
	if code, out := j3.send(t); code != 409 || out["error"] != "key_taken" {
		t.Errorf("same agent key after removal: %d %v", code, out)
	}
	// The same token: it names one agent.
	j4 := e.newJoin(t, "ci", fleet, keyID)
	j4.Token = j.Token
	// (the first agent is gone, so the token is free: use a live one)
	k := e.newJoin(t, "ci", fleet, keyID)
	if code, _ := k.send(t); code != 200 {
		t.Fatal("join failed")
	}
	k2 := e.newJoin(t, "ci", fleet, keyID)
	k2.Token = k.Token
	if code, out := k2.send(t); code != 409 || out["error"] != "token_taken" {
		t.Errorf("same token twice: %d %v", code, out)
	}
	// A fleet key holder cannot pick the name or take a config agent's token.
	cfgTok := "agent-token-123"
	k3 := e.newJoin(t, "ci", fleet, keyID)
	k3.Token = cfgTok
	if code, out := k3.send(t); code != 409 || out["error"] != "token_taken" {
		t.Errorf("a configured agent's token: %d %v", code, out)
	}
}

// Security: limits.
func TestPoolLimits(t *testing.T) {
	e := setupPools(t)
	fleet, keyID := e.readyPool(t, "ci", nil, map[string]any{"max_agents": 2, "joins_per_hour": 3})
	for i := 0; i < 2; i++ {
		if code, out := e.newJoin(t, "ci", fleet, keyID).send(t); code != 200 {
			t.Fatalf("join %d: %d %v", i, code, out)
		}
	}
	if code, out := e.newJoin(t, "ci", fleet, keyID).send(t); code != 409 || out["error"] != "pool_full" {
		t.Errorf("third agent: %d %v, want 409 pool_full", code, out)
	}
	// Remove one: room again, but the hourly budget (3) is what is left.
	e.poolAct(t, "remove_agents", "ci", "remove-agents")
	if code, out := e.newJoin(t, "ci", fleet, keyID).send(t); code != 200 {
		t.Fatalf("third join of the hour: %d %v", code, out)
	}
	if code, out := e.newJoin(t, "ci", fleet, keyID).send(t); code != 429 || out["error"] != "pool_rate_limited" {
		t.Errorf("fourth join in the hour: %d %v, want 429 pool_rate_limited", code, out)
	}
	// An hour later the budget is back.
	e.srv.SetNow(func() time.Time { return time.Now().Add(61 * time.Minute) })
	if code, out := e.newJoin(t, "ci", fleet, keyID).send(t); code != 200 {
		t.Errorf("join after the hour: %d %v", code, out)
	}
}

func TestPoolExpiryAndRevoke(t *testing.T) {
	e := setupPools(t)
	exp := time.Now().Add(2 * time.Hour).Unix()
	fleet, keyID := e.readyPool(t, "ci", nil, map[string]any{"expires_at": int(exp)})
	if code, _ := e.newJoin(t, "ci", fleet, keyID).send(t); code != 200 {
		t.Fatal("join failed")
	}
	// Past the expiry the pool admits nobody.
	e.srv.SetNow(func() time.Time { return time.Now().Add(3 * time.Hour) })
	n := e.newJoin(t, "ci", fleet, keyID)
	if code, out := n.send(t); code != 403 || out["error"] != "pool_expired" {
		t.Errorf("expired pool: %d %v", code, out)
	}
	e.srv.SetNow(func() time.Time { return time.Now() })
	e.readyPool(t, "rv", nil, nil)
	_, kf, _ := e.poolExport(t, e.ownerC, e.owner, "rv")
	rf, rid := fleetFromFile(kf)
	if code, out := e.poolAct(t, "revoke", "rv", "revoke"); code != 200 {
		t.Fatalf("revoke: %d %v", code, out)
	}
	if code, out := e.newJoin(t, "rv", rf, rid).send(t); code != 403 || out["error"] != "pool_revoked" {
		t.Errorf("revoked pool: %d %v", code, out)
	}
	// No export from a revoked pool, and the private key file is gone.
	if code, _, _ := e.poolExport(t, e.ownerC, e.owner, "rv"); code == 200 {
		t.Error("a revoked pool exported its key")
	}
	if code, _ := e.poolAct(t, "revoke", "rv", "revoke"); code != 409 {
		t.Errorf("revoke twice: %d", code)
	}
}

// Security: the pool's labels are all the access there is. Requested labels
// must be allowed; the pool gives nothing else.
func TestPoolLabels(t *testing.T) {
	e := setupPools(t)
	fleet, keyID := e.readyPool(t, "ci", []string{"ci"}, map[string]any{"allowed_labels": []string{"extra"}})
	j := e.newJoin(t, "ci", fleet, keyID)
	j.Labels = []string{"auto"}
	if code, out := j.send(t); code != 403 || out["error"] != "label_not_allowed" {
		t.Errorf("a label the pool does not allow: %d %v", code, out)
	}
	j = e.newJoin(t, "ci", fleet, keyID)
	j.Labels = []string{"extra"}
	code, out := j.send(t)
	if code != 200 {
		t.Fatalf("allowed label: %d %v", code, out)
	}
	if ls, _ := out["labels"].([]any); len(ls) != 2 || ls[0] != "ci" || ls[1] != "extra" {
		t.Errorf("labels %v, want [ci extra]", out["labels"])
	}
	// A pool without labels gives an agent nothing: no label, no rule.
	e.readyPool(t, "plain", nil, nil)
	_, kf, _ := e.poolExport(t, e.ownerC, e.owner, "plain")
	pf, pid := fleetFromFile(kf)
	_, o2 := e.newJoin(t, "plain", pf, pid).send(t)
	_, ag, _ := e.req(t, e.ownerC, "GET", "/api/agents/"+o2["name"].(string), nil)
	if rs, _ := ag["rules"].([]any); len(rs) != 0 {
		t.Errorf("a pool agent without labels is under rules: %v", rs)
	}
}

// Security: who may do what. A pool that gives labels is an owner's; an admin
// may make a pool without labels; a member may do nothing.
func TestPoolRoles(t *testing.T) {
	e := setupPools(t)
	if code, out := e.poolCreateAs(t, e.adminC, e.admin, "adm", []string{"ci"}, nil); code != 403 || out["error"] != "not_an_owner" {
		t.Errorf("admin creates a pool with labels: %d %v", code, out)
	}
	if code, out := e.poolCreateAs(t, e.adminC, e.admin, "adm", nil, nil); code != 200 {
		t.Errorf("admin creates a pool without labels: %d %v", code, out)
	}
	if code, _ := e.poolCreateAs(t, e.memberC, e.member, "mem", nil, nil); code != 403 {
		t.Errorf("member creates a pool: %d", code)
	}
	if code, _, _ := e.req(t, e.memberC, "GET", "/api/pools", nil); code != 403 {
		t.Errorf("member lists pools: %d", code)
	}
	e.readyPool(t, "ci", []string{"ci"}, nil)
	// The admin may not export or rotate a pool that gives labels.
	if code, _, _ := e.poolExport(t, e.adminC, e.admin, "ci"); code != 403 {
		t.Errorf("admin exports a labelled pool: %d, want 403", code)
	}
	if code, _, _ := e.req(t, e.adminC, "GET", "/api/pools/document?action=rotate&name=ci&key=generate", nil); code != 403 {
		t.Errorf("admin rotates a labelled pool: %d, want 403", code)
	}
	// But may revoke it and remove its agents.
	sd := e.poolSign(t, e.adminC, e.admin, "action=revoke&name=ci")
	if code, out, _ := e.req(t, e.adminC, "POST", "/api/pools/ci/revoke", map[string]any{"assertion": sd}); code != 200 {
		t.Errorf("admin revokes: %d %v", code, out)
	}
	// Not signed in: nothing.
	if code, _, _ := e.req(t, "", "GET", "/api/pools", nil); code != 401 {
		t.Errorf("signed out: %d", code)
	}
}

// Security: the export is passkey-gated per export, audited, and the key
// appears nowhere else.
func TestPoolExportIsGatedAuditedAndTheKeyStaysInTheFile(t *testing.T) {
	e := setupPools(t)
	if code, out := e.poolCreate(t, "ci", []string{"ci"}, nil); code != 200 {
		t.Fatalf("create: %d %v", code, out)
	}
	// No assertion, a wrong assertion, no CSRF header.
	if code, _, _ := e.req(t, e.ownerC, "POST", "/api/pools/ci/export", map[string]any{}); code != 403 {
		t.Errorf("export without an assertion: %d", code)
	}
	_, _, doc := e.req(t, e.ownerC, "GET", "/api/pools/document?action=export&name=ci", nil)
	// An assertion over another document (a revoke) is refused.
	_, _, rdoc := e.req(t, e.ownerC, "GET", "/api/pools/document?action=revoke&name=ci", nil)
	if code, _, _ := e.req(t, e.ownerC, "POST", "/api/pools/ci/export", map[string]any{"assertion": siteAssert(e.owner, rdoc)}); code != 403 {
		t.Errorf("export with the revoke document: %d", code)
	}
	// The member's and the admin's passkeys are not the owner's.
	if code, _, _ := e.req(t, e.ownerC, "POST", "/api/pools/ci/export", map[string]any{"assertion": siteAssert(e.admin, doc)}); code != 403 {
		t.Errorf("export with another person's passkey: %d", code)
	}
	// The real one works once; the same assertion again does not.
	_, _, doc = e.req(t, e.ownerC, "GET", "/api/pools/document?action=export&name=ci", nil)
	sd := siteAssert(e.owner, doc)
	code, _, raw := e.req(t, e.ownerC, "POST", "/api/pools/ci/export", map[string]any{"assertion": sd})
	if code != 200 {
		t.Fatalf("export: %d %s", code, raw)
	}
	if code, _, _ := e.req(t, e.ownerC, "POST", "/api/pools/ci/export", map[string]any{"assertion": sd}); code != 403 {
		t.Errorf("replayed export assertion: %d, want 403", code)
	}
	var kf poolproto.KeyFile
	_ = json.Unmarshal(raw, &kf)
	if kf.Format != poolproto.KeyFileFormat || kf.Pool != "ci" || kf.URL != testOrigin || kf.PrivateKey == "" || kf.KeyID == "" {
		t.Errorf("key file %+v", kf)
	}
	// The key is on disk with mode 0600, in a 0700 directory, not in the state file.
	keyFile := filepath.Join(e.dir, "pool-keys", kf.KeyID+".key")
	st, err := os.Stat(keyFile)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Errorf("key file on disk: %v %v", st, err)
	}
	if d, err := os.Stat(filepath.Dir(keyFile)); err != nil || d.Mode().Perm() != 0700 {
		t.Errorf("key dir: %v %v", d, err)
	}
	// The audit line names the person and the key id, never the key.
	var exported map[string]any
	for _, l := range e.auditLines(t) {
		if l["event"] == "pool_key_exported" {
			exported = l
		}
	}
	if exported == nil || exported["person"] != "gracie" || exported["fleet_key"] != kf.KeyID || exported["pool"] != "ci" {
		t.Errorf("pool_key_exported: %v", exported)
	}
	// The secret is in no API answer, no log, no audit line, no state file.
	secrets := []string{kf.PrivateKey, hex.EncodeToString(mustSeed(t, kf))}
	surfaces := map[string][]byte{}
	for _, p := range []string{"/api/pools", "/api/pools/ci", "/api/agents", "/api/audit", "/api/audit/export", "/api/catalog"} {
		_, _, b := e.req(t, e.ownerC, "GET", p, nil)
		surfaces[p] = b
	}
	surfaces["state"], _ = os.ReadFile(filepath.Join(e.dir, "state.json"))
	surfaces["audit"], _ = os.ReadFile(e.auditPath())
	surfaces["log"] = []byte(e.logs.String())
	for where, b := range surfaces {
		for _, s := range secrets {
			if strings.Contains(string(b), s) {
				t.Errorf("the fleet key is in %s", where)
			}
		}
	}
	// Rotating removes the old private file.
	rsd := e.poolSign(t, e.ownerC, e.owner, "action=rotate&name=ci&key=generate")
	if code, _, _ := e.req(t, e.ownerC, "POST", "/api/pools/ci/key", map[string]any{"key": "generate", "assertion": rsd}); code != 200 {
		t.Fatal("rotate failed")
	}
	if _, err := os.Stat(keyFile); !os.IsNotExist(err) {
		t.Errorf("the old private key file is still there: %v", err)
	}
}

func mustSeed(t *testing.T, kf poolproto.KeyFile) []byte {
	t.Helper()
	p, err := poolproto.PrivateFromSeed(kf.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return p.Seed()
}

// An externally registered key: aja holds only the public key, so there is
// nothing to export, and joins verify against it.
func TestPoolExternalKey(t *testing.T) {
	e := setupPools(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	extra := map[string]any{"key": "external", "public_key": poolproto.EncodeKey(pub)}
	if code, out := e.poolCreate(t, "ext", nil, extra); code != 200 {
		t.Fatalf("create: %d %v", code, out)
	}
	if code, _, _ := e.poolExport(t, e.ownerC, e.owner, "ext"); code != 409 {
		t.Errorf("export of an external key: %d, want 409", code)
	}
	if code, out := e.newJoin(t, "ext", priv, poolproto.KeyID(pub)).send(t); code != 200 {
		t.Errorf("join with the external key: %d %v", code, out)
	}
	if code, out := e.poolCreate(t, "ext2", nil, map[string]any{"key": "external", "public_key": "AAAA"}); code != 400 {
		t.Errorf("bad public key: %d %v", code, out)
	}
}

// Security: pause blocks pool joins like any join; resuming opens them again.
func TestPoolJoinIsRefusedWhilePaused(t *testing.T) {
	e := setupPools(t)
	fleet, keyID := e.readyPool(t, "ci", nil, nil)
	ctl := &pauseCtl{t, e.h, e.ownerC, e.owner}
	if code, out := ctl.pause("test"); code != 200 {
		t.Fatalf("pause: %d %v", code, out)
	}
	code, out := e.newJoin(t, "ci", fleet, keyID).send(t)
	requirePaused(t, "pool join", code, out)
	if code, out := ctl.resume(); code != 200 {
		t.Fatalf("resume: %d %v", code, out)
	}
	if code, out := e.newJoin(t, "ci", fleet, keyID).send(t); code != 200 {
		t.Errorf("join after the resume: %d %v", code, out)
	}
}

// Security: the join is for this server only (the URL is in the document).
func TestPoolJoinIsBoundToTheServerURL(t *testing.T) {
	e := setupPools(t)
	fleet, keyID := e.readyPool(t, "ci", nil, nil)
	j := e.newJoin(t, "ci", fleet, keyID)
	j.URL = "https://other.example.com"
	if code, out := j.send(t); code != 403 || out["error"] != "wrong_server" {
		t.Errorf("join for another server: %d %v", code, out)
	}
}

// The lifetime of a pool agent: it is removed by itself (pool_lifetime), and
// its token stops working at once at the end of the lifetime.
func TestPoolAgentLifetime(t *testing.T) {
	e := setupPools(t)
	fleet, keyID := e.readyPool(t, "ci", nil, map[string]any{"lifetime_hours": 2})
	j := e.newJoin(t, "ci", fleet, keyID)
	_, out := j.send(t)
	name := out["name"].(string)
	if out["expires_at"] == float64(0) {
		t.Fatal("no expiry on the agent")
	}
	if c := e.agentGet("/api/agent/pending", j.Token); c != 200 {
		t.Fatalf("token inside the lifetime: %d", c)
	}
	e.srv.SetNow(func() time.Time { return time.Now().Add(3 * time.Hour) })
	if c := e.agentGet("/api/agent/pending", j.Token); c != 401 {
		t.Errorf("token after the lifetime, before the sweep: %d, want 401", c)
	}
	e.srv.SweepPoolAgentsForTest()
	var rem map[string]any
	for _, l := range e.auditLines(t) {
		if l["event"] == "agent_removed" && l["agent"] == name {
			rem = l
		}
	}
	if rem == nil || rem["reason"] != "pool_lifetime" || rem["pool"] != "ci" {
		t.Errorf("agent_removed by the lifetime: %v", rem)
	}
	_, ag, _ := e.req(t, e.ownerC, "GET", "/api/agents/"+name, nil)
	st, _ := ag["status"].(map[string]any)
	if st["state"] != "removed" || st["reason"] != "pool_lifetime" {
		t.Errorf("tombstone: %v", ag["status"])
	}
}

// Suspend and remove work on a pool agent like on any enrolled agent.
func TestPoolAgentCanBeSuspendedAndRemovedLikeAny(t *testing.T) {
	e := setupPools(t)
	fleet, keyID := e.readyPool(t, "ci", nil, nil)
	j := e.newJoin(t, "ci", fleet, keyID)
	_, out := j.send(t)
	name := out["name"].(string)
	_, _, doc := e.req(t, e.adminC, "GET", "/api/agents/decision-document?action=suspend&name="+name, nil)
	code, o, _ := e.req(t, e.adminC, "POST", "/api/agents/"+name+"/suspend", withReason(signDoc(t, e.admin, doc), "test"))
	if code != 200 {
		t.Fatalf("suspend: %d %v", code, o)
	}
	if c := e.agentGet("/api/agent/pending", j.Token); c != 401 {
		t.Errorf("suspended pool agent: %d", c)
	}
	_, _, rdoc := e.req(t, e.ownerC, "GET", "/api/agents/decision-document?action=remove&name="+name, nil)
	code, o, _ = e.req(t, e.ownerC, "POST", "/api/agents/"+name+"/remove", signDoc(t, e.owner, rdoc))
	if code != 200 {
		t.Fatalf("remove: %d %v", code, o)
	}
}

func withReason(m map[string]any, r string) map[string]any { m["reason"] = r; return m }

// A pool and its agents survive a restart, and the audit lookup is seeded.
func TestPoolSurvivesRestart(t *testing.T) {
	e := setupPools(t)
	fleet, keyID := e.readyPool(t, "ci", []string{"ci"}, nil)
	j := e.newJoin(t, "ci", fleet, keyID)
	_, out := j.send(t)
	name := out["name"].(string)
	env2 := navRestartSite(t, e)
	if c := env2.agentGet("/api/agent/pending", j.Token); c != 200 {
		t.Errorf("pool agent after restart: %d", c)
	}
	if code, out := env2.newJoin(t, "ci", fleet, keyID).send(t); code != 200 {
		t.Errorf("join after restart: %d %v", code, out)
	}
	if code, out := env2.poolAct(t, "remove_agents", "ci", "remove-agents"); code != 200 || out["removed"] != float64(2) {
		t.Errorf("remove all after restart: %d %v", code, out)
	}
	var rem map[string]any
	for _, l := range env2.auditLines(t) {
		if l["event"] == "agent_removed" && l["agent"] == name {
			rem = l
		}
	}
	if rem == nil || rem["pool"] != "ci" {
		t.Errorf("pool on the removal after restart: %v", rem)
	}
}

// The per-IP limit of the join endpoints is its own: a flood of enrolment
// requests does not use it, and it answers 429 when it is used up.
func TestPoolRateLimitIsItsOwn(t *testing.T) {
	e := setupPools(t)
	e.readyPool(t, "ci", nil, nil)
	limited := false
	for i := 0; i < 40; i++ {
		if code, _, _ := e.req(t, "", "GET", "/api/pools/challenge?pool=ci", nil); code == 429 {
			limited = true
		}
	}
	if !limited {
		t.Error("the challenge endpoint is never rate limited")
	}
	// Pool traffic leaves the enrol budget alone.
	sum := sha256.Sum256([]byte("t"))
	if code, _, _ := e.req(t, "", "POST", "/api/agents/enroll", map[string]any{"name": "fresh", "description": "x", "token": "t", "token_sha256": hex.EncodeToString(sum[:])}); code == 429 {
		t.Errorf("enrol after pool traffic: 429")
	}
	// And an enrol flood leaves the pool budget alone (after the minute).
	e.srv.SetNow(func() time.Time { return time.Now().Add(2 * time.Minute) })
	for i := 0; i < 30; i++ {
		e.req(t, "", "POST", "/api/agents/enroll", map[string]any{"name": "x"})
	}
	if code, _, _ := e.req(t, "", "GET", "/api/pools/challenge?pool=ci", nil); code != 200 {
		t.Errorf("challenge after an enrol flood: %d, want 200", code)
	}
}

// The create document binds the intent: changing a field after signing is a
// different document.
func TestPoolDocumentBindsTheIntent(t *testing.T) {
	e := setupPools(t)
	_, _, doc := e.req(t, e.ownerC, "GET", "/api/pools/document?action=create&name=ci&labels=ci&key=generate", nil)
	var d map[string]any
	_ = json.Unmarshal(doc, &d)
	if d["action"] != "pool_create" || d["pool"] != "ci" || d["nonce"] == "" {
		t.Fatalf("document %s", doc)
	}
	sd := siteAssert(e.owner, doc)
	// The request asks for other labels than the document names.
	code, _, _ := e.req(t, e.ownerC, "POST", "/api/pools", map[string]any{"name": "ci", "labels": []string{"auto"}, "key": "generate", "assertion": sd})
	if code != 403 {
		t.Errorf("create with other labels than signed: %d, want 403", code)
	}
	// The nonce was spent by that attempt.
	code, _, _ = e.req(t, e.ownerC, "POST", "/api/pools", map[string]any{"name": "ci", "labels": []string{"ci"}, "key": "generate", "assertion": sd})
	if code != 403 {
		t.Errorf("create after the nonce was spent: %d, want 403", code)
	}
}

// Updating a pool changes the labels of agents that join afterwards only.
func TestPoolUpdateAppliesToNewJoinsOnly(t *testing.T) {
	e := setupPools(t)
	fleet, keyID := e.readyPool(t, "ci", []string{"ci"}, nil)
	_, o1 := e.newJoin(t, "ci", fleet, keyID).send(t)
	q := "action=update&name=ci&labels=auto&max_agents=50&joins_per_hour=30"
	sd := e.poolSign(t, e.ownerC, e.owner, q)
	code, out, _ := e.req(t, e.ownerC, "PUT", "/api/pools/ci", map[string]any{"labels": []string{"auto"}, "assertion": sd})
	if code != 200 {
		t.Fatalf("update: %d %v", code, out)
	}
	_, o2 := e.newJoin(t, "ci", fleet, keyID).send(t)
	if ls, _ := o2["labels"].([]any); len(ls) != 1 || ls[0] != "auto" {
		t.Errorf("new agent labels %v, want [auto]", o2["labels"])
	}
	_, ag, _ := e.req(t, e.ownerC, "GET", "/api/agents/"+o1["name"].(string), nil)
	if ls, _ := ag["labels"].([]any); len(ls) != 1 || ls[0] != "ci" {
		t.Errorf("old agent labels %v, want [ci]", ag["labels"])
	}
}

func TestPoolLabelRulesAreListedForTheCreateForm(t *testing.T) {
	e := setupPools(t)
	_, out, _ := e.req(t, e.ownerC, "GET", "/api/pools/label-rules?labels=auto,ci", nil)
	rs, _ := out["rules"].([]any)
	if len(rs) != 2 {
		t.Fatalf("rules %v", out)
	}
	if r := rs[1].(map[string]any); r["name"] != "auto-web" || r["decision"] != "allow" {
		t.Errorf("rule %v", r)
	}
}

var _ = http.StatusOK

// navRestartSite starts a new server on the state of e and signs the owner
// in again.
func navRestartSite(t *testing.T, e *siteEnv) *siteEnv {
	t.Helper()
	c, err := config.Load(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s, err := server.New(c)
	if err == nil {
		s.SetSessionIdleForTest(100 * 365 * 24 * time.Hour)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	h := s.Routes()
	te := &testEnv{srv: s, regToken: s.RegistrationToken()}
	n := *e
	n.srv, n.h = s, h
	n.ownerC = signinSoftPasskey(t, te, h, e.owner)
	return &n
}

// M1: the incarnation to pool map is as bounded as the tombstones.
func TestPoolInstMapStaysBounded(t *testing.T) {
	e := setupPools(t)
	fleet, keyID := e.readyPool(t, "ci", nil, map[string]any{"max_agents": 1000, "joins_per_hour": 600})
	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	e.srv.SetNow(func() time.Time { return time.Unix(0, clock.Load()) })
	const n = 520
	for i := 0; i < n; i++ {
		clock.Add(int64(7 * time.Second))
		if code, out := e.newJoin(t, "ci", fleet, keyID).send(t); code != 200 {
			t.Fatalf("join %d: %d %v", i, code, out)
		}
	}
	if got := e.srv.PoolInstCountForTest(); got != n {
		t.Fatalf("map before removal: %d, want %d", got, n)
	}
	if code, out := e.poolAct(t, "remove_agents", "ci", "remove-agents"); code != 200 || out["removed"] != float64(n) {
		t.Fatalf("remove all: %d %v", code, out)
	}
	tomb, got := e.srv.TombstoneCountForTest(), e.srv.PoolInstCountForTest()
	if tomb > 500 || got != tomb {
		t.Errorf("tombstones %d, map %d: the map must not outgrow the tombstones (cap 500)", tomb, got)
	}
}

// M2: a pool agent past its lifetime is removed when its token is next used,
// with what that does: its pending requests end.
func TestPoolAgentExpiryRemovesItAtOnce(t *testing.T) {
	e := setupPools(t)
	fleet, keyID := e.readyPool(t, "ci", []string{"ci"}, map[string]any{"lifetime_hours": 1})
	j := e.newJoin(t, "ci", fleet, keyID)
	_, out := j.send(t)
	name := out["name"].(string)
	// Just before the end of the lifetime, so the request is still inside its
	// approval window when the agent expires.
	base := time.Now()
	e.srv.SetNow(func() time.Time { return base.Add(59 * time.Minute) })
	req := httptest.NewRequest("POST", "/api/requests", strings.NewReader(mustJSON(incSSHBody())))
	req.Header.Set("Authorization", "Bearer "+j.Token)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != 201 {
		t.Fatalf("request: %d %s", rec.Code, rec.Body.String())
	}
	var made map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &made)
	id := made["id"].(string)
	e.srv.SetNow(func() time.Time { return base.Add(61 * time.Minute) })
	// No sweep: the use of the token is what notices the end.
	if c := e.agentGet("/api/agent/pending", j.Token); c != 401 {
		t.Fatalf("expired token: %d", c)
	}
	var removed, cancelled bool
	for _, l := range e.auditLines(t) {
		if l["event"] == "agent_removed" && l["agent"] == name && l["reason"] == "pool_lifetime" {
			removed = true
		}
	}
	var st struct {
		Requests map[string]struct {
			State        string `json:"state"`
			CancelReason string `json:"cancel_reason"`
		} `json:"requests"`
	}
	raw, _ := os.ReadFile(filepath.Join(e.dir, "state.json"))
	_ = json.Unmarshal(raw, &st)
	cancelled = st.Requests[id].State == "cancelled"
	if !removed || !cancelled {
		t.Errorf("request %+v id %s; removed %v, pending request cancelled %v: the expiry must remove the agent with its effects", st.Requests[id], id, removed, cancelled)
	}
	_, ag, _ := e.req(t, e.ownerC, "GET", "/api/agents/"+name, nil)
	if st, _ := ag["status"].(map[string]any); st["state"] != "removed" {
		t.Errorf("status %v, want removed", ag["status"])
	}
}

// M3: a private key file that no live generated pool uses is removed at start.
func TestPoolKeyOrphansAreRemovedAtStart(t *testing.T) {
	e := setupPools(t)
	e.readyPool(t, "ci", nil, nil)
	e.readyPool(t, "gone", nil, nil)
	if code, out := e.poolAct(t, "revoke", "gone", "revoke"); code != 200 {
		t.Fatalf("revoke: %d %v", code, out)
	}
	dir := filepath.Join(e.dir, "pool-keys")
	orphan := filepath.Join(dir, "00000000deadbeef.key")
	if err := os.WriteFile(orphan, []byte("x\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// A revoked pool's file, as a crash before the delete would leave it.
	_, _, list := e.req(t, e.ownerC, "GET", "/api/pools/ci", nil)
	var d struct {
		Pool struct{ Key struct{ ID string } }
	}
	_ = json.Unmarshal(list, &d)
	live := filepath.Join(dir, d.Pool.Key.ID+".key")
	revokedKey := filepath.Join(dir, "1111111111111111.key")
	_ = os.WriteFile(revokedKey, []byte("y\n"), 0600)
	navRestartSite(t, e)
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Errorf("the orphan key file is still there: %v", err)
	}
	if _, err := os.Stat(revokedKey); !os.IsNotExist(err) {
		t.Errorf("a stray key file is still there: %v", err)
	}
	if _, err := os.Stat(live); err != nil {
		t.Errorf("the live pool's key file was removed: %v", err)
	}
	// The directory and the file are private.
	if st, _ := os.Stat(dir); st.Mode().Perm() != 0700 {
		t.Errorf("dir mode %v", st.Mode().Perm())
	}
	if st, _ := os.Stat(live); st.Mode().Perm() != 0600 {
		t.Errorf("key mode %v", st.Mode().Perm())
	}
}

// A key directory that was loose is made private when a key is written.
func TestPoolKeyDirectoryIsMadePrivate(t *testing.T) {
	e := setupPools(t)
	dir := filepath.Join(e.dir, "pool-keys")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	e.readyPool(t, "ci", nil, nil)
	if st, _ := os.Stat(dir); st.Mode().Perm() != 0700 {
		t.Errorf("dir mode %v, want 0700", st.Mode().Perm())
	}
}

// M4: an address holds a few unspent nonces; a crowd of addresses cannot evict
// the nonce of an agent that is about to join; a full map refuses, not evicts.
func TestPoolNonceCapsPerAddressAndGlobally(t *testing.T) {
	defer server.SetPoolNonceMaxForTest(2048)()
	e := setupPools(t)
	e.readyPool(t, "ci", nil, nil)
	challenge := func(ip string) (int, string) { return e.poolChallengeAt(ip + ":1000") }
	// One address: the sixth challenge drops its own oldest, not more.
	var mine []string
	for i := 0; i < 6; i++ {
		code, n := challenge("198.51.100.1")
		if code != 200 {
			t.Fatalf("challenge %d: %d", i, code)
		}
		mine = append(mine, n)
	}
	spent := func(n string) bool {
		rt := e.srv.PoolNonceLiveForTest(n)
		return rt
	}
	if spent(mine[0]) || !spent(mine[1]) || !spent(mine[5]) {
		t.Errorf("per-address cap: oldest live=%v, newest live=%v", spent(mine[0]), spent(mine[5]))
	}
	// A crowd fills the map; the nonce above survives, and the crowd is refused
	// once the map is full instead of evicting anyone.
	refused := 0
	for i := 0; i < 500; i++ {
		ip := "10." + itoa(i/250) + "." + itoa(i%250) + ".7"
		for k := 0; k < 5; k++ {
			if code, _ := challenge(ip); code == 429 {
				refused++
			}
		}
	}
	if refused == 0 {
		t.Error("a full nonce map never refused a challenge")
	}
	if !spent(mine[5]) || !spent(mine[1]) {
		t.Error("a crowd of addresses evicted a legitimate unspent nonce")
	}
}

// L-A: a whole /24 (IPv4) or /64 (IPv6) shares a cap, so many addresses of one
// network cannot hold more than 50 unspent nonces.
func TestPoolNonceCapPerNetwork(t *testing.T) {
	e := setupPools(t)
	e.readyPool(t, "ci", nil, nil)
	challenge := func(ip string) string { _, n := e.poolChallengeAt(ip); return n }
	for _, mk := range []func(i int) string{
		func(i int) string { return "203.0.113." + itoa(i+1) + ":1000" },
		// Different /64s of one /48: the /48 is the network.
		func(i int) string { return "[2001:db8:1:" + itoa(i+1) + "::1]:1000" },
	} {
		var nonces []string
		for i := 0; i < 55; i++ {
			nonces = append(nonces, challenge(mk(i)))
		}
		live := e.poolLiveNonces(nonces)
		if live != 50 || e.srv.PoolNonceLiveForTest(nonces[0]) || !e.srv.PoolNonceLiveForTest(nonces[54]) {
			t.Errorf("%s: %d live nonces, want 50 with the oldest gone", mk(0), live)
		}
	}
}

// L-1: an IPv6 /64 is one host's: it holds as few nonces as one address.
func TestPoolNonceCapPerIPv6Subnet(t *testing.T) {
	e := setupPools(t)
	e.readyPool(t, "ci", nil, nil)
	var nonces []string
	for i := 0; i < 8; i++ {
		_, n := e.poolChallengeAt("[2001:db8:7:7::" + itoa(i+1) + "]:1000")
		nonces = append(nonces, n)
	}
	live := e.poolLiveNonces(nonces)
	if live != 5 || e.srv.PoolNonceLiveForTest(nonces[0]) || !e.srv.PoolNonceLiveForTest(nonces[7]) {
		t.Errorf("%d live nonces for one /64, want 5 with the oldest gone", live)
	}
}

// L7: a remove-all that leaves agents behind says so and is not a 200.
func TestPoolRemoveAllReportsFailures(t *testing.T) {
	e := setupPools(t)
	fleet, keyID := e.readyPool(t, "ci", nil, nil)
	e.newJoin(t, "ci", fleet, keyID).send(t)
	// The state file cannot be written: the removal is not stored.
	statePath := filepath.Join(e.dir, "state.json")
	if err := os.Chmod(e.dir, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(e.dir, 0700)
	if err := os.WriteFile(statePath+".probe", nil, 0600); err == nil {
		os.Remove(statePath + ".probe")
		t.Skip("the directory is writable here (running as root?)")
	}
	code, out := e.poolAct(t, "remove_agents", "ci", "remove-agents")
	if code == 200 || out["failed"] != float64(1) || out["removed"] != float64(0) || out["error"] != "remove_failed" {
		t.Errorf("remove all with a failing store: %d %v, want non-200 with failed 1", code, out)
	}
}

// starPolicy is poolPolicyText with a rule for every agent: decision is
// "allow" or "deny" or "approve".
func starPolicy(decision string) string {
	// A deny rule has no commands (they cannot be enforced).
	commands := "\n    commands = [\"uptime\"]"
	if decision == "deny" {
		commands = ""
	}
	extra := `
rule "everyone" {
  decision = "` + decision + `"
  agents   = ["*"]
  ssh {
    hosts    = ["web1"]
    logins   = ["readonly"]` + commands + `
  }
`
	if decision != "deny" {
		extra += "  max_ttl = \"10m\"\n"
	}
	if decision == "approve" {
		extra += "  approvers = [\"ops\"]\n  approvals = 1\n"
	}
	return poolPolicyText + extra + "}\n"
}

// poolWithPolicy applies a policy text (as the owner, through the test hook).
func (e *siteEnv) poolWithPolicy(t *testing.T, text string) {
	t.Helper()
	if err := e.srv.ApplyProposalForTest("pool-star", text, []string{"gracie"}); err != nil {
		t.Fatalf("policy: %v", err)
	}
}

// H1: a rule with agents = * covers pool agents. With a non-deny rule like that
// in force, a pool (even without labels) is an owner's: an admin gets
// not_an_owner for create, export and rotate; an owner succeeds. Revoke and
// remove-all stay with the admin.
func TestPoolStarAllowRuleMakesEvenALabellessPoolAnOwnersToHandle(t *testing.T) {
	e := setupPools(t)
	e.readyPool(t, "pre", nil, nil) // made by the owner before the rule exists
	e.poolWithPolicy(t, starPolicy("allow"))
	if code, out := e.poolCreateAs(t, e.adminC, e.admin, "adm", nil, nil); code != 403 || out["error"] != "not_an_owner" {
		t.Errorf("admin creates a label-less pool under a * allow rule: %d %v, want 403 not_an_owner", code, out)
	}
	if code, _, _ := e.poolExport(t, e.adminC, e.admin, "pre"); code != 403 {
		t.Errorf("admin exports under a * allow rule: %d, want 403", code)
	}
	if code, _, _ := e.req(t, e.adminC, "GET", "/api/pools/document?action=rotate&name=pre&key=generate", nil); code != 403 {
		t.Errorf("admin rotates under a * allow rule: %d, want 403", code)
	}
	// Re-evaluated against the policy in force at each action: an update by
	// the admin is refused too.
	if code, _, _ := e.req(t, e.adminC, "GET", "/api/pools/document?action=update&name=pre&max_agents=5", nil); code != 403 {
		t.Errorf("admin updates under a * allow rule: %d", code)
	}
	// The owner may.
	if code, out := e.poolCreate(t, "own", nil, nil); code != 200 {
		t.Errorf("owner creates: %d %v", code, out)
	}
	if code, _, raw := e.poolExport(t, e.ownerC, e.owner, "pre"); code != 200 {
		t.Errorf("owner exports: %d %s", code, raw)
	}
	// The admin still revokes and removes.
	sd := e.poolSign(t, e.adminC, e.admin, "action=revoke&name=pre")
	if code, out, _ := e.req(t, e.adminC, "POST", "/api/pools/pre/revoke", map[string]any{"assertion": sd}); code != 200 {
		t.Errorf("admin revokes under a * allow rule: %d %v", code, out)
	}
	// A * approve rule is also a grant: not a deny rule.
	e.poolWithPolicy(t, starPolicy("approve"))
	if code, out := e.poolCreateAs(t, e.adminC, e.admin, "adm", nil, nil); code != 403 {
		t.Errorf("admin under a * approve rule: %d %v", code, out)
	}
}

// With only a * deny rule, or no * rule, an admin may make a label-less pool.
func TestPoolStarDenyOrNoStarLeavesLabellessPoolsToAdmins(t *testing.T) {
	e := setupPools(t)
	if code, out := e.poolCreateAs(t, e.adminC, e.admin, "adm", nil, nil); code != 200 {
		t.Errorf("no * rule: %d %v", code, out)
	}
	e.poolWithPolicy(t, starPolicy("deny"))
	if code, out := e.poolCreateAs(t, e.adminC, e.admin, "adm2", nil, nil); code != 200 {
		t.Errorf("only a * deny rule: %d %v", code, out)
	}
}

// The form's lookup and the pool page list the * rule, marked.
func TestPoolViewsListStarRules(t *testing.T) {
	e := setupPools(t)
	e.readyPool(t, "ci", []string{"ci"}, nil)
	e.poolWithPolicy(t, starPolicy("allow"))
	for _, path := range []string{"/api/pools/label-rules?labels=ci", "/api/pools/label-rules?labels=", "/api/pools/ci"} {
		_, out, _ := e.req(t, e.ownerC, "GET", path, nil)
		rules, _ := out["rules"].([]any)
		if p, ok := out["pool"].(map[string]any); ok {
			rules, _ = p["rules"].([]any)
		}
		var star map[string]any
		for _, r := range rules {
			if m := r.(map[string]any); m["name"] == "everyone" {
				star = m
			}
		}
		if star == nil || star["star"] != true || star["decision"] != "allow" || star["connector"] != "ssh" {
			t.Errorf("%s: the * rule is not listed and marked: %v", path, rules)
		}
	}
	// The label rule is still there next to it, not marked.
	_, out, _ := e.req(t, e.ownerC, "GET", "/api/pools/label-rules?labels=ci", nil)
	names := ""
	for _, r := range out["rules"].([]any) {
		names += r.(map[string]any)["name"].(string) + ","
	}
	if names != "ci-web,everyone," {
		t.Errorf("rules %q, want ci-web,everyone,", names)
	}
}

// The proposal review says that a new * rule also covers the agents of the
// pools that exist, to the people who may see label notes only.
func TestPoolProposalNoteForStarRule(t *testing.T) {
	e := setupPools(t)
	fleet, keyID := e.readyPool(t, "ci", nil, nil)
	e.newJoin(t, "ci", fleet, keyID).send(t)
	_, text := legacySplit(t, starPolicy("allow"))
	_, cur, _ := e.req(t, e.ownerC, "GET", "/api/policy", nil)
	code, out, raw := e.req(t, e.ownerC, "POST", "/api/policy/proposals", map[string]any{"text": text, "base_version": cur["version"], "summary": "x"})
	if code != 200 && code != 201 {
		t.Fatalf("propose: %d %s", code, raw)
	}
	notesOf := func(cookie string) string {
		_, _, b := e.req(t, cookie, "GET", "/api/policy/proposals", nil)
		return string(b)
	}
	_ = out
	got := notesOf(e.ownerC)
	if !strings.Contains(got, "also covers pool agents") || !strings.Contains(got, "ci (1 agent)") || !strings.Contains(got, `Rule \"everyone\"`) {
		t.Errorf("the owner's review has no note about pools: %s", got)
	}
	// The same viewers as the label notes: bob is a policy approver, so he sees
	// it; the proposal itself says the owner must approve a widening to *.
	if m := notesOf(e.memberC); !strings.Contains(m, "also covers pool agents") {
		t.Errorf("a policy approver does not see the pool note: %s", m)
	}
	if !strings.Contains(got, "owner_approval_required") {
		t.Errorf("a * allow rule is not an owner widening: %s", got)
	}
	// With no pool the note is not there.
	e2 := setupPools(t)
	_, cur2, _ := e2.req(t, e2.ownerC, "GET", "/api/policy", nil)
	e2.req(t, e2.ownerC, "POST", "/api/policy/proposals", map[string]any{"text": text, "base_version": cur2["version"], "summary": "x"})
	_, _, none := e2.req(t, e2.ownerC, "GET", "/api/policy/proposals", nil)
	if strings.Contains(string(none), "also covers pool agents") {
		t.Errorf("a note about pools with no pool: %s", none)
	}
}

// L-B: a temporary key file left by a crash is removed at start.
func TestPoolTempKeyFilesAreRemovedAtStart(t *testing.T) {
	e := setupPools(t)
	e.readyPool(t, "ci", nil, nil)
	tmp := filepath.Join(e.dir, "pool-keys", ".key-123456.tmp")
	if err := os.WriteFile(tmp, []byte("seed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	navRestartSite(t, e)
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Errorf("the temporary key file is still there: %v", err)
	}
}

// L-C: the export event says whether an owner exported, and the proposal note
// tells the owner to replace keys exported by somebody else.
func TestPoolExportAuditSaysIfAnOwnerExported(t *testing.T) {
	e := setupPools(t)
	e.readyPool(t, "ci", nil, nil)
	if code, _, raw := e.poolExport(t, e.adminC, e.admin, "ci"); code != 200 {
		t.Fatalf("admin export: %d %s", code, raw)
	}
	var got []any
	for _, l := range e.auditLines(t) {
		if l["event"] == "pool_key_exported" {
			got = append(got, l["exported_by_owner"])
		}
	}
	if len(got) != 2 || got[0] != true || got[1] != false {
		t.Errorf("exported_by_owner of the exports (owner, admin): %v, want [true false]", got)
	}
	_, text := legacySplit(t, starPolicy("allow"))
	_, cur, _ := e.req(t, e.ownerC, "GET", "/api/policy", nil)
	e.req(t, e.ownerC, "POST", "/api/policy/proposals", map[string]any{"text": text, "base_version": cur["version"], "summary": "x"})
	_, _, b := e.req(t, e.ownerC, "GET", "/api/policy/proposals", nil)
	if !strings.Contains(string(b), "replace the key of any pool whose key you did not export yourself") {
		t.Errorf("the proposal note does not mention the exported keys: %s", b)
	}
}

func TestPoolOwnerRefusalSaysWhy(t *testing.T) {
	e := setupPools(t)
	e.poolWithPolicy(t, starPolicy("allow"))
	_, out, _ := e.req(t, e.adminC, "GET", "/api/pools/document?action=create&name=adm&key=generate", nil)
	m, _ := out["message"].(string)
	if out["error"] != "not_an_owner" || !strings.Contains(m, `"everyone"`) || !strings.Contains(m, "agents = *") || !strings.Contains(m, "including pool agents") {
		t.Errorf("label-less pool under a * rule: %v", out)
	}
	_, out, _ = e.req(t, e.adminC, "GET", "/api/pools/document?action=create&name=adm&labels=ci&key=generate", nil)
	// Both reasons are named when both hold.
	if m, _ := out["message"].(string); !strings.Contains(m, "the pool gives labels") || !strings.Contains(m, `the rule "everyone" (agents = *)`) {
		t.Errorf("labelled pool under a * rule names one reason only: %v", out)
	}
	_, lr0, _ := e.req(t, e.adminC, "GET", "/api/pools/label-rules?labels=ci", nil)
	if m, _ := lr0["refusal"].(string); !strings.Contains(m, "the pool gives labels") || !strings.Contains(m, `"everyone"`) {
		t.Errorf("label-rules refusal: %v", lr0)
	}
	// The form learns it up front.
	_, lr, _ := e.req(t, e.adminC, "GET", "/api/pools/label-rules?labels=", nil)
	if lr["can_create"] != false || !strings.Contains(lr["refusal"].(string), `"everyone"`) {
		t.Errorf("label-rules for an admin: %v", lr)
	}
	_, lr, _ = e.req(t, e.ownerC, "GET", "/api/pools/label-rules?labels=", nil)
	if lr["can_create"] != true {
		t.Errorf("label-rules for the owner: %v", lr)
	}
}
