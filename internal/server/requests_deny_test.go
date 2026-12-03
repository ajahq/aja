package server_test

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"github.com/ajahq/aja/internal/grant"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// A deny signature can never count as an approval. A person's
// passkey signature for deny is made over exactly the same bytes as an
// approve for requests, charters and policy proposals. Whoever sees the
// assertion before the server can post it to /approve instead. Deny now has
// its own domain-separated challenge: grant.DenyChallenge(digest). Approve
// challenges are unchanged.

// denyPostAssertion posts a passkey assertion to the given path (a decision
// endpoint) with a session cookie and X-Aja, and returns the status code and
// decoded JSON body.
func denyPostAssertion(t *testing.T, h http.Handler, path, cookie string, assertion map[string]any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(assertion)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", path, strings.NewReader(string(raw)))
	req.Header.Set("X-Aja", "1")
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec.Code, out
}

// denyStr is a small local helper for reading a string field from a decoded
// JSON body.
func denyStr(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// TestDenyRequestSSH: a valid deny assertion posted to /approve gets 403
// and the request stays pending; an approve assertion posted to /deny gets
// 403 and the request stays pending; a deny over the deny challenge succeeds;
// an approve over the unchanged grant digest succeeds.
func TestDenyRequestSSH(t *testing.T) {
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-deny1-ssh_-")
	cookie := signinSoftPasskey(t, env, h, reg)

	code, out := createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	grantBytes, _ := getGrant(t, env, h, id)
	digest := sha256.Sum256(grantBytes)

	// A valid deny assertion over the deny challenge posted to /approve:
	// the server verifies it against the grant digest → challenge_mismatch
	// (403), the request stays pending.
	denyAssertion := buildAssertionChallenge(t, reg, "cred-deny1-ssh_-", grant.DenyChallenge(digest[:]))
	if c, o := denyPostAssertion(t, h, "/api/requests/"+id+"/approve", cookie, denyAssertion); c != 403 {
		t.Fatalf("deny assertion on /approve: %d %v, want 403", c, o)
	}
	st, _ := denyRequestState(t, env, h, id)
	if st != "pending" {
		t.Fatalf("state after refused approve = %q, want pending", st)
	}

	// An approve assertion over the grant digest posted to /deny: the server
	// verifies it against the deny challenge → challenge_mismatch (403), the
	// request stays pending.
	approveAssertion := buildAssertionChallenge(t, reg, "cred-deny1-ssh_-", digest[:])
	if c, o := denyPostAssertion(t, h, "/api/requests/"+id+"/deny", cookie, approveAssertion); c != 403 {
		t.Fatalf("approve assertion on /deny: %d %v, want 403", c, o)
	}
	st, _ = denyRequestState(t, env, h, id)
	if st != "pending" {
		t.Fatalf("state after refused deny = %q, want pending", st)
	}

	// A deny over the deny challenge succeeds: the request is denied.
	if c, o := denyPostAssertion(t, h, "/api/requests/"+id+"/deny", cookie, denyAssertion); c != 200 || denyStr(o["state"]) != "denied" {
		t.Fatalf("deny over deny challenge: %d %v, want 200 denied", c, o)
	}

	// A fresh request: an approve over the unchanged grant digest succeeds.
	code, out = createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create2: %d %v", code, out)
	}
	id2, _ := out["id"].(string)
	grantBytes2, _ := getGrant(t, env, h, id2)
	digest2 := sha256.Sum256(grantBytes2)
	if c, o := denyPostAssertion(t, h, "/api/requests/"+id2+"/approve", cookie,
		buildAssertionChallenge(t, reg, "cred-deny1-ssh_-", digest2[:])); c != 200 || denyStr(o["state"]) != "approved" {
		t.Fatalf("approve over grant digest: %d %v, want 200 approved", c, o)
	}
}

// denyRequestState returns the request state via GET /api/requests/{id} with
// the agent bearer token.
func denyRequestState(t *testing.T, env *testEnv, h http.Handler, id string) (string, map[string]any) {
	t.Helper()
	return denyStr(env.get(t, h, id)["state"]), env.get(t, h, id)
}

// TestDenyRequestK8s: the same guarantees for a Kubernetes request.
func TestDenyRequestK8s(t *testing.T) {
	env := setupK8sServer(t)
	cookie := signinSoftPasskey(t, &testEnv{srv: env.srv}, env.h, env.reg)

	code, out := env.k8sRequest(t, k8sBody(nil), env.token)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)

	// Fetch the grant bytes for this request.
	req := httptest.NewRequest("GET", "/api/requests/"+id+"/grant", nil)
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("grant: %d %s", rec.Code, rec.Body.String())
	}
	digest := sha256.Sum256(rec.Body.Bytes())

	// Deny assertion posted to /approve → 403, still pending.
	denyAssertion := buildAssertionChallenge(t, env.reg, env.reg.credID, grant.DenyChallenge(digest[:]))
	if c, o := denyPostAssertion(t, env.h, "/api/requests/"+id+"/approve", cookie, denyAssertion); c != 403 {
		t.Fatalf("deny assertion on /approve: %d %v, want 403", c, o)
	}
	if c, o := env.getK8sStatus(t, id, env.token); c != 200 || denyStr(o["state"]) != "pending" {
		t.Fatalf("state after refused approve: %d %v, want 200 pending", c, o)
	}

	// Approve assertion posted to /deny → 403, still pending.
	approveAssertion := buildAssertionChallenge(t, env.reg, env.reg.credID, digest[:])
	if c, o := denyPostAssertion(t, env.h, "/api/requests/"+id+"/deny", cookie, approveAssertion); c != 403 {
		t.Fatalf("approve assertion on /deny: %d %v, want 403", c, o)
	}
	if c, o := env.getK8sStatus(t, id, env.token); c != 200 || denyStr(o["state"]) != "pending" {
		t.Fatalf("state after refused deny: %d %v, want 200 pending", c, o)
	}

	// Deny over the deny challenge succeeds.
	if c, o := denyPostAssertion(t, env.h, "/api/requests/"+id+"/deny", cookie, denyAssertion); c != 200 || denyStr(o["state"]) != "denied" {
		t.Fatalf("deny over deny challenge: %d %v, want 200 denied", c, o)
	}

	// A fresh request: approve over the unchanged grant digest succeeds.
	code, out = env.k8sRequest(t, k8sBody(nil), env.token)
	if code != 201 {
		t.Fatalf("create2: %d %v", code, out)
	}
	id2 := out["id"].(string)
	// The issue sequence must succeed: point the fake token endpoint at a
	// live token.
	env.fake.tokenResp = tokenBody("SECRET-TOKEN-deny1", time.Now().Add(1800*time.Second))
	req2 := httptest.NewRequest("GET", "/api/requests/"+id2+"/grant", nil)
	rec2 := httptest.NewRecorder()
	env.h.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("grant2: %d %s", rec2.Code, rec2.Body.String())
	}
	digest2 := sha256.Sum256(rec2.Body.Bytes())
	if c, o := denyPostAssertion(t, env.h, "/api/requests/"+id2+"/approve", cookie,
		buildAssertionChallenge(t, env.reg, env.reg.credID, digest2[:])); c != 200 || denyStr(o["state"]) != "approved" {
		t.Fatalf("approve over grant digest: %d %v, want 200 approved", c, o)
	}
}

// TestDenyCharter: a deny assertion posted to /approve gets 403 and the
// charter stays pending; an approve assertion posted to /deny gets 403 and
// the charter stays pending; a deny over the deny challenge succeeds; an
// approve over the unchanged charter challenge succeeds.
func TestDenyCharter(t *testing.T) {
	env := setupCharterServer(t)
	h := env.srv.Routes()
	reg := env.bootstrapPasskey
	cookie := signinSoftPasskey(t, env, h, reg)

	code, out := env.post(t, h, "POST", "/api/charters", env.token, map[string]any{
		"rules":       []string{"web-access"},
		"max_workers": 1,
		"hours":       1,
		"reason":      "deny1 charter",
	})
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	doc := getCharterDocument(t, env, h, id)
	digest := sha256.Sum256(doc)

	// Deny assertion posted to /approve → 403, charter stays pending.
	denyAssertion := buildAssertionChallenge(t, reg, reg.credID, grant.DenyChallenge(digest[:]))
	if c, o := denyPostAssertion(t, h, "/api/charters/"+id+"/approve", cookie, denyAssertion); c != 403 {
		t.Fatalf("deny assertion on /approve: %d %v, want 403", c, o)
	}
	st, _ := denyCharterState(t, env, h, cookie, id)
	if st != "pending" {
		t.Fatalf("state after refused approve = %q, want pending", st)
	}

	// Approve assertion posted to /deny → 403, charter stays pending.
	approveAssertion := buildAssertionChallenge(t, reg, reg.credID, grant.CharterChallenge(digest[:]))
	if c, o := denyPostAssertion(t, h, "/api/charters/"+id+"/deny", cookie, approveAssertion); c != 403 {
		t.Fatalf("approve assertion on /deny: %d %v, want 403", c, o)
	}
	st, _ = denyCharterState(t, env, h, cookie, id)
	if st != "pending" {
		t.Fatalf("state after refused deny = %q, want pending", st)
	}

	// Deny over the deny challenge succeeds.
	if c, o := denyPostAssertion(t, h, "/api/charters/"+id+"/deny", cookie, denyAssertion); c != 200 || denyStr(o["state"]) != "denied" {
		t.Fatalf("deny over deny challenge: %d %v, want 200 denied", c, o)
	}

	// A fresh charter: approve over the unchanged charter challenge succeeds.
	code, out = env.post(t, h, "POST", "/api/charters", env.token, map[string]any{
		"rules":       []string{"web-access"},
		"max_workers": 1,
		"hours":       1,
		"reason":      "deny1 charter approve",
	})
	if code != 201 {
		t.Fatalf("create2: %d %v", code, out)
	}
	id2, _ := out["id"].(string)
	doc2 := getCharterDocument(t, env, h, id2)
	digest2 := sha256.Sum256(doc2)
	if c, o := denyPostAssertion(t, h, "/api/charters/"+id2+"/approve", cookie,
		buildAssertionChallenge(t, reg, reg.credID, grant.CharterChallenge(digest2[:]))); c != 200 || denyStr(o["state"]) != "active" {
		t.Fatalf("approve over charter challenge: %d %v, want 200 active", c, o)
	}
}

// denyCharterState returns the charter state via GET /api/charters.
func denyCharterState(t *testing.T, env *testEnv, h http.Handler, cookie, id string) (string, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/charters", nil)
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var list []map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	for _, ch := range list {
		if ch["id"] == id {
			return denyStr(ch["state"]), ch
		}
	}
	return "", nil
}

// TestDenyProposal: a deny assertion posted to /approve gets 403 and the
// proposal stays pending; an approve assertion posted to /deny gets 403 and
// the proposal stays pending; a deny over the deny challenge succeeds; an
// approve over the unchanged proposal digest succeeds.
func TestDenyProposal(t *testing.T) {
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	id := createProposal(t, env, h, cookie, "deny1")

	// Fetch the proposal grant bytes.
	req := httptest.NewRequest("GET", "/api/policy/proposals/"+id+"/grant", nil)
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("grant: %d %s", rec.Code, rec.Body.String())
	}
	digest := sha256.Sum256(rec.Body.Bytes())

	reg := gracieKey(t, env)
	// Deny assertion posted to /approve → 403, proposal stays pending.
	denyAssertion := buildAssertionChallenge(t, reg, reg.credID, grant.DenyChallenge(digest[:]))
	if c, o := denyPostAssertion(t, h, "/api/policy/proposals/"+id+"/approve", cookie, denyAssertion); c != 403 {
		t.Fatalf("deny assertion on /approve: %d %v, want 403", c, o)
	}
	st, _ := denyProposalState(t, h, cookie, id)
	if st != "pending" {
		t.Fatalf("state after refused approve = %q, want pending", st)
	}

	// Approve assertion posted to /deny → 403, proposal stays pending.
	approveAssertion := buildAssertionChallenge(t, reg, reg.credID, digest[:])
	if c, o := denyPostAssertion(t, h, "/api/policy/proposals/"+id+"/deny", cookie, approveAssertion); c != 403 {
		t.Fatalf("approve assertion on /deny: %d %v, want 403", c, o)
	}
	st, _ = denyProposalState(t, h, cookie, id)
	if st != "pending" {
		t.Fatalf("state after refused deny = %q, want pending", st)
	}

	// Deny over the deny challenge succeeds.
	if c, o := denyPostAssertion(t, h, "/api/policy/proposals/"+id+"/deny", cookie, denyAssertion); c != 200 || denyStr(o["state"]) != "denied" {
		t.Fatalf("deny over deny challenge: %d %v, want 200 denied", c, o)
	}

	// A fresh proposal: approve over the unchanged proposal digest succeeds.
	id2 := createProposal(t, env, h, cookie, "deny1-approve")
	req2 := httptest.NewRequest("GET", "/api/policy/proposals/"+id2+"/grant", nil)
	req2.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("grant2: %d %s", rec2.Code, rec2.Body.String())
	}
	digest2 := sha256.Sum256(rec2.Body.Bytes())
	if c, o := denyPostAssertion(t, h, "/api/policy/proposals/"+id2+"/approve", cookie,
		buildAssertionChallenge(t, reg, reg.credID, digest2[:])); c != 200 || denyStr(o["state"]) != "applied" {
		t.Fatalf("approve over proposal digest: %d %v, want 200 applied", c, o)
	}
}

// denyProposalState reports the state of a proposal from the listing:
// "pending" when it is still listed, "denied" when it is gone (a denied
// proposal is stale and no longer listed).
func denyProposalState(t *testing.T, h http.Handler, cookie, id string) (string, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/policy/proposals", nil)
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var list []map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	for _, p := range list {
		if p["id"] == id {
			return "pending", p
		}
	}
	return "denied", nil
}

// TestDenyDenyChallengeJSParity: the JS denyChallenge in app.js produces
// the same bytes as grant.DenyChallenge for a fixed digest:
// SHA-256("aja-poc deny v1" || 0x00 || digest), run in node the same way the
// existing static-script parity tests run JS.
func TestDenyDenyChallengeJSParity(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not on PATH")
	}
	// A fixed digest, in hex.
	digestHex := "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	want := hex.EncodeToString(grant.DenyChallenge(mustHex(digestHex)))

	prog := "globalThis.window = {};\n" + srcAppJS + `
const digest = new Uint8Array("` + digestHex + `"
  .match(/../g)
  .map((x) => parseInt(x, 16)));
const out = Buffer.from(await denyChallenge(digest)).toString("hex");
if (out !== "` + want + `") {
  throw new Error("JS denyChallenge = " + out + ", want " + "` + want + `");
}
console.log("ok");
`
	outB, err := exec.Command("node", "--input-type=module", "-e", prog).CombinedOutput()
	if err != nil {
		t.Fatalf("node denyChallenge: %v\n%s", err, outB)
	}
	if !strings.Contains(string(outB), "ok") {
		t.Fatalf("node denyChallenge: unexpected output %q", outB)
	}
}

// mustHex decodes a hex string, failing the test (via panic on bad input)
// when it is not valid hex.
func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}
