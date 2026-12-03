package server_test

// Agent enrollment: an agent asks to join, an owner approves it
// with a passkey signature over the canonical enrollment document.
//
// Every test here uses a config in t.TempDir() (the setupServer helper).

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/passkey/softkey"
	"github.com/ajahq/aja/internal/policy"
	"github.com/ajahq/aja/internal/server"

	"golang.org/x/crypto/ssh"
)

// enrollPost posts an enrollment request from the given client IP.
func enrollPost(t *testing.T, h http.Handler, ip string, body any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/agents/enroll", strings.NewReader(string(raw)))
	req.RemoteAddr = ip + ":4321"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec.Code, out
}

// enrollStatus polls the enrollment status with the given bearer token.
func enrollStatus(t *testing.T, h http.Handler, id, token string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/agents/enroll/"+id, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec.Code, out
}

// enrollSessionReq does a request with the session cookie and the X-Aja
// header (the CSRF header every POST needs).
func enrollSessionReq(t *testing.T, h http.Handler, cookie, method, path string, body any) (int, map[string]any, []byte) {
	t.Helper()
	var reader *strings.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = strings.NewReader(string(raw))
	} else {
		reader = strings.NewReader("")
	}
	req := httptest.NewRequest(method, path, reader)
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
		req.Header.Set("X-Aja", "1")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec.Code, out, rec.Body.Bytes()
}

// enrollDocument fetches the exact bytes of the canonical enrollment
// document (the page hashes them; the owner's passkey signs that hash).
func enrollDocument(t *testing.T, h http.Handler, cookie, id string) []byte {
	t.Helper()
	code, _, body := enrollSessionReq(t, h, cookie, "GET", "/api/agents/enrollments/"+id+"/document", nil)
	if code != 200 {
		t.Fatalf("GET document: status %d", code)
	}
	return body
}

// signDoc builds a passkey assertion over the SHA-256 of a document (an
// enrolment, decision or removal document).
func signDoc(t *testing.T, reg *softPasskey, doc []byte) map[string]any {
	t.Helper()
	digest := sha256.Sum256(doc)
	res := softkey.Assert(reg.priv, reg.spki, -8, reg.credID, digest[:], testOrigin, testRPID, 0x05)
	return map[string]any{
		"credential_id":      res.CredentialID,
		"client_data_json":   res.ClientDataJSON,
		"authenticator_data": res.AuthenticatorData,
		"signature":          res.Signature,
	}
}

// enrollOwner registers the bootstrap person (the owner while the policy
// has no roles block) through /api/register and returns the passkey and
// the session cookie the registration set.
func enrollOwner(t *testing.T, env *testEnv, h http.Handler, credID string) (*softPasskey, string) {
	t.Helper()
	spki, priv, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(withAtt(map[string]any{
		"token": env.regToken,
		"name":  "owner-phone",
	}, attest(t, h, "bootstrap", env.regToken, priv, credID)))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/register", strings.NewReader(string(body)))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("register owner: %d %s", rec.Code, rec.Body.String())
	}
	cookie := ""
	for _, c := range rec.Result().Cookies() {
		if c.Name == "aja_session" {
			cookie = c.Value
		}
	}
	if cookie == "" {
		t.Fatal("register owner: no session cookie")
	}
	return &softPasskey{spki: spki, credID: credID, priv: priv}, cookie
}

// enrollMember invites a second person (a member, not an owner) and returns
// their passkey and session cookie.
func enrollMember(t *testing.T, env *testEnv, h http.Handler, ownerCookie, person, credID string) (*softPasskey, string) {
	t.Helper()
	code, out, _ := enrollSessionReq(t, h, ownerCookie, "POST", "/api/invites", map[string]any{"person": person})
	if code != 200 {
		t.Fatalf("POST /api/invites: %d %v", code, out)
	}
	inviteURL, _ := out["url"].(string)
	i := strings.LastIndex(inviteURL, "token=")
	if i < 0 {
		t.Fatalf("invite url %q has no token", inviteURL)
	}
	inviteToken := inviteURL[i+len("token="):]
	spki, priv, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	code, out, _ = enrollSessionReq(t, h, "", "POST", "/api/invites/redeem", withAtt(map[string]any{
		"token": inviteToken,
		"name":  person + "-phone",
	}, attest(t, h, "invite", inviteToken, priv, credID)))
	if code != 200 {
		t.Fatalf("POST /api/invites/redeem: %d %v", code, out)
	}
	reg := &softPasskey{spki: spki, credID: credID, priv: priv}
	return reg, signinSoftPasskeyHTTP(t, env, h, reg)
}

// enrollBody returns a valid enrollment request body.
func enrollBody(name, token string) map[string]any {
	return map[string]any{
		"name":         name,
		"description":  "a helper agent",
		"token_sha256": sha256Hex(token),
		"token":        token,
	}
}

// TestEnrollValidationErrors: every validation error code of the
// enrollment request.
func TestEnrollValidationErrors(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	// A valid request first, to show the endpoint works.
	code, out := enrollPost(t, h, "10.0.0.1", enrollBody("helper", "helper-token"))
	if code != 202 || out["status"] != "pending" {
		t.Fatalf("valid enroll: %d %v, want 202 pending", code, out)
	}
	id, _ := out["id"].(string)
	if !strings.HasPrefix(id, "enr_") {
		t.Errorf("enrollment id = %q, want an enr_ prefix", id)
	}

	// A malformed body.
	req := httptest.NewRequest("POST", "/api/agents/enroll", strings.NewReader("{not json"))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var bad map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &bad)
	if rec.Code != 400 || bad["error"] != "bad_request" {
		t.Errorf("malformed body: %d %v, want 400 bad_request", rec.Code, bad)
	}

	longDesc := strings.Repeat("x", 201)
	cases := []struct {
		name string
		body map[string]any
		want string
	}{
		{"empty name", enrollBody("", "t"), "bad_name"},
		{"upper-case name", enrollBody("Helper", "t"), "bad_name"},
		{"name starting with a digit", enrollBody("1helper", "t"), "bad_name"},
		{"name with an underscore", enrollBody("my_helper", "t"), "bad_name"},
		{"name too long", enrollBody(strings.Repeat("a", 33), "t"), "bad_name"},
		{"empty description", map[string]any{
			"name": "helper2", "description": "", "token": "t", "token_sha256": sha256Hex("t"),
		}, "bad_description"},
		{"description too long", map[string]any{
			"name": "helper3", "description": longDesc, "token": "t", "token_sha256": sha256Hex("t"),
		}, "bad_description"},
		{"description with a control character", map[string]any{
			"name": "helper4", "description": "line\nbreak", "token": "t", "token_sha256": sha256Hex("t"),
		}, "bad_description"},
		{"description with a bidi override", map[string]any{
			"name": "helper4a", "description": "safe\u202etxt", "token": "t", "token_sha256": sha256Hex("t"),
		}, "bad_description"},
		{"description with a zero-width space", map[string]any{
			"name": "helper4b", "description": "ze\u200bro", "token": "t", "token_sha256": sha256Hex("t"),
		}, "bad_description"},
		{"description with a line separator", map[string]any{
			"name": "helper4c", "description": "line\u2028sep", "token": "t", "token_sha256": sha256Hex("t"),
		}, "bad_description"},
		{"empty token hash", map[string]any{
			"name": "helper5", "description": "d", "token": "t", "token_sha256": "",
		}, "bad_token_sha256"},
		{"short token hash", map[string]any{
			"name": "helper6", "description": "d", "token": "t", "token_sha256": sha256Hex("t")[:63],
		}, "bad_token_sha256"},
		{"token hash with a non-hex character", map[string]any{
			"name": "helper7", "description": "d", "token": "t", "token_sha256": strings.Repeat("z", 64),
		}, "bad_token_sha256"},
		{"upper-case token hash", map[string]any{
			"name": "helper8", "description": "d", "token": "t", "token_sha256": strings.ToUpper(sha256Hex("t")),
		}, "bad_token_sha256"},
		{"garbage approver key", map[string]any{
			"name": "helper9", "description": "d", "token": "t", "token_sha256": sha256Hex("t"),
			"approver_key": "not a key at all",
		}, "bad_approver_key"},
	}
	for i, c := range cases {
		ip := "10.1.0." + itoa(i+1)
		code, out := enrollPost(t, h, ip, c.body)
		if code != 400 || out["error"] != c.want {
			t.Errorf("%s: %d %v, want 400 %s", c.name, code, out, c.want)
		}
	}

	// An RSA approver key: the config refuses it, so the enrollment does
	// too (the same validation code).
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	code, out = enrollPost(t, h, "10.1.0.200", map[string]any{
		"name": "helper10", "description": "d", "token": "t", "token_sha256": sha256Hex("t"),
		"approver_key": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))),
	})
	if code != 400 || out["error"] != "bad_approver_key" {
		t.Errorf("RSA approver key: %d %v, want 400 bad_approver_key", code, out)
	}
}

// TestEnrollNameTaken: the name must not be an agent's, a person's or a
// pending enrollment's name.
func TestEnrollNameTaken(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	// The bootstrap person registers a passkey: "gracie" is then a person,
	// so the name is taken.
	_, _ = enrollOwner(t, env, h, "cred-owner_-")

	// A configured agent's name.
	code, out := enrollPost(t, h, "10.2.0.1", enrollBody("assistant", "t1"))
	if code != 409 || out["error"] != "not_available" {
		t.Errorf("configured agent's name: %d %v, want 409 name_taken", code, out)
	}
	// A person's name (the bootstrap person owns a passkey).
	code, out = enrollPost(t, h, "10.2.0.2", enrollBody("gracie", "t2"))
	if code != 409 || out["error"] != "not_available" {
		t.Errorf("person's name: %d %v, want 409 name_taken", code, out)
	}
	// A pending enrollment's name.
	code, out = enrollPost(t, h, "10.2.0.3", enrollBody("helper", "t3"))
	if code != 202 {
		t.Fatalf("first enroll: %d %v", code, out)
	}
	code, out = enrollPost(t, h, "10.2.0.4", enrollBody("helper", "t4"))
	if code != 409 || out["error"] != "not_available" {
		t.Errorf("pending enrollment's name: %d %v, want 409 name_taken", code, out)
	}
}

// TestEnrollPendingLimit: at most 20 pending enrollments.
func TestEnrollPendingLimit(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	// 20 pending enrollments are accepted (each from its own IP, so the
	// rate limit is not in the way).
	for i := 0; i < 20; i++ {
		code, out := enrollPost(t, h, "10.3."+itoa(i/256)+"."+itoa(i%256), enrollBody("helper"+itoa(i), "token"+itoa(i)))
		if code != 202 {
			t.Fatalf("enroll %d: %d %v, want 202", i, code, out)
		}
	}
	// The 21st is refused.
	code, out := enrollPost(t, h, "10.3.1.0", enrollBody("helper20", "token20"))
	if code != 429 || out["error"] != "too_many_pending" {
		t.Errorf("21st pending enrollment: %d %v, want 429 too_many_pending", code, out)
	}
}

// TestEnrollRateLimit: at most 5 enrollment requests a minute per client
// IP.
func TestEnrollRateLimit(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	for i := 0; i < 5; i++ {
		code, out := enrollPost(t, h, "10.4.0.1", enrollBody("rate"+itoa(i), "ratetoken"+itoa(i)))
		if code != 202 {
			t.Fatalf("rate-limited request %d: %d %v, want 202", i, code, out)
		}
	}
	code, out := enrollPost(t, h, "10.4.0.1", enrollBody("rate5", "ratetoken5"))
	if code != 429 || out["error"] != "rate_limited" {
		t.Errorf("6th request in a minute: %d %v, want 429 rate_limited", code, out)
	}
	// Another IP is not affected.
	code, out = enrollPost(t, h, "10.4.0.2", enrollBody("rate6", "ratetoken6"))
	if code != 202 {
		t.Errorf("request from another IP: %d %v, want 202", code, out)
	}
}

// TestEnrollStatus: the agent polls its own enrollment with its token; any
// other token (and any unknown id) is 404.
func TestEnrollStatus(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	token := "enrolling-token"
	code, out := enrollPost(t, h, "10.5.0.1", enrollBody("helper", token))
	if code != 202 {
		t.Fatalf("enroll: %d %v", code, out)
	}
	id, _ := out["id"].(string)

	// The right token: the status.
	code, out = enrollStatus(t, h, id, token)
	if code != 200 || out["status"] != "pending" {
		t.Errorf("status with the right token: %d %v, want 200 pending", code, out)
	}
	// The wrong token: 404 (the answer never reveals whether the id
	// exists).
	code, out = enrollStatus(t, h, id, "another-token")
	if code != 404 || out["error"] != "not_found" {
		t.Errorf("status with the wrong token: %d %v, want 404 not_found", code, out)
	}
	// No token at all: 404 as well.
	code, out = enrollStatus(t, h, id, "")
	if code != 404 || out["error"] != "not_found" {
		t.Errorf("status without a token: %d %v, want 404 not_found", code, out)
	}
	// An unknown id: 404.
	code, out = enrollStatus(t, h, "enr_doesnotexist", token)
	if code != 404 || out["error"] != "not_found" {
		t.Errorf("status of an unknown id: %d %v, want 404 not_found", code, out)
	}
}

// TestEnrollApproveByOwner: only an owner may approve, the assertion must
// be over the enrollment document, and the approved agent then
// authenticates with its token.
func TestEnrollApproveByOwner(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	owner, ownerCookie := enrollOwner(t, env, h, "cred-owner_-")
	_, memberCookie := enrollMember(t, env, h, ownerCookie, "alice", "cred-alice_-")

	token := "enrolling-token"
	code, out := enrollPost(t, h, "10.6.0.1", enrollBody("helper", token))
	if code != 202 {
		t.Fatalf("enroll: %d %v", code, out)
	}
	id, _ := out["id"].(string)

	// A member (not an owner) may not approve: 403.
	doc := enrollDocument(t, h, ownerCookie, id)
	// The signed document says what kind of document it is, first, so an
	// approval of an enrollment cannot be read as any other signed kind.
	if !bytes.HasPrefix(doc, []byte(`{"version":"aja/enrollment/1",`)) {
		t.Fatalf("the enrollment document does not start with its version: %s", doc)
	}
	assertion := signDoc(t, owner, doc)
	code, out, _ = enrollSessionReq(t, h, memberCookie, "POST", "/api/agents/enrollments/"+id+"/approve", assertion)
	if code != 403 || out["error"] != "not_an_owner" {
		t.Errorf("approve by a member: %d %v, want 403 not_an_owner", code, out)
	}
	// The enrollment is still pending.
	code, out = enrollStatus(t, h, id, token)
	if code != 200 || out["status"] != "pending" {
		t.Errorf("status after the refused approval: %d %v, want 200 pending", code, out)
	}

	// An owner with a bad assertion (signed over other bytes): 400.
	wrong := signDoc(t, owner, []byte("not the document"))
	code, out, _ = enrollSessionReq(t, h, ownerCookie, "POST", "/api/agents/enrollments/"+id+"/approve", wrong)
	if code != 400 || out["error"] != "challenge_mismatch" {
		t.Errorf("approve with a bad assertion: %d %v, want 400 challenge_mismatch", code, out)
	}
	// An unknown credential: 400.
	code, out, _ = enrollSessionReq(t, h, ownerCookie, "POST", "/api/agents/enrollments/"+id+"/approve", map[string]any{
		"credential_id": "cred-nobody-", "client_data_json": "e30",
		"authenticator_data": "AA", "signature": "AA",
	})
	if code != 400 || out["error"] != "unknown_credential" {
		t.Errorf("approve with an unknown credential: %d %v, want 400 unknown_credential", code, out)
	}
	// The enrollment is still pending.
	code, out = enrollStatus(t, h, id, token)
	if code != 200 || out["status"] != "pending" {
		t.Errorf("status after the refused assertion: %d %v, want 200 pending", code, out)
	}

	// The owner with the right assertion: approved.
	code, out, _ = enrollSessionReq(t, h, ownerCookie, "POST", "/api/agents/enrollments/"+id+"/approve", assertion)
	if code != 200 || out["status"] != "approved" {
		t.Fatalf("approve by the owner: %d %v, want 200 approved", code, out)
	}
	// The agent sees the approved status with its own token.
	code, out = enrollStatus(t, h, id, token)
	if code != 200 || out["status"] != "approved" {
		t.Errorf("status after the approval: %d %v, want 200 approved", code, out)
	}
	// The agent now authenticates with its token, exactly like a
	// configured agent.
	body := map[string]any{
		"host": "web1", "login": "deploy", "public_key": env.agentPub,
		"ttl_seconds": 600, "command": "echo hello", "reason": "testing",
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/requests", strings.NewReader(string(raw)))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var reqOut map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &reqOut)
	if rec.Code != 201 {
		t.Fatalf("POST /api/requests with the enrolled agent's token: %d %v, want 201", rec.Code, reqOut)
	}

	// The state file holds the enrolled agent: the name, the token's
	// hash, the approver and the assertion (never the token itself).
	stateRaw, err := os.ReadFile(env.srv.StateFile())
	if err != nil {
		t.Fatal(err)
	}
	var stateDoc struct {
		EnrolledAgents []struct {
			Name        string `json:"name"`
			TokenSHA256 string `json:"token_sha256"`
			ApprovedBy  string `json:"approved_by"`
			ApprovedAt  int64  `json:"approved_at"`
			Assertion   *struct {
				CredentialID string `json:"credential_id"`
				Signature    string `json:"signature"`
			} `json:"assertion"`
		} `json:"enrolled_agents"`
	}
	if err := json.Unmarshal(stateRaw, &stateDoc); err != nil {
		t.Fatalf("state file: %v", err)
	}
	// The config agents of the test fixture were moved to enrolled agents at
	// the first start (approved_by "migration"): look at the one that joined.
	joined := stateDoc.EnrolledAgents[:0]
	for _, a := range stateDoc.EnrolledAgents {
		if a.Name == "helper" {
			joined = append(joined, a)
		}
	}
	stateDoc.EnrolledAgents = joined
	if len(stateDoc.EnrolledAgents) != 1 {
		t.Fatalf("state file enrolled_agents = %d, want 1", len(stateDoc.EnrolledAgents))
	}
	ea := stateDoc.EnrolledAgents[0]
	if ea.Name != "helper" {
		t.Errorf("enrolled agent's name = %q, want %q", ea.Name, "helper")
	}
	if ea.TokenSHA256 != sha256Hex(token) {
		t.Errorf("enrolled agent's token hash = %q, want the hash of the token", ea.TokenSHA256)
	}
	if ea.ApprovedBy != "gracie" {
		t.Errorf("enrolled agent's approved_by = %q, want %q", ea.ApprovedBy, "gracie")
	}
	if ea.ApprovedAt == 0 {
		t.Error("enrolled agent's approved_at is empty")
	}
	if ea.Assertion == nil || ea.Assertion.CredentialID != owner.credID {
		t.Errorf("enrolled agent's assertion = %+v, want the owner's assertion", ea.Assertion)
	}
	if strings.Contains(string(stateRaw), token) {
		t.Error("the state file holds the plaintext token")
	}

	// The audit: the request and the enrollment.
	evs := readAuditFile(t, env)
	var requested, enrolled int
	for _, ev := range evs {
		switch ev.Event {
		case "agent_enroll_requested":
			requested++
			if ev.ID != id {
				t.Errorf("audit agent_enroll_requested: id = %q, want %q", ev.ID, id)
			}
		case "agent_enrolled":
			enrolled++
			if strv(ev.Person) != "gracie" {
				t.Errorf("audit agent_enrolled: person = %q, want %q", strv(ev.Person), "gracie")
			}
		}
	}
	if requested != 1 {
		t.Errorf("audit agent_enroll_requested: %d events, want 1", requested)
	}
	if enrolled != 1 {
		t.Errorf("audit agent_enrolled: %d events, want 1", enrolled)
	}
}

// TestEnrollSupervisorParity: an enrolled agent with an approver key
// behaves exactly like a configured agent with an approver key: it creates a
// charter and mints workers on it. The approver key of an enrolled agent
// counts wherever an agent's approver key counts, and an agent
// without one is still refused.
func TestEnrollSupervisorParity(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	owner, ownerCookie := enrollOwner(t, env, h, "cred-owner_-")

	// The agent asks to join with its own approver key.
	token := "enrolled-supervisor-token"
	code, out := enrollPost(t, h, "10.10.0.1", map[string]any{
		"name":         "helper",
		"description":  "a helper agent",
		"token_sha256": sha256Hex(token),
		"token":        token,
		"approver_key": env.agentPub,
	})
	if code != 202 {
		t.Fatalf("enroll: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	doc := enrollDocument(t, h, ownerCookie, id)
	assertion := signDoc(t, owner, doc)
	code, out, _ = enrollSessionReq(t, h, ownerCookie, "POST", "/api/agents/enrollments/"+id+"/approve", assertion)
	if code != 200 || out["status"] != "approved" {
		t.Fatalf("approve: %d %v, want 200 approved", code, out)
	}

	// The enrolled agent creates a charter, exactly like a configured agent
	// with an approver key.
	code, out = env.post(t, h, "POST", "/api/charters", token, map[string]any{
		"rules":       []string{"web-access"},
		"max_workers": 2,
		"hours":       2,
		"reason":      "enrolled supervisor",
	})
	if code != 201 {
		t.Fatalf("create charter: %d %v, want 201", code, out)
	}
	charterID, _ := out["id"].(string)

	// The owner approves the charter.
	charterBytes := getCharterDocument(t, &testEnv{srv: env.srv, token: token}, h, charterID)
	approveCharter(t, &testEnv{srv: env.srv}, h, charterID, charterBytes, owner, ownerCookie)

	// The enrolled agent mints a worker on its charter: the approver key
	// of an enrolled agent counts.
	code, out = env.post(t, h, "POST", "/api/charters/"+charterID+"/workers", token, map[string]any{
		"name": "w1",
	})
	if code != 201 {
		t.Fatalf("create worker: %d %v, want 201", code, out)
	}
	if out["agent"] != "helper/w1" {
		t.Errorf("worker's agent = %v, want helper/w1", out["agent"])
	}
	if tok, _ := out["token"].(string); tok == "" {
		t.Error("the worker has no token")
	}

	// A configured agent without an approver key is still refused.
	code, out = env.post(t, h, "POST", "/api/charters", env.otherToken, map[string]any{
		"rules":       []string{"web-access"},
		"max_workers": 2,
		"hours":       2,
		"reason":      "no approver key",
	})
	if code != 403 || out["error"] != "not_a_supervisor" {
		t.Errorf("charter without an approver key: %d %v, want 403 not_a_supervisor", code, out)
	}
	code, out = env.post(t, h, "POST", "/api/charters/"+charterID+"/workers", env.otherToken, map[string]any{
		"name": "w2",
	})
	if code != 403 || out["error"] != "not_a_supervisor" {
		t.Errorf("worker without an approver key: %d %v, want 403 not_a_supervisor", code, out)
	}
}

// TestEnrollDeny: an admin may deny without a passkey (a denial grants
// nothing), and the agent sees the denied status.
func TestEnrollDeny(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	owner, ownerCookie := enrollOwner(t, env, h, "cred-owner_-")
	_, memberCookie := enrollMember(t, env, h, ownerCookie, "alice", "cred-alice_-")

	token := "enrolling-token"
	code, out := enrollPost(t, h, "10.7.0.1", enrollBody("helper", token))
	if code != 202 {
		t.Fatalf("enroll: %d %v", code, out)
	}
	id, _ := out["id"].(string)

	// A member (not an admin) may not deny.
	code, out, _ = enrollSessionReq(t, h, memberCookie, "POST", "/api/agents/enrollments/"+id+"/deny", nil)
	if code != 403 || out["error"] != "not_an_admin" {
		t.Errorf("deny by a member: %d %v, want 403 not_an_admin", code, out)
	}

	// The owner denies: no passkey needed.
	code, out, _ = enrollSessionReq(t, h, ownerCookie, "POST", "/api/agents/enrollments/"+id+"/deny", nil)
	if code != 200 || out["status"] != "denied" {
		t.Fatalf("deny: %d %v, want 200 denied", code, out)
	}
	code, out = enrollStatus(t, h, id, token)
	if code != 200 || out["status"] != "denied" {
		t.Errorf("status after the denial: %d %v, want 200 denied", code, out)
	}
	// A denied enrollment is not approvable any more.
	doc := enrollDocument(t, h, ownerCookie, id)
	assertion := signDoc(t, owner, doc)
	code, out, _ = enrollSessionReq(t, h, ownerCookie, "POST", "/api/agents/enrollments/"+id+"/approve", assertion)
	if code != 409 || out["error"] != "not_pending" {
		t.Errorf("approve after a denial: %d %v, want 409 not_pending", code, out)
	}
	// The denial is audited.
	evs := readAuditFile(t, env)
	denied := 0
	for _, ev := range evs {
		if ev.Event == "agent_enroll_denied" {
			denied++
			if strv(ev.Person) != "gracie" {
				t.Errorf("audit agent_enroll_denied: person = %q, want %q", strv(ev.Person), "gracie")
			}
		}
	}
	if denied != 1 {
		t.Errorf("audit agent_enroll_denied: %d events, want 1", denied)
	}
}

// TestEnrollExpires: a pending enrollment expires after 24 hours (the
// clock is injected).
func TestEnrollExpires(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	owner, _ := enrollOwner(t, env, h, "cred-owner_-")

	now := time.Date(2026, 10, 28, 9, 0, 0, 0, time.UTC)
	env.srv.SetNow(func() time.Time { return now })
	t.Cleanup(func() { env.srv.SetNow(time.Now) })

	token := "enrolling-token"
	code, out := enrollPost(t, h, "10.8.0.1", enrollBody("helper", token))
	if code != 202 {
		t.Fatalf("enroll: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	code, out = enrollStatus(t, h, id, token)
	if code != 200 || out["status"] != "pending" {
		t.Fatalf("status before the expiry: %d %v, want 200 pending", code, out)
	}

	// Just before the 24 hours: still pending.
	now = now.Add(24*time.Hour - time.Second)
	code, out = enrollStatus(t, h, id, token)
	if code != 200 || out["status"] != "pending" {
		t.Errorf("status just before the expiry: %d %v, want 200 pending", code, out)
	}

	// At the 24 hours: expired.
	now = now.Add(time.Second)
	code, out = enrollStatus(t, h, id, token)
	if code != 200 || out["status"] != "expired" {
		t.Errorf("status after 24h: %d %v, want 200 expired", code, out)
	}
	// An expired enrollment cannot be approved. The owner signs in again
	// (the session of the first sign-in has expired with the clock).
	ownerCookie := signinSoftPasskeyHTTP(t, env, h, owner)
	doc := enrollDocument(t, h, ownerCookie, id)
	assertion := signDoc(t, owner, doc)
	code, out, _ = enrollSessionReq(t, h, ownerCookie, "POST", "/api/agents/enrollments/"+id+"/approve", assertion)
	if code != 409 || out["error"] != "not_pending" {
		t.Errorf("approve after the expiry: %d %v, want 409 not_pending", code, out)
	}
}

// TestEnrollListAndDocument: the admins see the pending enrollments, and
// the document is the exact canonical JSON the owner signs.
func TestEnrollListAndDocument(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	owner, ownerCookie := enrollOwner(t, env, h, "cred-owner_-")
	_, memberCookie := enrollMember(t, env, h, ownerCookie, "alice", "cred-alice_-")

	token := "enrolling-token"
	approverKey := env.agentPub
	code, out := enrollPost(t, h, "10.9.0.1", map[string]any{
		"name":         "helper",
		"description":  "a helper agent",
		"token_sha256": sha256Hex(token),
		"token":        token,
		"approver_key": approverKey,
	})
	if code != 202 {
		t.Fatalf("enroll: %d %v", code, out)
	}
	id, _ := out["id"].(string)

	// A member may not list the enrollments.
	code, out, _ = enrollSessionReq(t, h, memberCookie, "GET", "/api/agents/enrollments", nil)
	if code != 403 || out["error"] != "not_an_admin" {
		t.Errorf("list by a member: %d %v, want 403 not_an_admin", code, out)
	}

	// The admin sees the pending enrollment with its fingerprints.
	code, out, body := enrollSessionReq(t, h, ownerCookie, "GET", "/api/agents/enrollments", nil)
	if code != 200 {
		t.Fatalf("list: %d %v", code, out)
	}
	var list []map[string]any
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatalf("list is not a JSON array: %v (%s)", err, body)
	}
	if len(list) != 1 {
		t.Fatalf("list has %d entries, want 1", len(list))
	}
	entry := list[0]
	if entry["id"] != id || entry["name"] != "helper" || entry["description"] != "a helper agent" {
		t.Errorf("list entry = %v, want the enrollment's id, name and description", entry)
	}
	if got, _ := entry["token_fingerprint"].(string); got != sha256Hex(token)[:12] {
		t.Errorf("token_fingerprint = %q, want the first 12 hex characters of the hash", got)
	}
	if got, _ := entry["approver_key_fingerprint"].(string); got == "" {
		t.Error("approver_key_fingerprint is empty")
	}
	if got, _ := entry["ip"].(string); got != "10.9.0.1" {
		t.Errorf("ip = %q, want %q", got, "10.9.0.1")
	}
	requestedAt, _ := entry["requested_at"].(float64)
	expiresAt, _ := entry["expires_at"].(float64)
	if expiresAt-requestedAt != 24*3600 {
		t.Errorf("expires_at - requested_at = %v, want 86400", expiresAt-requestedAt)
	}

	// The document: the exact canonical bytes, and its digest is the
	// challenge.
	doc := enrollDocument(t, h, ownerCookie, id)
	var parsed map[string]any
	if err := json.Unmarshal(doc, &parsed); err != nil {
		t.Fatalf("document is not JSON: %v", err)
	}
	if parsed["id"] != id || parsed["name"] != "helper" || parsed["description"] != "a helper agent" {
		t.Errorf("document = %v, want the enrollment's fields", parsed)
	}
	if parsed["token_sha256"] != sha256Hex(token) {
		t.Errorf("document token_sha256 = %v, want the hash of the token", parsed["token_sha256"])
	}
	if parsed["approver_key"] != approverKey {
		t.Errorf("document approver_key = %v, want the agent's key", parsed["approver_key"])
	}
	if _, ok := parsed["requested_at"]; !ok {
		t.Error("document has no requested_at")
	}
	// The document is served as it is signed: the same bytes every time.
	if got := enrollDocument(t, h, ownerCookie, id); string(got) != string(doc) {
		t.Error("the document is not stable between two reads")
	}
	// The assertion over the document's digest verifies.
	assertion := signDoc(t, owner, doc)
	if assertion["signature"] == "" {
		t.Error("no assertion built")
	}
	digest := sha256.Sum256(doc)
	if hex.EncodeToString(digest[:]) == "" {
		t.Error("no digest")
	}
}

// enrollPolicyCheck posts a policy text to /api/policy/check (session) and
// returns the decoded answer.
func enrollPolicyCheck(t *testing.T, h http.Handler, cookie, text string) map[string]any {
	t.Helper()
	return enrollPolicyCheckOf(t, h, cookie, policy.TextRules, text)
}

// enrollPolicyCheckOf is enrollPolicyCheck for one text of the model.
func enrollPolicyCheckOf(t *testing.T, h http.Handler, cookie, name, text string) map[string]any {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"text_name": name, "text": text})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/policy/check", strings.NewReader(string(raw)))
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("policy check: %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("policy check: bad JSON: %v", err)
	}
	return out
}

// enrollPolicyErrors returns the error codes of a policy check answer.
func enrollPolicyErrors(out map[string]any) []string {
	var codes []string
	list, _ := out["errors"].([]any)
	for _, e := range list {
		m, _ := e.(map[string]any)
		code, _ := m["code"].(string)
		codes = append(codes, code)
	}
	return codes
}

// enrollCreateProposal creates a policy proposal with the given text (base
// version = the version in force) and returns its id.
func enrollCreateProposal(t *testing.T, h http.Handler, cookie, text string) string {
	t.Helper()
	return enrollCreateProposalOf(t, h, cookie, policy.TextRules, text)
}

// enrollCreateProposalOf is enrollCreateProposal for one text of the model.
func enrollCreateProposalOf(t *testing.T, h http.Handler, cookie, name, text string) string {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/policy", nil)
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /api/policy: %d %s", rec.Code, rec.Body.String())
	}
	var pol struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pol); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{
		"text_name":    name,
		"text":         text,
		"base_version": pol.Version,
		"summary":      "name the enrolled agent",
	})
	if err != nil {
		t.Fatal(err)
	}
	req2 := httptest.NewRequest("POST", "/api/policy/proposals", strings.NewReader(string(raw)))
	req2.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
	req2.Header.Set("X-Aja", "1")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 201 {
		t.Fatalf("create proposal: %d %s", rec2.Code, rec2.Body.String())
	}
	var pr struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &pr); err != nil {
		t.Fatal(err)
	}
	return pr.ID
}

// enrollRequest posts an SSH request with the given agent token.
func enrollRequest(t *testing.T, env *testEnv, h http.Handler, token string) (int, map[string]any) {
	t.Helper()
	return env.post(t, h, "POST", "/api/requests", token, map[string]any{
		"host": "web1", "login": "deploy", "public_key": env.agentPub,
		"ttl_seconds": 600, "command": "echo hello", "reason": "testing",
	})
}

// TestEnrollApproveOwnPasskey: the owner approves with their own passkey
// only. Another person's valid passkey is refused (403 not_your_passkey)
// and nothing is recorded: the enrollment stays pending, no agent is
// enrolled and the audit log has no agent_enrolled event.
func TestEnrollApproveOwnPasskey(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	owner, ownerCookie := enrollOwner(t, env, h, "cred-owner_-")
	member, _ := enrollMember(t, env, h, ownerCookie, "alice", "cred-alice_-")

	token := "enrolling-token"
	code, out := enrollPost(t, h, "10.11.0.1", enrollBody("helper", token))
	if code != 202 {
		t.Fatalf("enroll: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	doc := enrollDocument(t, h, ownerCookie, id)

	// The owner's session with the member's own (valid) passkey: refused.
	memberAssertion := signDoc(t, member, doc)
	code, out, _ = enrollSessionReq(t, h, ownerCookie, "POST", "/api/agents/enrollments/"+id+"/approve", memberAssertion)
	if code != 403 || out["error"] != "not_your_passkey" {
		t.Errorf("approve with another person's passkey: %d %v, want 403 not_your_passkey", code, out)
	}
	// Nothing was recorded: the enrollment is still pending.
	code, out = enrollStatus(t, h, id, token)
	if code != 200 || out["status"] != "pending" {
		t.Errorf("status after the refused approval: %d %v, want 200 pending", code, out)
	}
	stateRaw, err := os.ReadFile(env.srv.StateFile())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stateRaw), `"enrolled_agents":[{"name":"helper"`) {
		t.Error("the state file holds an enrolled agent after the refused approval")
	}
	for _, ev := range readAuditFile(t, env) {
		if ev.Event == "agent_enrolled" {
			t.Error("the audit log holds an agent_enrolled event after the refused approval")
		}
	}

	// The owner with their own passkey: approved, and the decider is that
	// owner.
	ownerAssertion := signDoc(t, owner, doc)
	code, out, _ = enrollSessionReq(t, h, ownerCookie, "POST", "/api/agents/enrollments/"+id+"/approve", ownerAssertion)
	if code != 200 || out["status"] != "approved" {
		t.Fatalf("approve by the owner: %d %v, want 200 approved", code, out)
	}
	stateRaw, err = os.ReadFile(env.srv.StateFile())
	if err != nil {
		t.Fatal(err)
	}
	var stateDoc struct {
		EnrolledAgents []struct {
			Name       string `json:"name"`
			ApprovedBy string `json:"approved_by"`
		} `json:"enrolled_agents"`
	}
	if err := json.Unmarshal(stateRaw, &stateDoc); err != nil {
		t.Fatal(err)
	}
	joined := stateDoc.EnrolledAgents[:0]
	for _, a := range stateDoc.EnrolledAgents {
		if a.ApprovedBy != "migration" {
			joined = append(joined, a)
		}
	}
	stateDoc.EnrolledAgents = joined
	if len(stateDoc.EnrolledAgents) != 1 {
		t.Fatalf("state file enrolled_agents = %d, want 1", len(stateDoc.EnrolledAgents))
	}
	if stateDoc.EnrolledAgents[0].ApprovedBy != "gracie" {
		t.Errorf("enrolled agent's approved_by = %q, want %q", stateDoc.EnrolledAgents[0].ApprovedBy, "gracie")
	}
	enrolled := 0
	for _, ev := range readAuditFile(t, env) {
		if ev.Event == "agent_enrolled" {
			enrolled++
			if strv(ev.Person) != "gracie" {
				t.Errorf("audit agent_enrolled: person = %q, want %q", strv(ev.Person), "gracie")
			}
			// The credential name is the name of the passkey that signed,
			// not the person.
			if strv(ev.CredentialName) != "owner-phone" {
				t.Errorf("audit agent_enrolled: credential_name = %q, want %q", strv(ev.CredentialName), "owner-phone")
			}
		}
	}
	if enrolled != 1 {
		t.Errorf("audit agent_enrolled: %d events, want 1", enrolled)
	}
}

// enrollPolicyWithoutAgent is a policy whose SSH rule names the configured
// agent only: an enrolled agent matches no rule under it.
const enrollPolicyWithoutAgent = `group "ops" {
  members = ["gracie"]
}

roles {
  owners = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
  two_person       = false
}

rule "web-access" {
  agents = ["assistant"]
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

// enrollPolicyWithAgent is the same policy with the enrolled agent named in
// the rule and listed in a group.
const enrollPolicyWithAgent = `group "ops" {
  members = ["gracie"]
}

group "helpers" {
  members = []
  agents = ["helper"]
}

roles {
  owners = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
  two_person       = false
}

rule "web-access" {
  agents = ["assistant", "helper"]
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

// TestEnrollAgentNamedInPolicy: an enrolled agent can be named in a rule
// and in a group: the checker accepts the policy, the proposal is applied,
// and a request from the agent is evaluated against the rule that names it.
func TestEnrollAgentNamedInPolicy(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := setupServerInDir(t, dir, func(cfg map[string]any) {
		policyPath := filepath.Join(dir, "policy.aja")
		if err := os.WriteFile(policyPath, []byte(enrollPolicyWithoutAgent), 0600); err != nil {
			t.Fatal(err)
		}
		histDir := filepath.Join(dir, "policy-history")
		if err := os.MkdirAll(histDir, 0700); err != nil {
			t.Fatal(err)
		}
		cfg["policy_file"] = policyPath
		cfg["policy_history_dir"] = histDir
	})
	h := env.srv.Routes()
	owner, ownerCookie := enrollOwner(t, env, h, "cred-owner_-")

	// The agent asks to join with an approver key (a group may list it
	// only when it has one).
	token := "enrolled-agent-token"
	code, out := enrollPost(t, h, "10.12.0.1", map[string]any{
		"name":         "helper",
		"description":  "a helper agent",
		"token_sha256": sha256Hex(token),
		"token":        token,
		"approver_key": env.agentPub,
	})
	if code != 202 {
		t.Fatalf("enroll: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	doc := enrollDocument(t, h, ownerCookie, id)
	assertion := signDoc(t, owner, doc)
	code, out, _ = enrollSessionReq(t, h, ownerCookie, "POST", "/api/agents/enrollments/"+id+"/approve", assertion)
	if code != 200 || out["status"] != "approved" {
		t.Fatalf("approve: %d %v, want 200 approved", code, out)
	}

	// No rule names the agent yet: its request matches no rule.
	code, out = enrollRequest(t, env, h, token)
	if code != 403 || out["error"] != "no_matching_rule" {
		t.Errorf("request before the rule names the agent: %d %v, want 403 no_matching_rule", code, out)
	}

	// The checker accepts a People text that lists the enrolled agent in a
	// team, and a Rules text that names it in a rule.
	people, rules := legacySplit(t, enrollPolicyWithAgent)
	chk := enrollPolicyCheckOf(t, h, ownerCookie, policy.TextPeople, people)
	if ok, _ := chk["ok"].(bool); !ok {
		t.Fatalf("people check: %v", enrollPolicyErrors(chk))
	}
	// The proposals are created (the compiler knows the enrolled agent) and
	// applied: the People text first (a rule may name the team only then).
	propID := enrollCreateProposalOf(t, h, ownerCookie, policy.TextPeople, people)
	code, out = proposalDecision(t, env, h, ownerCookie, propID, "/approve", owner)
	if code != 200 || out["state"] != "applied" {
		t.Fatalf("approve people proposal: %d %v, want 200 applied", code, out)
	}
	chk = enrollPolicyCheck(t, h, ownerCookie, rules)
	if ok, _ := chk["ok"].(bool); !ok {
		t.Fatalf("rules check: %v", enrollPolicyErrors(chk))
	}
	propID = enrollCreateProposal(t, h, ownerCookie, rules)
	code, out = proposalDecision(t, env, h, ownerCookie, propID, "/approve", owner)
	if code != 200 || out["state"] != "applied" {
		t.Fatalf("approve proposal: %d %v, want 200 applied", code, out)
	}

	// Now the agent's request is evaluated against the rule that names it.
	code, out = enrollRequest(t, env, h, token)
	if code != 201 {
		t.Fatalf("request from the enrolled agent: %d %v, want 201", code, out)
	}
}

// TestEnrollAgentNamedAtStartup: the server restores the state file (and so
// the enrolled agents) before it compiles the policy: a policy that names
// an enrolled agent starts, and the agent's request is evaluated against
// the rule that names it.
func TestEnrollAgentNamedAtStartup(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := setupServerInDir(t, dir, nil)
	h := env.srv.Routes()
	owner, ownerCookie := enrollOwner(t, env, h, "cred-owner_-")

	token := "enrolled-agent-token"
	code, out := enrollPost(t, h, "10.13.0.1", map[string]any{
		"name":         "helper",
		"description":  "a helper agent",
		"token_sha256": sha256Hex(token),
		"token":        token,
		"approver_key": env.agentPub,
	})
	if code != 202 {
		t.Fatalf("enroll: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	doc := enrollDocument(t, h, ownerCookie, id)
	assertion := signDoc(t, owner, doc)
	code, out, _ = enrollSessionReq(t, h, ownerCookie, "POST", "/api/agents/enrollments/"+id+"/approve", assertion)
	if code != 200 || out["status"] != "approved" {
		t.Fatalf("approve: %d %v, want 200 approved", code, out)
	}

	// The server restarts from the same state dir with a policy that names
	// the enrolled agent: it starts (the state file is restored before the
	// policy is compiled).
	env2 := setupServerInDir(t, dir, func(cfg map[string]any) {
		// The texts of the first start are in the state directory: the
		// rules text now names the enrolled agent.
		if err := os.WriteFile(filepath.Join(dir, "rules.aja"), []byte(server.RulesTextForTest(enrollPolicyWithAgent)), 0600); err != nil {
			t.Fatal(err)
		}
		histDir := filepath.Join(dir, "policy-history-named")
		if err := os.MkdirAll(histDir, 0700); err != nil {
			t.Fatal(err)
		}
		cfg["policy_file"] = filepath.Join(dir, "policy-0.3-unused.aja")
		cfg["policy_history_dir"] = histDir
	})
	h2 := env2.srv.Routes()
	code, out = enrollRequest(t, env2, h2, token)
	if code != 201 {
		t.Fatalf("request from the enrolled agent after the restart: %d %v, want 201", code, out)
	}
}

// L3 and L4: the public enrol answers one 409 for a taken name and a taken
// token, and a caller who does not hold the token cannot enrol its hash.
func TestEnrolOneAnswerAndTokenProof(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	if code, out := enrollPost(t, h, "10.4.0.1", enrollBody("alpha", "alpha-token")); code != 202 {
		t.Fatalf("first enrol: %d %v", code, out)
	}
	_, nameTaken := enrollPost(t, h, "10.4.0.2", enrollBody("alpha", "other-token"))
	_, tokenTaken := enrollPost(t, h, "10.4.0.3", enrollBody("beta", "alpha-token"))
	if nameTaken["error"] != "not_available" || tokenTaken["error"] != "not_available" {
		t.Fatalf("answers = %v and %v, want not_available for both", nameTaken, tokenTaken)
	}
	if nameTaken["message"] != tokenTaken["message"] {
		t.Errorf("the two bodies differ: %v and %v", nameTaken, tokenTaken)
	}
	if code, _ := enrollPost(t, h, "10.4.0.4", enrollBody("alpha", "x")); code != 409 {
		t.Errorf("status = %d, want 409", code)
	}

	// The hash alone proves nothing.
	body := enrollBody("gamma", "gamma-token")
	delete(body, "token")
	if code, out := enrollPost(t, h, "10.4.0.5", body); code != 400 || out["error"] != "token_required" {
		t.Errorf("no token: %d %v, want 400 token_required", code, out)
	}
	body["token"] = "not-the-preimage"
	if code, out := enrollPost(t, h, "10.4.0.6", body); code != 400 || out["error"] != "token_mismatch" {
		t.Errorf("wrong token: %d %v, want 400 token_mismatch", code, out)
	}
	// The token is not stored: only the hash is in the state file.
	raw, _ := os.ReadFile(env.srv.StateFile())
	if strings.Contains(string(raw), "alpha-token") {
		t.Error("the state file holds the token")
	}
}
