// Fuzz the server's JSON request bodies.
//
// Each fuzzer POSTs random bodies through the existing test server
// helpers to one of the main JSON endpoints:
//
//   - POST /api/requests         (agent token auth)
//   - POST /api/policy/check     (signed-in session with X-Aja: 1)
//   - POST /api/policy/proposals (signed-in session with X-Aja: 1)
//   - POST /api/invites          (signed-in session with X-Aja: 1)
//   - PUT  /api/me/notifications (signed-in session with X-Aja: 1)
//
// Every fuzzer is seeded with the valid bodies the existing tests use and
// checks, for every response:
//
//  1. no panic (a panic would surface as a 500 or crash the test; the
//     run wraps every body in a recovery net so a panic on input stays
//     a clean test failure with the input visible),
//  2. no 5xx for malformed input (4xx or 2xx expected),
//  3. no state change on a 4xx (the request count and the policy version
//     are compared before and after).
//
// All test config paths are inside a temp dir (t.TempDir() for the
// deterministic seed test, t.TempDir() per fuzzer iteration). There is no
// real network and no sleep: the server is served in-process through
// httptest, and each iteration builds its env with a pre-seeded passkey
// file (no interactive registration), which keeps the per-iteration cost
// small. Each fuzz run is meant to be exercised with
// `go test -fuzz=FuzzAPIx -fuzztime=60s`.

package server_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/passkey/softkey"
	"github.com/ajahq/aja/internal/server"

	"golang.org/x/crypto/ssh"
)

// fuzzMaxBody caps the fuzzed body size (the server itself caps request
// bodies at 1 MiB; anything larger is skipped as out of scope).
const fuzzMaxBody = 64 * 1024

// --- Fuzz target environment ------------------------------------------------

// fuzzEnv is one fuzzer iteration's server: the config (CA key, passkeys,
// policy, audit and state files) all live in dir (a fresh t.TempDir()),
// the bootstrap person (gracie) is signed in with his pre-seeded passkey,
// and the server clock is fixed at the sign-in moment so the session
// stays inside the 5-minute re-auth window for the whole iteration.
type fuzzEnv struct {
	srv    *server.Server
	h      http.Handler
	cookie string // signed-in session cookie (bootstrap person gracie)

	token    string // raw bearer token of the agent
	agentPub string // authorized-key line of the agent
}

// newFuzzEnv builds the environment for one iteration in dir (a fresh
// t.TempDir()). It mirrors setupServerInDir (the existing helper): gracie
// is the bootstrap person and a policy approver, so policy
// check/proposals/invites are all open for him.
func newFuzzEnv(t *testing.T, dir string) *fuzzEnv {
	t.Helper()

	caPubRaw, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ca key: %v", err)
	}
	if _, err := ssh.NewPublicKey(caPubRaw); err != nil {
		t.Fatalf("ca pub: %v", err)
	}
	if err := writeOpenSSHKey(caPriv, filepath.Join(dir, "ca_ed25519")); err != nil {
		t.Fatalf("ca write: %v", err)
	}

	agentPubRaw, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("agent key: %v", err)
	}
	agentPubKey, err := ssh.NewPublicKey(agentPubRaw)
	if err != nil {
		t.Fatalf("agent pub: %v", err)
	}
	agentPubLine := string(ssh.MarshalAuthorizedKey(agentPubKey))

	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("host key: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromSigner(hostPriv)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}
	hostKeyLine := string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey()))

	spkiA, privA, err := softkey.NewEd25519()
	if err != nil {
		t.Fatalf("gracie passkey: %v", err)
	}
	type seedPk struct {
		Person        string `json:"person"`
		Name          string `json:"name"`
		CredentialID  string `json:"credential_id"`
		PublicKeySPKI string `json:"public_key_spki"`
		Alg           int    `json:"alg"`
		CreatedAt     int64  `json:"created_at"`
	}
	pks := []seedPk{
		{Person: "gracie", Name: "gracie-phone", CredentialID: "cred-gracie-", PublicKeySPKI: spkiA, Alg: -8, CreatedAt: 1},
	}
	pkRaw, err := json.Marshal(pks)
	if err != nil {
		t.Fatalf("passkeys json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "passkeys.json"), pkRaw, 0600); err != nil {
		t.Fatalf("passkeys write: %v", err)
	}

	histDir := filepath.Join(dir, "policy-history")
	if err := os.MkdirAll(histDir, 0700); err != nil {
		t.Fatalf("policy history dir: %v", err)
	}
	policyPath := filepath.Join(dir, "policy.aja")
	// The policy mirrors the existing tests: gracie is in the ops group
	// (a policy approver and the bootstrap person).
	if err := os.WriteFile(policyPath, []byte(testPolicy("")), 0600); err != nil {
		t.Fatalf("policy write: %v", err)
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
		// Mirror notify_prefs_test.go: the seed bodies' server
		// (https://ntfy.example.com) must be in allowed_hosts, or every
		// PUT /api/me/notifications answers 400 server_not_allowed and the
		// valid seed never exercises the 200 path.
		"ntfy": map[string]any{
			"allowed_hosts": []string{"ntfy.example.com"},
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
		t.Fatalf("config json: %v", err)
	}
	cfgPath := filepath.Join(dir, "poc.json")
	if err := os.WriteFile(cfgPath, cfgRaw, 0600); err != nil {
		t.Fatalf("config write: %v", err)
	}
	c, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config load: %v", err)
	}
	s, err := server.New(c)
	if err != nil {
		t.Fatalf("server new: %v", err)
	}

	// Sign in gracie (the pre-seeded passkey) and capture the session
	// cookie, then fix the clock at the sign-in moment so the session
	// never leaves the 5-minute re-auth window during the iteration.
	gracie := &softPasskey{spki: spkiA, credID: "cred-gracie-", priv: privA}
	cookie := signinSoftPasskey(t, &testEnv{srv: s}, s.Routes(), gracie)
	// Fix the clock at the sign-in moment so the session never leaves the
	// 5-minute re-auth window during the iteration.
	fixed := s.Now()
	s.SetNow(func() time.Time { return fixed })

	return &fuzzEnv{
		srv:      s,
		h:        s.Routes(),
		cookie:   cookie,
		token:    token,
		agentPub: agentPubLine,
	}
}

// postRaw sends one raw request to the env's server and returns the
// status code. bearer != "" authenticates with an agent token (no
// session cookie); bearer == "" uses the env's signed-in session cookie.
// X-Aja: 1 is always set (required for POST/DELETE and for the PUT).
func (fe *fuzzEnv) postRaw(method, path, bearer, body string) int {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	} else {
		req.Header.Set("Cookie", "aja_session="+fe.cookie)
	}
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	fe.h.ServeHTTP(rec, req)
	return rec.Code
}

// requestCount returns the number of requests stored on the server. The
// server rewrites its state file (in the iteration's temp dir) on every
// create, so the file's "requests" entry count is the request count.
func (fe *fuzzEnv) requestCount() int {
	data, err := os.ReadFile(fe.srv.StateFile())
	if err != nil {
		return 0
	}
	var doc struct {
		Requests map[string]json.RawMessage `json:"requests"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return 0
	}
	return len(doc.Requests)
}

// policyVersion returns the current policy version (GET /api/policy).
func (fe *fuzzEnv) policyVersion() int {
	req := httptest.NewRequest("GET", "/api/policy", nil)
	req.Header.Set("Cookie", "aja_session="+fe.cookie)
	rec := httptest.NewRecorder()
	fe.h.ServeHTTP(rec, req)
	var pol struct {
		Version int `json:"version"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &pol)
	return pol.Version
}

// checkFuzz asserts the properties for one response: no 5xx
// (a panic would surface as a 500), and on a 4xx the request count and
// the policy version are unchanged.
func (fe *fuzzEnv) checkFuzz(t *testing.T, endpoint, body string, code int, before, beforeVer int) {
	t.Helper()
	if code >= 500 {
		t.Fatalf("%s: status %d for body %q (panic/500 on malformed input is not allowed)", endpoint, code, body)
	}
	if code >= 400 {
		if got := fe.requestCount(); got != before {
			t.Fatalf("%s: 4xx (status %d) changed request count %d -> %d for body %q", endpoint, code, before, got, body)
		}
		if got := fe.policyVersion(); got != beforeVer {
			t.Fatalf("%s: 4xx (status %d) changed policy version %d -> %d for body %q", endpoint, code, beforeVer, got, body)
		}
	}
}

// runFuzzBody is one fuzzer iteration. dir is the iteration's fresh temp
// dir (the server is built there, and the state-file checks read from
// it). transform may adapt the raw body for this env (e.g. swapping the
// seed's FUZZKEY placeholder for the run's agent key); adapt may be nil.
// The body is run through the handler under a panic recovery net so a
// panic on malformed input stays a clean failure with the input visible.
func runFuzzBody(t *testing.T, dir, method, path, body string, adapt func(*fuzzEnv, string) string) {
	t.Helper()
	if len(body) > fuzzMaxBody {
		t.Skip("body larger than 64 KiB")
	}
	fe := newFuzzEnv(t, dir)
	if adapt != nil {
		body = adapt(fe, body)
	}
	bearer := ""
	if path == "/api/requests" {
		bearer = fe.token // agent token auth
	}
	before := fe.requestCount()
	beforeVer := fe.policyVersion()

	endpoint := method + " " + path
	code := 0
	func() {
		defer func() {
			if p := recover(); p != nil {
				t.Fatalf("%s: panic on body %q:\n%v\n%s", endpoint, body, p, debug.Stack())
			}
		}()
		code = fe.postRaw(method, path, bearer, body)
	}()
	fe.checkFuzz(t, endpoint, body, code, before, beforeVer)
}

// --- Fuzz targets -----------------------------------------------------------

// FuzzAPIRequests fuzzes POST /api/requests with agent token auth.
func FuzzAPIRequests(f *testing.F) {
	for _, seed := range seedRequestBodies {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, body string) {
		runFuzzBody(t, t.TempDir(), "POST", "/api/requests", body, func(fe *fuzzEnv, b string) string {
			// The seed bodies carry the FUZZKEY placeholder; swap in this
			// run's agent key so the valid seed is a real, accepted request.
			return strings.ReplaceAll(b, "FUZZKEY", strings.TrimSpace(fe.agentPub))
		})
	})
}

// FuzzPolicyCheck fuzzes POST /api/policy/check with a signed-in session
// (X-Aja: 1).
func FuzzPolicyCheck(f *testing.F) {
	for _, seed := range seedPolicyCheckBodies {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, body string) {
		runFuzzBody(t, t.TempDir(), "POST", "/api/policy/check", body, nil)
	})
}

// FuzzPolicyProposal fuzzes POST /api/policy/proposals with a signed-in
// session (gracie is a policy approver, so the endpoint is open).
func FuzzPolicyProposal(f *testing.F) {
	for _, seed := range seedProposalBodies {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, body string) {
		runFuzzBody(t, t.TempDir(), "POST", "/api/policy/proposals", body, nil)
	})
}

// FuzzInviteCreate fuzzes POST /api/invites with a signed-in session
// (gracie is the bootstrap person, so the endpoint is open).
func FuzzInviteCreate(f *testing.F) {
	for _, seed := range seedInviteBodies {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, body string) {
		runFuzzBody(t, t.TempDir(), "POST", "/api/invites", body, nil)
	})
}

// FuzzNotifyPrefs fuzzes PUT /api/me/notifications with a signed-in
// session.
func FuzzNotifyPrefs(f *testing.F) {
	for _, seed := range seedNotifyBodies {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, body string) {
		runFuzzBody(t, t.TempDir(), "PUT", "/api/me/notifications", body, nil)
	})
}

// --- Seeds ------------------------------------------------------------------
// The seeds mirror the valid bodies the existing tests use (createRequest
// in helpers_test.go, policy2_test.go, charter_test.go,
// notify_prefs_test.go) plus malformed shapes.

var seedRequestBodies = []string{
	// Valid (createRequest's body; FUZZKEY is swapped for the run's agent key).
	`{"host":"web1","login":"deploy","public_key":"FUZZKEY","ttl_seconds":600,"command":"echo hello","reason":"testing"}`,
	// Valid shape, out-of-range ttl (400 bad_ttl).
	`{"host":"web1","login":"deploy","public_key":"FUZZKEY","ttl_seconds":999999,"command":"x","reason":"r"}`,
	// Unknown host (400 unknown_host).
	`{"host":"unknown","login":"deploy","public_key":"FUZZKEY","ttl_seconds":600,"command":"x","reason":"r"}`,
	// Disallowed login (400 login_not_allowed).
	`{"host":"web1","login":"badlogin","public_key":"FUZZKEY","ttl_seconds":600,"command":"x","reason":"r"}`,
	// Unparseable public key (400 bad_public_key).
	`{"host":"web1","login":"deploy","public_key":"garbage","ttl_seconds":600,"command":"x","reason":"r"}`,
	// Malformed JSON and odd JSON shapes.
	"garbage\x00\xff",
	`[1,2,3]`,
	`{`,
	`{"host":123,"login":true,"public_key":null,"ttl_seconds":"sixty","command":{},"reason":[]}`,
}

var seedPolicyCheckBodies = []string{
	// Valid policy text (the shape the policy tests POST).
	`{"text":"group \"ops\" {\n  members = [\"gracie\"]\n}\n\nsettings {\n  policy_approvers = [\"ops\"]\n  policy_approvals = 1\n}\n\nrule \"web-access\" {\n  agents = [\"*\"]\n  ssh {\n    hosts  = [\"web1\"]\n    logins = [\"deploy\"]\n    full_shell = true\n  }\n  max_ttl   = \"1h\"\n  approvers = [\"ops\"]\n  approvals = 1\n}\n"}`,
	// Invalid policy text (200 with ok:false, not a 4xx).
	`{"text":"rule \"bad\" {\n  max_ttl = \"nope\"\n}\n"}`,
	// Empty text / null model (400 bad_request).
	`{"text":""}`,
	`{"model":null}`,
	`{"text":123,"model":[1,2]}`,
	// Malformed JSON and odd shapes.
	`{`,
	`42`,
}

var seedProposalBodies = []string{
	// Valid shape (text + base_version + summary); base_version 1 matches
	// the initial policy version of a fresh server, so the seed answers
	// 201.
	`{"text":"group \"ops\" {\n  members = [\"gracie\"]\n}\n\nsettings {\n  policy_approvers = [\"ops\"]\n  policy_approvals = 1\n}\n\nrule \"web-access\" {\n  agents = [\"*\"]\n  ssh {\n    hosts  = [\"web1\"]\n    logins = [\"deploy\"]\n    full_shell = true\n  }\n  max_ttl   = \"1h\"\n  approvers = [\"ops\"]\n  approvals = 1\n}\n","base_version":1,"summary":"fuzz"}`,
	// Stale base_version (400).
	`{"text":"group \"ops\" {\n  members = [\"gracie\"]\n}\n\nsettings {\n  policy_approvers = [\"ops\"]\n  policy_approvals = 1\n}\n\nrule \"web-access\" {\n  agents = [\"*\"]\n  ssh {\n    hosts  = [\"web1\"]\n    logins = [\"deploy\"]\n    full_shell = true\n  }\n  max_ttl   = \"1h\"\n  approvers = [\"ops\"]\n  approvals = 1\n}\n","base_version":99,"summary":"fuzz"}`,
	// Malformed shapes.
	`{}`,
	`{"text":"garbage"}`,
	`{"summary":"no text"}`,
	`{"text":123,"base_version":"x","summary":true}`,
	`[null]`,
	`{`,
}

var seedInviteBodies = []string{
	// Valid (the body charter_test.go's registerSoftPasskeyAs POSTs).
	`{"person":"carol"}`,
	// Existing person, case-insensitively (409 person_has_passkeys).
	`{"person":"Gracie"}`,
	// Empty / invalid names (400 bad_name).
	`{"person":""}`,
	`{"person":"x y"}`,
	`{"person":123}`,
	// Malformed JSON and odd shapes.
	`{`,
	`null`,
}

var seedNotifyBodies = []string{
	// Valid body shape (notify_prefs_test.go's TestNotifyPutThenGet).
	`{"server":"https://ntfy.example.com","topic":"gracie-ssh","token":"s3cret-tok3n"}`,
	// Invalid shapes (400 bad_request / invalid_server).
	`{}`,
	`{"server":"http://plain","topic":"t"}`,
	`{"topic":"ok-topic","token":"tok","keep_token":true,"unknown":1}`,
	`{"server":"https://e.com","topic":"t","token":123}`,
	// Malformed JSON and odd shapes.
	`{`,
	`["list"]`,
}

// --- Deterministic test for the seeds ---------------------------------------
// Runs with -run (no fuzzing) and verifies the property checks are
// meaningful: the malformed seeds answer 4xx without changing state, the
// valid request seed answers 201 and changes the request count, and the
// valid invite/proposal seeds answer 200/201 without changing the request
// count or policy version.
func TestFuzzSeedsNo5xxAndStateOn4xx(t *testing.T) {
	fe := newFuzzEnv(t, t.TempDir())
	before := fe.requestCount()
	beforeVer := fe.policyVersion()

	type req struct {
		method, path, bearer, body string
	}
	// Malformed seeds (expected to answer 4xx, changing nothing).
	malformed := []req{
		{"POST", "/api/requests", fe.token, "garbage\x00\xff"},
		{"POST", "/api/requests", fe.token, `{`},
		{"POST", "/api/requests", fe.token, `[1,2,3]`},
		{"POST", "/api/requests", fe.token, `{"host":"unknown","login":"deploy","public_key":"` + strings.TrimSpace(fe.agentPub) + `","ttl_seconds":600,"command":"x","reason":"r"}`},
		{"POST", "/api/requests", fe.token, `{"host":"web1","login":"deploy","public_key":"garbage","ttl_seconds":600,"command":"x","reason":"r"}`},
		{"POST", "/api/policy/check", "", `{"text":""}`},
		{"POST", "/api/policy/check", "", `{`},
		{"POST", "/api/policy/check", "", `42`},
		{"POST", "/api/policy/proposals", "", `{}`},
		{"POST", "/api/policy/proposals", "", `{"summary":"no text"}`},
		{"POST", "/api/policy/proposals", "", `{`},
		{"POST", "/api/invites", "", `{"person":""}`},
		{"POST", "/api/invites", "", `{"person":123}`},
		{"POST", "/api/invites", "", `{`},
		{"PUT", "/api/me/notifications", "", `{"server":"http://plain","topic":"t"}`},
		{"PUT", "/api/me/notifications", "", `{}`},
		{"PUT", "/api/me/notifications", "", `{`},
	}
	for _, r := range malformed {
		code := fe.postRaw(r.method, r.path, r.bearer, r.body)
		if code >= 500 {
			t.Fatalf("%s %s: status %d for body %q (want < 500)", r.method, r.path, code, r.body)
		}
		if code >= 400 {
			if got := fe.requestCount(); got != before {
				t.Fatalf("%s %s: 4xx (status %d) changed request count %d -> %d for body %q", r.method, r.path, code, before, got, r.body)
			}
			if got := fe.policyVersion(); got != beforeVer {
				t.Fatalf("%s %s: 4xx (status %d) changed policy version %d -> %d for body %q", r.method, r.path, code, beforeVer, got, r.body)
			}
		}
	}

	// The valid request seed must answer 201 and change the request count
	// (proof the state check is meaningful); the policy version is
	// unchanged.
	code := fe.postRaw("POST", "/api/requests", fe.token,
		`{"host":"web1","login":"deploy","public_key":"`+strings.TrimSpace(fe.agentPub)+`","ttl_seconds":600,"command":"echo hello","reason":"testing"}`)
	if code != 201 {
		t.Fatalf("valid request seed: status %d, want 201", code)
	}
	if got := fe.requestCount(); got != before+1 {
		t.Fatalf("valid request: request count %d -> %d, want %d", before, got, before+1)
	}
	if got := fe.policyVersion(); got != beforeVer {
		t.Fatalf("valid request changed policy version: %d -> %d", beforeVer, got)
	}

	// The valid invite seed must answer 200 (gracie is the bootstrap
	// person) and not change the request count or policy version.
	code = fe.postRaw("POST", "/api/invites", "", `{"person":"carol"}`)
	if code != 200 {
		t.Fatalf("valid invite seed: status %d, want 200", code)
	}
	if got := fe.requestCount(); got != before+1 {
		t.Fatalf("valid invite changed request count: %d -> %d", before+1, got)
	}
	if got := fe.policyVersion(); got != beforeVer {
		t.Fatalf("valid invite changed policy version: %d -> %d", beforeVer, got)
	}

	// The valid notification seed must answer 200 (the fuzz env allows
	// ntfy.example.com) and must not change the request count or policy
	// version.
	code = fe.postRaw("PUT", "/api/me/notifications", "",
		`{"server":"https://ntfy.example.com","topic":"gracie-ssh","token":"s3cret-tok3n"}`)
	if code != 200 {
		t.Fatalf("valid notification seed: status %d, want 200", code)
	}
	if got := fe.requestCount(); got != before+1 {
		t.Fatalf("valid notification changed request count: %d -> %d, want %d", before+1, got, before+1)
	}
	if got := fe.policyVersion(); got != beforeVer {
		t.Fatalf("valid notification changed policy version: %d -> %d", beforeVer, got)
	}

	// The valid proposal seed must answer 201 and must not change the
	// request count or policy version (creation adds a proposal, not a
	// request, and only approval bumps the version).
	_, seedRules := legacySplit(t, "group \"ops\" {\n  members = [\"gracie\"]\n}\n\nsettings {\n  policy_approvers = [\"ops\"]\n  policy_approvals = 1\n}\n\nrule \"web-access\" {\n  agents = [\"*\"]\n  ssh {\n    hosts  = [\"web1\"]\n    logins = [\"deploy\"]\n    full_shell = true\n  }\n  max_ttl   = \"1h\"\n  approvers = [\"ops\"]\n  approvals = 1\n}\n")
	code = fe.postRaw("POST", "/api/policy/proposals", "",
		fmt.Sprintf(`{"text":%s,"base_version":%d,"summary":"fuzz"}`, jsonQuote(seedRules), beforeVer))
	if code != 201 {
		t.Fatalf("valid proposal seed: status %d, want 201", code)
	}
	if got := fe.requestCount(); got != before+1 {
		t.Fatalf("valid proposal changed request count: %d -> %d", before+1, got)
	}
	if got := fe.policyVersion(); got != beforeVer {
		t.Fatalf("proposal creation changed policy version: %d -> %d", beforeVer, got)
	}
}
