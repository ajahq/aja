package server_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/passkey/softkey"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// TestEndToEnd: register a soft passkey through /api/register, create a
// request as an agent, fetch /grant, approve with a soft-passkey assertion
// over the SHA-256 of the fetched bytes, then the agent's GET returns a
// certificate that an in-process ssh server accepts for the principal.
func TestEndToEnd(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	// Register a soft passkey through /api/register.
	reg := registerSoftPasskey(t, env, h, "cred-e2e")

	// Create a request as the agent.
	code, out := createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: status %d body %v", code, out)
	}
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatal("create: no id")
	}
	if out["approve_url"] != testOrigin+"/r/"+id {
		t.Fatalf("approve_url = %v", out["approve_url"])
	}
	if out["state"] != "pending" {
		t.Fatalf("state = %v", out["state"])
	}

	// Fetch /grant and check the state header.
	grantBytes, stateHdr := getGrant(t, env, h, id)
	if stateHdr != "pending" {
		t.Fatalf("X-Aja-State = %q", stateHdr)
	}
	if len(grantBytes) == 0 {
		t.Fatal("empty grant")
	}

	// Approve with a soft-passkey assertion over SHA-256 of the fetched bytes.
	assertion := buildAssertion(t, reg, "cred-e2e", grantBytes)
	code, out = postAssertion(t, env, h, id, "/approve", assertion)
	if code != 200 {
		t.Fatalf("approve: status %d body %v", code, out)
	}
	if out["state"] != "approved" {
		t.Fatalf("approve state = %v", out["state"])
	}

	// The agent's GET returns a certificate.
	st := env.get(t, h, id)
	if st["state"] != "approved" {
		t.Fatalf("state = %v", st["state"])
	}
	certLine, _ := st["certificate"].(string)
	if certLine == "" {
		t.Fatal("no certificate")
	}
	if st["principal"] != "deploy@web1" {
		t.Fatalf("principal = %v", st["principal"])
	}
	if st["address"] != "192.0.2.10:22" {
		t.Fatalf("address = %v", st["address"])
	}
	if st["valid_before"] == nil {
		t.Fatal("no valid_before")
	}
	if len(st["known_hosts"].([]any)) != 1 {
		t.Fatalf("known_hosts = %v", st["known_hosts"])
	}

	// An in-process ssh server trusting the CA accepts the principal.
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(certLine))
	if err != nil {
		t.Fatal(err)
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		t.Fatal("expected a certificate")
	}
	checker := &ssh.CertChecker{
		SupportedCriticalOptions: []string{"force-command"},
		IsUserAuthority: func(auth ssh.PublicKey) bool {
			return string(auth.Marshal()) == string(env.caPub.Marshal()) && auth.Type() == env.caPub.Type()
		},
	}
	ln := startSSHServer(t, checker)

	cs := &certSigner{cert: cert, signer: env.sshAgentSigner(t)}
	clientCfg := &ssh.ClientConfig{
		User:            "deploy@web1",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(cs)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	conn, err := ssh.Dial("tcp", ln.Addr().String(), clientCfg)
	if err != nil {
		t.Fatalf("approved principal could not authenticate: %v", err)
	}
	conn.Close()
}

// TestDenyPath: deny a request; a subsequent approve attempt gets 409
// not_pending.
func TestDenyPath(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-deny-_-")

	code, out := createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	grantBytes, _ := getGrant(t, env, h, id)

	denyDigest := sha256.Sum256(grantBytes)
	assertion := buildAssertionChallenge(t, reg, "cred-deny-_-", grant.DenyChallenge(denyDigest[:]))
	code, out = postAssertion(t, env, h, id, "/deny", assertion)
	if code != 200 || out["state"] != "denied" {
		t.Fatalf("deny: %d %v", code, out)
	}

	// The same deny assertion posted to /approve is refused: a deny
	// signature can never count as an approval. The request stays
	// denied (already decided), so the answer is 409 not_pending; the
	// signature check itself fails first (403).
	code, out = postAssertion(t, env, h, id, "/approve", assertion)
	if code != 409 || out["error"] != "not_pending" {
		t.Fatalf("approve after deny: %d %v", code, out)
	}
}

// TestApproveTwice: approving twice → 409 not_pending.
func TestApproveTwice(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-twice_-")

	code, out := createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	grantBytes, _ := getGrant(t, env, h, id)
	assertion := buildAssertion(t, reg, "cred-twice_-", grantBytes)

	code, out = postAssertion(t, env, h, id, "/approve", assertion)
	if code != 200 {
		t.Fatalf("first approve: %d %v", code, out)
	}
	code, out = postAssertion(t, env, h, id, "/approve", assertion)
	if code != 409 || out["error"] != "not_pending" {
		t.Fatalf("second approve: %d %v", code, out)
	}
}

// TestExpiredRequest: a pending request whose approval window has passed
// reads as expired and cannot be approved.
func TestExpiredRequest(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-exp")

	code, out := createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	grantBytes, _ := getGrant(t, env, h, id)

	// Move the clock past the approval window (600 s).
	now := time.Now()
	env.srv.SetNow(func() time.Time { return now.Add(601 * time.Second) })

	st := env.get(t, h, id)
	if st["state"] != "expired" {
		t.Fatalf("state = %v", st["state"])
	}

	assertion := buildAssertion(t, reg, "cred-exp", grantBytes)
	code, out = postAssertion(t, env, h, id, "/approve", assertion)
	if code != 409 || out["error"] != "not_pending" {
		t.Fatalf("approve expired: %d %v", code, out)
	}
}

// TestWrongToken: an unknown bearer token → 401 unauthorized.
func TestWrongToken(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	code, out := env.post(t, h, "POST", "/api/requests", "wrong-token", map[string]any{
		"host": "web1", "login": "deploy", "public_key": env.agentPub,
		"ttl_seconds": 600, "command": "echo hi", "reason": "x",
	})
	if code != 401 {
		t.Fatalf("status = %d", code)
	}
	if out["error"] != "unauthorized" {
		t.Fatalf("error = %v", out["error"])
	}

	// No Authorization header at all.
	req := httptest.NewRequest("POST", "/api/requests", strings.NewReader(`{"host":"web1","login":"deploy","public_key":"`+env.agentPub+`","ttl_seconds":600,"command":"echo hi","reason":"x"}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("status without header = %d", rec.Code)
	}
}

// TestAnotherAgentRequest: another agent's request → 404.
func TestAnotherAgentRequest(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	code, out := createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)

	req := httptest.NewRequest("GET", "/api/requests/"+id, nil)
	req.Header.Set("Authorization", "Bearer "+env.otherToken)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 404 {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

// TestBadRegistrationToken: a wrong registration token → 403.
func TestBadRegistrationToken(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	spki, _, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	code, out := env.post(t, h, "POST", "/api/register", "", map[string]any{
		"token":           "wrong-token",
		"name":            "x",
		"credential_id":   "cred-x_-",
		"public_key_spki": spki,
		"alg":             -8,
	})
	if code != 403 {
		t.Fatalf("status = %d", code)
	}
	if out["error"] != "bad_token" {
		t.Fatalf("error = %v", out["error"])
	}
}

// TestDuplicateCredential: registering the same credential_id twice → 409.
func TestDuplicateCredential(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-dup")

	_, priv, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	cookie := signinSoftPasskey(t, env, h, reg)
	req := httptest.NewRequest("POST", "/api/passkeys", strings.NewReader(attJSON(t, map[string]any{"name": "y"}, attest(t, h, "add", cookie, priv, "cred-dup"))))
	req.Header.Set("Cookie", "aja_session="+cookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 409 {
		t.Fatalf("status = %d", rec.Code)
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["error"] != "duplicate_credential" {
		t.Fatalf("error = %v", out["error"])
	}
}

// TestValidationCodes: the 400 codes for steps 2–7 surface from the server.
func TestValidationCodes(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	cases := []struct {
		name string
		opts map[string]any
		want string
	}{
		{"unknown_host", map[string]any{"host": "nope"}, "unknown_host"},
		{"login_not_allowed", map[string]any{"login": "other"}, "login_not_allowed"},
		{"bad_public_key", map[string]any{"public_key": "not a key"}, "bad_public_key"},
		{"bad_ttl", map[string]any{"ttl_seconds": 30}, "bad_ttl"},
		{"bad_command", map[string]any{"command": "bad\x01"}, "bad_command"},
		{"bad_reason", map[string]any{"reason": ""}, "bad_reason"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, out := createRequest(t, env, h, c.opts)
			if code != 400 {
				t.Fatalf("status = %d, want 400 (body %v)", code, out)
			}
			if out["error"] != c.want {
				t.Fatalf("error = %v, want %q", out["error"], c.want)
			}
		})
	}
}

// TestCommandlessRequestPolicyGate: the test policy sets full_shell = true
// for deploy, so a commandless request is accepted (full shell is controlled
// by the policy engine).
func TestCommandlessRequestPolicyGate(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	// The test policy (helpers_test.go) sets full_shell = true for web1,
	// so a commandless request is accepted.
	code, out := createRequest(t, env, h, map[string]any{"command": ""})
	if code != 201 {
		t.Fatalf("create: status %d body %v, want 201 (full_shell=true in policy)", code, out)
	}
}

// TestPasskeyFailureCodes: passkey verification failures surface as 403.
func TestPasskeyFailureCodes(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-pf-")

	mk := func() (string, []byte, map[string]any) {
		code, out := createRequest(t, env, h, nil)
		if code != 201 {
			t.Fatalf("create: %d %v", code, out)
		}
		id, _ := out["id"].(string)
		grantBytes, _ := getGrant(t, env, h, id)
		assertion := buildAssertion(t, reg, "cred-pf-", grantBytes)
		return id, grantBytes, assertion
	}

	t.Run("unknown_credential", func(t *testing.T) {
		id, _, assertion := mk()
		assertion["credential_id"] = "unknown"
		code, out := postAssertion(t, env, h, id, "/approve", assertion)
		if code != 403 || out["error"] != "unknown_credential" {
			t.Fatalf("%d %v", code, out)
		}
	})

	t.Run("bad_client_data", func(t *testing.T) {
		id, _, assertion := mk()
		cdRaw, err := base64.RawURLEncoding.DecodeString(assertion["client_data_json"].(string))
		if err != nil {
			t.Fatal(err)
		}
		bad := strings.Replace(string(cdRaw), `"webauthn.get"`, `"webauthn.create"`, 1)
		assertion["client_data_json"] = base64.RawURLEncoding.EncodeToString([]byte(bad))
		code, out := postAssertion(t, env, h, id, "/approve", assertion)
		if code != 403 || out["error"] != "bad_client_data" {
			t.Fatalf("%d %v", code, out)
		}
	})

	t.Run("challenge_mismatch", func(t *testing.T) {
		id, _, _ := mk()
		wrongChallenge := make([]byte, 32)
		for i := range wrongChallenge {
			wrongChallenge[i] = byte(i)
		}
		res := softkey.Assert(reg.priv, reg.spki, -8, "cred-pf-", wrongChallenge, testOrigin, testRPID, 0x05)
		assertion := map[string]any{
			"credential_id":      res.CredentialID,
			"client_data_json":   res.ClientDataJSON,
			"authenticator_data": res.AuthenticatorData,
			"signature":          res.Signature,
		}
		code, out := postAssertion(t, env, h, id, "/approve", assertion)
		if code != 403 || out["error"] != "challenge_mismatch" {
			t.Fatalf("%d %v", code, out)
		}
	})

	t.Run("bad_origin", func(t *testing.T) {
		id, grantBytes, _ := mk()
		digest := sha256.Sum256(grantBytes)
		res := softkey.Assert(reg.priv, reg.spki, -8, "cred-pf-", digest[:], "https://evil.example", testRPID, 0x05)
		assertion := map[string]any{
			"credential_id":      res.CredentialID,
			"client_data_json":   res.ClientDataJSON,
			"authenticator_data": res.AuthenticatorData,
			"signature":          res.Signature,
		}
		code, out := postAssertion(t, env, h, id, "/approve", assertion)
		if code != 403 || out["error"] != "bad_origin" {
			t.Fatalf("%d %v", code, out)
		}
	})

	t.Run("bad_rp_id", func(t *testing.T) {
		id, grantBytes, _ := mk()
		digest := sha256.Sum256(grantBytes)
		res := softkey.Assert(reg.priv, reg.spki, -8, "cred-pf-", digest[:], testOrigin, "other.rp", 0x05)
		assertion := map[string]any{
			"credential_id":      res.CredentialID,
			"client_data_json":   res.ClientDataJSON,
			"authenticator_data": res.AuthenticatorData,
			"signature":          res.Signature,
		}
		code, out := postAssertion(t, env, h, id, "/approve", assertion)
		if code != 403 || out["error"] != "bad_rp_id" {
			t.Fatalf("%d %v", code, out)
		}
	})

	t.Run("user_not_verified", func(t *testing.T) {
		id, grantBytes, _ := mk()
		digest := sha256.Sum256(grantBytes)
		res := softkey.Assert(reg.priv, reg.spki, -8, "cred-pf-", digest[:], testOrigin, testRPID, 0x01) // UP only
		assertion := map[string]any{
			"credential_id":      res.CredentialID,
			"client_data_json":   res.ClientDataJSON,
			"authenticator_data": res.AuthenticatorData,
			"signature":          res.Signature,
		}
		code, out := postAssertion(t, env, h, id, "/approve", assertion)
		if code != 403 || out["error"] != "user_not_verified" {
			t.Fatalf("%d %v", code, out)
		}
	})

	t.Run("bad_signature", func(t *testing.T) {
		id, grantBytes, _ := mk()
		digest := sha256.Sum256(grantBytes)
		res := softkey.Assert(reg.priv, reg.spki, -8, "cred-pf-", digest[:], testOrigin, testRPID, 0x05)
		assertion := map[string]any{
			"credential_id":      res.CredentialID,
			"client_data_json":   res.ClientDataJSON,
			"authenticator_data": res.AuthenticatorData,
			"signature":          base64.RawURLEncoding.EncodeToString([]byte("bogus")),
		}
		code, out := postAssertion(t, env, h, id, "/approve", assertion)
		if code != 403 || out["error"] != "bad_signature" {
			t.Fatalf("%d %v", code, out)
		}
	})
}

// TestAuditLines: the audit file has one line per event and contains no
// token, assertion or certificate.
func TestAuditLines(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-audit_-")

	// First request: requested + approved.
	code, out := createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id1, _ := out["id"].(string)
	grantBytes1, _ := getGrant(t, env, h, id1)
	assertion1 := buildAssertion(t, reg, "cred-audit_-", grantBytes1)
	if code, out := postAssertion(t, env, h, id1, "/approve", assertion1); code != 200 {
		t.Fatalf("approve: %d %v", code, out)
	}

	// Second request: requested + approve_failed + denied. The deny
	// assertion signs the deny challenge.
	code, out = createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create2: %d %v", code, out)
	}
	id2, _ := out["id"].(string)
	grantBytes2, _ := getGrant(t, env, h, id2)
	assertion2 := buildAssertion(t, reg, "cred-audit_-", grantBytes2)
	badAssertion := map[string]any{
		"credential_id":      assertion2["credential_id"],
		"client_data_json":   assertion2["client_data_json"],
		"authenticator_data": assertion2["authenticator_data"],
		"signature":          base64.RawURLEncoding.EncodeToString([]byte("bogus")),
	}
	if code, out := postAssertion(t, env, h, id2, "/approve", badAssertion); code != 403 {
		t.Fatalf("approve2: %d %v", code, out)
	}
	denyDigest2 := sha256.Sum256(grantBytes2)
	denyAssertion2 := buildAssertionChallenge(t, reg, "cred-audit_-", grant.DenyChallenge(denyDigest2[:]))
	if code, out := postAssertion(t, env, h, id2, "/deny", denyAssertion2); code != 200 {
		t.Fatalf("deny: %d %v", code, out)
	}

	raw, err := os.ReadFile(env.srv.AuditFile())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	events := []string{}
	for i, line := range lines {
		var ev struct {
			Event string `json:"event"`
		}
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("line %d: not JSON: %v", i, err)
		}
		events = append(events, ev.Event)
	}
	events = lifecycleEvents(events)
	want := []string{"requested", "approved", "requested", "approve_failed", "denied"}
	if len(events) != len(want) {
		t.Fatalf("audit events = %v, want %v", events, want)
	}
	for i := range want {
		if events[i] != want[i] {
			t.Fatalf("audit events = %v, want %v", events, want)
		}
	}

	// No token, assertion material or certificate in the file.
	for _, secret := range []string{
		env.token,
		env.otherToken,
		assertion1["client_data_json"].(string),
		assertion1["authenticator_data"].(string),
		assertion1["signature"].(string),
		"ssh-ed25519-cert-v01@openssh.com",
	} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("audit file contains %q (token/assertion/certificate)", secret[:16])
		}
	}
}

// readAuditLines returns the events of the env's audit file in file order.
func readAuditLines(t *testing.T, env *testEnv) []struct {
	Event          string  `json:"event"`
	ID             string  `json:"id"`
	Person         *string `json:"person"`
	CredentialName *string `json:"credential_name"`
} {
	t.Helper()
	data, err := os.ReadFile(env.auditFile)
	if err != nil {
		t.Fatal(err)
	}
	var out []struct {
		Event          string  `json:"event"`
		ID             string  `json:"id"`
		Person         *string `json:"person"`
		CredentialName *string `json:"credential_name"`
	}
	for i, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var ev struct {
			Event          string  `json:"event"`
			ID             string  `json:"id"`
			Person         *string `json:"person"`
			CredentialName *string `json:"credential_name"`
		}
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("audit line %d: %v", i, err)
		}
		out = append(out, ev)
	}
	return out
}

// TestSigninWritesSignedInAudit: a successful sign-in writes exactly one
// signed_in event with the person of the passkey.
func TestSigninWritesSignedInAudit(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-signin-audit-_-")
	// Bootstrap registration wrote the only passkey_registered event so
	// far; truncate the file so only this sign-in's event remains.
	writeAuditFile(t, env)
	signinSoftPasskey(t, env, h, reg)

	var n int
	for _, ev := range readAuditLines(t, env) {
		if ev.Event != "signed_in" {
			continue
		}
		n++
		if ev.ID != reg.credID {
			t.Fatalf("signed_in id = %q, want %q", ev.ID, reg.credID)
		}
		if ev.Person == nil || *ev.Person != "gracie" {
			t.Fatalf("signed_in person = %v, want gracie (the bootstrap person)", ev.Person)
		}
		if ev.CredentialName == nil || *ev.CredentialName != "test-phone" {
			t.Fatalf("signed_in credential_name = %v, want test-phone", ev.CredentialName)
		}
	}
	if n != 1 {
		t.Fatalf("signed_in events = %d, want 1", n)
	}
}

// TestBootstrapRegistrationWritesPasskeyRegisteredAudit: a successful
// bootstrap registration writes exactly one passkey_registered event with
// the bootstrap person.
func TestBootstrapRegistrationWritesPasskeyRegisteredAudit(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	registerSoftPasskey(t, env, h, "cred-bootstrap-audit")

	var n int
	for _, ev := range readAuditLines(t, env) {
		if ev.Event != "passkey_registered" {
			continue
		}
		n++
		if ev.ID != "cred-bootstrap-audit" {
			t.Fatalf("passkey_registered id = %q, want cred-bootstrap-audit", ev.ID)
		}
		if ev.Person == nil || *ev.Person != "gracie" {
			t.Fatalf("passkey_registered person = %v, want gracie (the bootstrap person)", ev.Person)
		}
		if ev.CredentialName == nil || *ev.CredentialName != "test-phone" {
			t.Fatalf("passkey_registered credential_name = %v, want test-phone", ev.CredentialName)
		}
	}
	if n != 1 {
		t.Fatalf("passkey_registered events = %d, want 1", n)
	}
}

// TestRegistrationTokenPrinted: the registration token is generated at
// startup and the full /setup?token= URL is available to be printed (only
// while no passkeys exist).
func TestRegistrationTokenPrinted(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	url := env.srv.SetupURL()
	if !strings.HasPrefix(url, testOrigin+"/setup?token=") {
		t.Fatalf("url = %q", url)
	}
	token := strings.TrimPrefix(url, testOrigin+"/setup?token=")
	if token != env.regToken || token == "" {
		t.Fatal("token mismatch")
	}
}

// TestBootstrapTokenRefused: the registration token is refused once any
// passkey exists.
func TestBootstrapTokenRefused(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	registerSoftPasskey(t, env, h, "cred-bs-")

	_, spkiKey, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	code, out := env.post(t, h, "POST", "/api/register", "", withAtt(map[string]any{
		"token": env.regToken,
		"name":  "late",
	}, attest(t, h, "bootstrap", env.regToken, spkiKey, "cred-late-_-")))
	if code != 403 {
		t.Fatalf("status = %d, want 403", code)
	}
	if out["error"] != "bootstrap_closed" {
		t.Fatalf("error = %v, want bootstrap_closed", out["error"])
	}
}

// TestStateSurvivesRestart: requests (with decisions and certificate data)
// are written to state_file and loaded at startup.
func TestStateSurvivesRestart(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-state_-")

	code, out := createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	grantBytes, _ := getGrant(t, env, h, id)
	assertion := buildAssertion(t, reg, "cred-state_-", grantBytes)
	if code, out := postAssertion(t, env, h, id, "/approve", assertion); code != 200 {
		t.Fatalf("approve: %d %v", code, out)
	}

	// Second request left pending.
	code, out = createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create2: %d %v", code, out)
	}
	id2, _ := out["id"].(string)

	// Restart the server from the same files.
	cfgPath := filepath.Dir(env.srv.PasskeysFile()) + "/poc.json"
	s2 := mustServer(t, cfgPath)
	h2 := s2.Routes()

	// Approved request still approved, with certificate and decision.
	req := httptest.NewRequest("GET", "/api/requests/"+id, nil)
	req.Header.Set("Authorization", "Bearer "+env.token)
	rec := httptest.NewRecorder()
	h2.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET approved after restart: %d %s", rec.Code, rec.Body.String())
	}
	var st map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &st)
	if st["state"] != "approved" {
		t.Fatalf("state = %v, want approved", st["state"])
	}
	if st["certificate"] == nil {
		t.Fatal("certificate lost on restart")
	}

	// The state file records decided_by / decided_at.
	raw, err := os.ReadFile(s2.StateFile())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "decided_by") || !strings.Contains(string(raw), "decided_at") {
		t.Fatal("state file missing decided_by/decided_at")
	}

	// The pending request is still pending (grant fetchable, state header).
	grantBytes2, stateHdr := getGrantFrom(t, h2, id2)
	if stateHdr != "pending" {
		t.Fatalf("pending request state after restart = %q", stateHdr)
	}
	if len(grantBytes2) == 0 {
		t.Fatal("pending request grant lost on restart")
	}

	// The state file is mode 0600.
	fi, err := os.Stat(s2.StateFile())
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Fatalf("state file mode = %o, want 0600", fi.Mode().Perm())
	}
}

// getGrantFrom is like getGrant but against an arbitrary handler.
func getGrantFrom(t *testing.T, h http.Handler, id string) ([]byte, string) {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/requests/"+id+"/grant", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Body.Bytes(), rec.Result().Header.Get("X-Aja-State")
}

// TestApproveRedirect: GET /approve/{id} redirects (302) to /r/{id}.
func TestApproveRedirect(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	req := httptest.NewRequest("GET", "/approve/req_abc123", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 302 {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	if rec.Header().Get("Location") != "/r/req_abc123" {
		t.Fatalf("Location = %q", rec.Header().Get("Location"))
	}
}
