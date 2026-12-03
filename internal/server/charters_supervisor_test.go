package server_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/passkey/softkey"
	"github.com/ajahq/aja/internal/server"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Tests for supervisor approvals with narrowing:
// a supervisor decides a request of one of its own workers through the
// charter path, the charter checks fail with their codes, and the approval
// counts for the charter's rules.

const assistantToken = "assistant-sw4-token"
const assistant2Token = "assistant2-sw4-token"

// supervisorPolicy is the policy of the test server. "architect" is a
// supervisor with an approver key; its workers are covered by the
// "<supervisor>/*" pattern of the approve rules.
//
//	deploy     -> architect-rules (1 approval from ops)
//	readonly   -> web2 (2 approvals from ops)
//	fullshell  -> wide-shell (1h)
const supervisorPolicy = `group "ops" {
  members = ["gracie", "alice"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "architect-rules" {
  agents = ["architect", "architect/*"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}

rule "web2" {
  agents = ["architect", "architect/*"]
  ssh {
    hosts  = ["web1"]
    logins = ["readonly"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 2
}

rule "wide-shell" {
  agents = ["architect", "architect/*"]
  ssh {
    hosts  = ["web1"]
    logins = ["fullshell"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
}
`

// supervisorPolicyDifferentRules is like supervisorPolicy but, for the
// "deploy" request, the supervisor is matched only by a different rule
// (supervisor-rules) than the one a worker's request is stored under
// (architect-rules). It is used to test exceeds_supervisor's "matched by
// different rules" case: a supervisor whose own evaluation matches different
// rules cannot approve a worker's request stored under another rule, even
// when that rule is in its charter. The workers are still covered by
// architect-rules (pattern "architect/*") so their requests stay valid.
const supervisorPolicyDifferentRules = `group "ops" {
  members = ["gracie", "alice"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "architect-rules" {
  agents = ["architect/*"]
  ssh {
    hosts  = ["web1"]
    logins = ["readonly", "deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}

rule "supervisor-rules" {
  agents = ["architect"]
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

// setupSupervisorServer builds a server with an "architect" supervisor
// (approver key), an "assistant" supervisor (no approver key; its workers are
// never covered by an architect charter) and a gracie passkey.
func setupSupervisorServer(t *testing.T) *supervisorTestEnv {
	t.Helper()
	dir := t.TempDir()

	agentPubLine, agentPriv := newAgentKey(t)
	archKeyLine, archPriv := newAgentKey(t)
	hostKeyLine := newHostKeyLine(t)

	architectToken := "architect-sw4-token"
	assistant2KeyLine, assistant2Priv := newAgentKey(t)
	_ = assistant2Priv

	cfg := map[string]any{
		"agents": map[string]any{
			"architect": map[string]any{
				"token_sha256": sha256Hex(architectToken),
				"approver_key": archKeyLine,
			},
			"assistant": map[string]any{"token_sha256": sha256Hex(assistantToken)},
			"assistant2": map[string]any{
				"token_sha256": sha256Hex(assistant2Token),
				"approver_key": assistant2KeyLine,
			},
		},
		"hosts": map[string]any{
			"web1": map[string]any{
				"address":   "192.0.2.10:22",
				"host_keys": []string{hostKeyLine},
				"logins":    []string{"deploy", "readonly", "fullshell"},
			},
		},
	}
	// No k8s_max_ttl_seconds: the server defaults it (the 0.3 view of the config).
	s, policyPath, _ := startFixtureServer(t, dir, cfg, supervisorPolicy, func(cfg map[string]any) {
		delete(cfg["policy"].(map[string]any), "k8s_max_ttl_seconds")
	})

	te := &testEnv{srv: s, token: architectToken}
	// gracie's passkey: seed it via /api/register while no passkeys exist.
	spki, priv, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	if code, out := te.post(t, s.Routes(), "POST", "/api/register", "", withAtt(map[string]any{
		"token": s.RegistrationToken(),
		"name":  "gracie-phone",
	}, attest(t, s.Routes(), "bootstrap", s.RegistrationToken(), priv, "sw4-gracie-_"))); code != 200 {
		t.Fatalf("register gracie: status %d body %v", code, out)
	}

	return &supervisorTestEnv{
		srv:        s,
		h:          s.Routes(),
		te:         te,
		token:      architectToken,
		agentPub:   agentPubLine,
		agentPriv:  agentPriv,
		archPriv:   archPriv,
		ghram:      &softPasskey{spki: spki, credID: "sw4-gracie-_", priv: priv},
		policyPath: policyPath,
	}
}

type supervisorTestEnv struct {
	srv        *server.Server
	h          http.Handler
	te         *testEnv
	token      string // architect (supervisor, approver key)
	agentPub   string
	agentPriv  ed25519.PrivateKey
	archPriv   ed25519.PrivateKey // the supervisor's approver key
	ghram      *softPasskey       // gracie's passkey (policy approver)
	policyPath string
}

// setPolicyText replaces the current policy text for the test: it rewrites
// the policy file and swaps the in-memory policy state (the worker request
// and the supervisor's own evaluation then run under the new policy; the
// charter itself is unchanged).
func (env *supervisorTestEnv) setPolicyText(t *testing.T, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(filepath.Dir(env.policyPath), "rules.aja"), []byte(server.RulesTextForTest(text)), 0600); err != nil {
		t.Fatal(err)
	}
	pc, err := config.Load(filepath.Join(filepath.Dir(env.policyPath), "poc.json"))
	if err != nil {
		t.Fatal(err)
	}
	ps, err := server.LoadPolicyForTest(pc)
	if err != nil {
		t.Fatal(err)
	}
	env.srv.SetPolicyStateForTest(ps)
}

// post posts a JSON body with a bearer token.
func (env *supervisorTestEnv) post(t *testing.T, method, path, token string, body any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(method, path, strings.NewReader(string(raw)))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec.Code, out
}

// createActiveCharter creates a charter as the supervisor and approves it
// with gracie's passkey. minutes>0 sets expires_at = now + minutes (0 =
// default: hours).
func (env *supervisorTestEnv) createActiveCharter(t *testing.T, rules []string, maxWorkers, hours, minutes int, supToken string) string {
	t.Helper()
	body := map[string]any{
		"rules":       rules,
		"max_workers": maxWorkers,
		"reason":      "sw4 charter",
	}
	if minutes > 0 {
		body["expires_at"] = env.srv.Now().Add(time.Duration(minutes) * time.Minute).Unix()
	} else {
		body["hours"] = hours
	}
	code, out := env.post(t, "POST", "/api/charters", supToken, body)
	if code != 201 {
		t.Fatalf("create charter: status %d body %v", code, out)
	}
	id := out["id"].(string)
	charterBytes := getCharterDocument(t, env.te, env.h, id)
	sessionCookie := signinSoftPasskey(t, env.te, env.h, env.ghram)
	approveCharter(t, env.te, env.h, id, charterBytes, env.ghram, sessionCookie)
	return id
}

// createWorker creates a worker on the given charter and returns the token.
func (env *supervisorTestEnv) createWorker(t *testing.T, charterID, name, supToken string) string {
	t.Helper()
	code, out := env.post(t, "POST", "/api/charters/"+charterID+"/workers", supToken, map[string]any{
		"name": name,
	})
	if code != 201 {
		t.Fatalf("create worker: status %d body %v", code, out)
	}
	tok, _ := out["token"].(string)
	if tok == "" {
		t.Fatalf("no token in response")
	}
	return tok
}

// sshRequest posts an SSH request with the given agent token and login.
func (env *supervisorTestEnv) sshRequest(t *testing.T, token, login string, ttl int) (string, []byte) {
	t.Helper()
	code, out := env.post(t, "POST", "/api/requests", token, map[string]any{
		"host":        "web1",
		"login":       login,
		"public_key":  env.agentPub,
		"ttl_seconds": ttl,
		"reason":      "sw4 test",
	})
	if code != 201 {
		t.Fatalf("ssh request: status %d body %v", code, out)
	}
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatal("no request id")
	}
	grantBytes, _ := getGrant(t, env.te, env.h, id)
	return id, grantBytes
}

// signSup signs the agent-decision message with the supervisor's approver
// key.
func (env *supervisorTestEnv) signSup(t *testing.T, decision string, digest []byte) string {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(env.archPriv)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signer.Sign(rand.Reader, agentDecisionMessage(decision, digest))
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(ssh.Marshal(sig))
}

// decide posts an agent decision as the supervisor.
func (env *supervisorTestEnv) decide(t *testing.T, id, decision, sig string) (int, map[string]any) {
	t.Helper()
	return env.post(t, "POST", "/api/requests/"+id+"/agent-decision", env.token, map[string]any{
		"decision":  decision,
		"signature": sig,
	})
}

// auditEvents returns the decoded audit events of the audit file.
func (env *supervisorTestEnv) auditEvents(t *testing.T) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(env.srv.AuditFile())
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var ev map[string]any
		if err := json.Unmarshal(line, &ev); err != nil {
			t.Fatalf("audit line not JSON: %v: %s", err, line)
		}
		out = append(out, ev)
	}
	return out
}

// TestSupervisorCharterApprovalIssued: the supervisor approves its worker's
// request inside the charter → issued, person "agent:architect", and the
// approved event carries the charter.
func TestSupervisorCharterApprovalIssued(t *testing.T) {
	env := setupSupervisorServer(t)
	charterID := env.createActiveCharter(t, []string{"architect-rules"}, 5, 2, 0, env.token)
	tok := env.createWorker(t, charterID, "w1", env.token)

	id, grantBytes := env.sshRequest(t, tok, "deploy", 600)
	digest := sha256.Sum256(grantBytes)
	sig := env.signSup(t, "approve", digest[:])
	code, out := env.decide(t, id, "approve", sig)
	if code != 200 {
		t.Fatalf("approve: status %d body %v", code, out)
	}
	if out["state"] != "approved" {
		t.Fatalf("state = %v, want approved", out["state"])
	}

	var approved map[string]any
	for _, ev := range env.auditEvents(t) {
		if ev["event"] == "approved" {
			approved = ev
		}
	}
	if approved == nil {
		t.Fatalf("no approved audit event: %v", env.auditEvents(t))
	}
	if approved["person"] != "agent:architect" {
		t.Fatalf("approved person = %v, want agent:architect", approved["person"])
	}
	if approved["via_charter"] != charterID {
		t.Fatalf("approved via_charter = %v, want %s", approved["via_charter"], charterID)
	}
}

// TestSupervisorCharterErrorCodes: each charter-path failure fails with its
// code, as does another supervisor's worker (not_an_approver) and a bad
// signature.
func TestSupervisorCharterErrorCodes(t *testing.T) {
	env := setupSupervisorServer(t)
	charterID := env.createActiveCharter(t, []string{"architect-rules"}, 5, 2, 0, env.token)

	t.Run("no_charter_revoked", func(t *testing.T) {
		// A charter revoked between the request being pending and the
		// decision → the decision fails with no_charter. The revocation
		// endpoint cancels the worker's pending request; to
		// cover the case where the request is still pending when the
		// decision arrives (the request was submitted just before the
		// charter ended), the test ends the charter with the same state
		// change (revoked) but leaves the pending request in place, then
		// checks the decision through the HTTP endpoint.
		revokedCharterID := env.createActiveCharter(t, []string{"architect-rules"}, 5, 2, 0, env.token)
		tok := env.createWorker(t, revokedCharterID, "w1", env.token)
		id, grantBytes := env.sshRequest(t, tok, "deploy", 600)

		// The charter is revoked between the request being pending and the
		// decision; the request itself is still pending.
		env.srv.CharterStateForTest(revokedCharterID, "revoked")
		rec := env.srv.RequestForTest(id)
		if rec == nil || rec.StateForTest() != "pending" {
			t.Fatalf("request %s missing or not pending before decision", id)
		}

		digest := sha256.Sum256(grantBytes)
		sig := env.signSup(t, "approve", digest[:])
		code, out := env.decide(t, id, "approve", sig)
		if code != 403 || out["error"] != "no_charter" {
			t.Fatalf("%d %v, want 403 no_charter", code, out)
		}
	})

	t.Run("outside_charter_rule", func(t *testing.T) {
		tok := env.createWorker(t, charterID, "w3", env.token)
		// The request's rule (wide-shell) is not in the charter.
		id, grantBytes := env.sshRequest(t, tok, "fullshell", 3600)
		digest := sha256.Sum256(grantBytes)
		sig := env.signSup(t, "approve", digest[:])
		code, out := env.decide(t, id, "approve", sig)
		if code != 403 || out["error"] != "outside_charter" {
			t.Fatalf("%d %v, want 403 outside_charter", code, out)
		}
	})

	t.Run("outside_charter_ttl", func(t *testing.T) {
		// A 1-hour charter. Advance the clock by 30 minutes after creating
		// the charter, so the charter has only 30 minutes left. A request
		// with a 1-hour TTL ends 30 minutes past the charter expiry →
		// outside_charter.
		savedNow := env.srv.Now()
		env.srv.SetNow(func() time.Time { return savedNow })
		ttlCharterID := env.createActiveCharter(t, []string{"architect-rules"}, 5, 1, 0, env.token)
		// Advance the clock by 30 minutes.
		env.srv.SetNow(func() time.Time { return savedNow.Add(30 * time.Minute) })
		tok := env.createWorker(t, ttlCharterID, "w4", env.token)
		id, grantBytes := env.sshRequest(t, tok, "deploy", 3600)
		digest := sha256.Sum256(grantBytes)
		sig := env.signSup(t, "approve", digest[:])
		code, out := env.decide(t, id, "approve", sig)
		env.srv.SetNow(func() time.Time { return time.Now() })
		if code != 403 || out["error"] != "outside_charter" {
			t.Fatalf("%d %v, want 403 outside_charter", code, out)
		}
	})

	t.Run("exceeds_supervisor_denied", func(t *testing.T) {
		// Deny the supervisor for deploy: the request is denied for the
		// supervisor, so the narrowing check fails even though the rule is
		// in the charter. Use a fresh charter (policy change revokes the
		// existing one).
		env.setPolicyText(t, supervisorPolicy+`
rule "deny-architect-deploy" {
  agents = ["architect"]
  decision = "deny"
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
}
`)
		freshID := env.createActiveCharter(t, []string{"architect-rules"}, 5, 1, 0, env.token)
		tok := env.createWorker(t, freshID, "w5", env.token)
		id, grantBytes := env.sshRequest(t, tok, "deploy", 600)
		digest := sha256.Sum256(grantBytes)
		sig := env.signSup(t, "approve", digest[:])
		code, out := env.decide(t, id, "approve", sig)
		if code != 403 || out["error"] != "exceeds_supervisor" {
			t.Fatalf("%d %v, want 403 exceeds_supervisor", code, out)
		}
	})

	t.Run("exceeds_supervisor_different_rules", func(t *testing.T) {
		// The same request evaluated for the supervisor is matched by a
		// different rule (supervisor-rules) than the one the worker's request
		// was stored under (architect-rules, in the charter): the narrowing
		// check fails with exceeds_supervisor. The policy is changed while no
		// request of the worker is pending (so no request is cancelled); the
		// worker's request is created under the original policy, then the
		// in-memory policy is swapped to the different-rules policy, where
		// the supervisor's evaluation matches a rule the request was not
		// stored under.
		freshID := env.createActiveCharter(t, []string{"architect-rules"}, 5, 1, 0, env.token)
		tok := env.createWorker(t, freshID, "w6", env.token)
		id, grantBytes := env.sshRequest(t, tok, "deploy", 600)
		savedPS := env.srv.PolicyStateForTest()
		defer env.srv.SetPolicyStateForTest(savedPS)
		env.setPolicyText(t, supervisorPolicyDifferentRules)
		digest := sha256.Sum256(grantBytes)
		sig := env.signSup(t, "approve", digest[:])
		code, out := env.decide(t, id, "approve", sig)
		if code != 403 || out["error"] != "exceeds_supervisor" {
			t.Fatalf("%d %v, want 403 exceeds_supervisor", code, out)
		}
	})

	t.Run("other_supervisors_worker", func(t *testing.T) {
		// A worker of another supervisor (assistant2) is not covered by any
		// architect charter; the existing checks apply and fail. The
		// supervisor is not in the approver team, so the team path fails as
		// not_an_approver.
		// assistant2 needs a rule it is in to create a charter.
		env.setPolicyText(t, supervisorPolicy+`
rule "assistant2-rules" {
  agents = ["assistant2", "assistant2/*"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`)
		// Create a charter as assistant2.
		code, out := env.post(t, "POST", "/api/charters", assistant2Token, map[string]any{
			"rules":       []string{"assistant2-rules"},
			"max_workers": 5,
			"hours":       1,
			"reason":      "assistant2 charter",
		})
		if code != 201 {
			t.Fatalf("create charter: status %d body %v", code, out)
		}
		otherCharterID := out["id"].(string)
		// Get the charter document as assistant2.
		req := httptest.NewRequest("GET", "/api/charters/"+otherCharterID+"/document", nil)
		req.Header.Set("Authorization", "Bearer "+assistant2Token)
		rec := httptest.NewRecorder()
		env.h.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("get document: status %d body %s", rec.Code, rec.Body.String())
		}
		charterBytes := rec.Body.Bytes()
		sessionCookie := signinSoftPasskey(t, env.te, env.h, env.ghram)
		approveCharter(t, env.te, env.h, otherCharterID, charterBytes, env.ghram, sessionCookie)

		otherTok := env.createWorker(t, otherCharterID, "w1", assistant2Token)
		id, grantBytes := env.sshRequest(t, otherTok, "deploy", 600)
		digest := sha256.Sum256(grantBytes)
		sig := env.signSup(t, "approve", digest[:])
		code, out = env.decide(t, id, "approve", sig)
		if code != 403 || out["error"] != "not_an_approver" {
			t.Fatalf("%d %v, want 403 not_an_approver", code, out)
		}
	})

	t.Run("bad_signature", func(t *testing.T) {
		// Use a fresh charter (previous subtests changed the policy, which
		// revokes the existing one).
		env.setPolicyText(t, supervisorPolicy)
		freshID := env.createActiveCharter(t, []string{"architect-rules"}, 5, 2, 0, env.token)
		tok := env.createWorker(t, freshID, "w7", env.token)
		id, grantBytes := env.sshRequest(t, tok, "deploy", 600)
		// Sign with the worker's key (not the supervisor's approver key):
		// a well-formed signature that does not verify → bad_signature.
		digest := sha256.Sum256(grantBytes)
		signer, err := ssh.NewSignerFromKey(env.agentPriv)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := signer.Sign(rand.Reader, agentDecisionMessage("approve", digest[:]))
		if err != nil {
			t.Fatal(err)
		}
		sigB64 := base64.StdEncoding.EncodeToString(ssh.Marshal(sig))
		code, out := env.decide(t, id, "approve", sigB64)
		if code != 403 || out["error"] != "bad_signature" {
			t.Fatalf("%d %v, want 403 bad_signature", code, out)
		}
	})
}

// TestSupervisorTwoApprovals: a rule needing 2 approvals — the supervisor's
// charter approval counts once, and a person's passkey completes it.
func TestSupervisorTwoApprovals(t *testing.T) {
	env := setupSupervisorServer(t)
	charterID := env.createActiveCharter(t, []string{"architect-rules", "web2"}, 5, 2, 0, env.token)
	tok := env.createWorker(t, charterID, "w1", env.token)

	id, grantBytes := env.sshRequest(t, tok, "readonly", 600)
	digest := sha256.Sum256(grantBytes)
	sig := env.signSup(t, "approve", digest[:])
	code, out := env.decide(t, id, "approve", sig)
	if code != 200 {
		t.Fatalf("supervisor approve: status %d body %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("state = %v, want pending (rule web2 needs 2)", out["state"])
	}

	// The approval_recorded event carries the charter.
	var recorded map[string]any
	for _, ev := range env.auditEvents(t) {
		if ev["event"] == "approval_recorded" && ev["id"] == id {
			recorded = ev
		}
	}
	if recorded == nil {
		t.Fatalf("no approval_recorded audit event for %s: %v", id, env.auditEvents(t))
	}
	if recorded["person"] != "agent:architect" {
		t.Fatalf("approval_recorded person = %v, want agent:architect", recorded["person"])
	}
	if recorded["via_charter"] != charterID {
		t.Fatalf("approval_recorded via_charter = %v, want %s", recorded["via_charter"], charterID)
	}

	// A person's passkey approval then issues the request.
	assertion := buildAssertion(t, env.ghram, "sw4-gracie-_", grantBytes)
	code, out = postAssertion(t, env.te, env.h, id, "/approve", assertion)
	if code != 200 {
		t.Fatalf("person approve: status %d body %v", code, out)
	}
	if out["state"] != "approved" {
		t.Fatalf("state = %v, want approved", out["state"])
	}

	var approved map[string]any
	for _, ev := range env.auditEvents(t) {
		if ev["event"] == "approved" && ev["id"] == id {
			approved = ev
		}
	}
	if approved == nil {
		t.Fatalf("no approved audit event for %s", id)
	}
	if approved["person"] != "gracie" {
		t.Fatalf("approved person = %v, want gracie (completing person)", approved["person"])
	}
}

// TestSupervisorDeadCharterApprovalDoesNotCount: once the charter expires
// (or is revoked), the supervisor's stored via_charter approval no longer
// counts toward the rule, so a person's passkey alone cannot complete a rule
// that needs 2 approvals; the request stays pending with have == 1.
func TestSupervisorDeadCharterApprovalDoesNotCount(t *testing.T) {
	t.Run("expired", func(t *testing.T) {
		env := setupSupervisorServer(t)
		// A 2-hour charter. The supervisor approves through the charter
		// (1/2 of web2), then the clock advances past the charter's
		// ExpiresAt WITHOUT running the sweep, so the charter record is
		// still state=active but expired.
		charterID := env.createActiveCharter(t, []string{"architect-rules", "web2"}, 5, 2, 0, env.token)
		tok := env.createWorker(t, charterID, "w1", env.token)
		// The grant's approval window (created + approval_window) must
		// outlive the charter expiry that the clock is advanced past, so
		// create the request with a 3-hour window and restore the normal
		// window before the person's decision.
		origWindow := env.srv.ApprovalWindowSecondsForTest()
		t.Cleanup(func() { env.srv.SetApprovalWindowSecondsForTest(origWindow) })
		env.srv.SetApprovalWindowSecondsForTest(3 * 3600)
		id, grantBytes := env.sshRequest(t, tok, "readonly", 3600)
		digest := sha256.Sum256(grantBytes)
		sig := env.signSup(t, "approve", digest[:])
		code, out := env.decide(t, id, "approve", sig)
		if code != 200 {
			t.Fatalf("supervisor approve: status %d body %v", code, out)
		}
		if out["state"] != "pending" {
			t.Fatalf("state = %v, want pending (rule web2 needs 2)", out["state"])
		}
		chExpiresAt := env.srv.CharterExpiresAtForTest(charterID)
		env.srv.SetApprovalWindowSecondsForTest(origWindow)
		t.Cleanup(func() { env.srv.SetNow(func() time.Time { return time.Now() }) })
		// Advance the clock past the charter's ExpiresAt; the sweep is not
		// run, so the charter stays state=active in memory.
		env.srv.SetNow(func() time.Time { return time.Unix(chExpiresAt+60, 0) })

		// The person's passkey approval must NOT complete the rule: the
		// worker's charter is dead, so the request is cancelled instead of
		// approved.
		assertion := buildAssertion(t, env.ghram, "sw4-gracie-_", grantBytes)
		code, out = postAssertion(t, env.te, env.h, id, "/approve", assertion)
		if code != 409 || out["error"] != "not_pending" {
			t.Fatalf("person approve: status %d body %v, want 409 not_pending", code, out)
		}
		if st, reason := env.srv.RequestForTest(id).K8sStateForTest(); st != "cancelled" || reason != "charter_ended" {
			t.Fatalf("request = %s/%s, want cancelled/charter_ended", st, reason)
		}
	})

	t.Run("revoked", func(t *testing.T) {
		env := setupSupervisorServer(t)
		charterID := env.createActiveCharter(t, []string{"architect-rules", "web2"}, 5, 2, 0, env.token)
		tok := env.createWorker(t, charterID, "w1", env.token)
		id, grantBytes := env.sshRequest(t, tok, "readonly", 600)
		digest := sha256.Sum256(grantBytes)
		sig := env.signSup(t, "approve", digest[:])
		code, out := env.decide(t, id, "approve", sig)
		if code != 200 {
			t.Fatalf("supervisor approve: status %d body %v", code, out)
		}
		if out["state"] != "pending" {
			t.Fatalf("state = %v, want pending (rule web2 needs 2)", out["state"])
		}
		// The charter is revoked directly (no sweep, no clock change).
		env.srv.CharterStateForTest(charterID, "revoked")
		assertion := buildAssertion(t, env.ghram, "sw4-gracie-_", grantBytes)
		code, out = postAssertion(t, env.te, env.h, id, "/approve", assertion)
		if code != 409 || out["error"] != "not_pending" {
			t.Fatalf("person approve: status %d body %v, want 409 not_pending", code, out)
		}
		if st, reason := env.srv.RequestForTest(id).K8sStateForTest(); st != "cancelled" || reason != "charter_ended" {
			t.Fatalf("request = %s/%s, want cancelled/charter_ended", st, reason)
		}
	})
}

// TestWorkerCannotApproveSibling: a worker cannot approve its sibling's
// request (not_an_approver).
func TestWorkerCannotApproveSibling(t *testing.T) {
	env := setupSupervisorServer(t)
	charterID := env.createActiveCharter(t, []string{"architect-rules"}, 5, 2, 0, env.token)
	tok1 := env.createWorker(t, charterID, "w1", env.token)
	tok2 := env.createWorker(t, charterID, "w2", env.token)

	id, _ := env.sshRequest(t, tok1, "deploy", 600)

	// A worker has no approver key and cannot decide anything.
	code, out := env.post(t, "POST", "/api/requests/"+id+"/agent-decision", tok2, map[string]any{
		"decision":  "approve",
		"signature": "aGVsbG8=",
	})
	if code != 403 || out["error"] != "not_an_approver" {
		t.Fatalf("%d %v, want 403 not_an_approver", code, out)
	}
}

// TestSupervisorPendingList: the supervisor's pending list shows its worker's
// request with the charter field, omits requests that fail the charter
// checks, and a worker never sees its own (or its sibling's) requests.
func TestSupervisorPendingList(t *testing.T) {
	env := setupSupervisorServer(t)
	charterID := env.createActiveCharter(t, []string{"architect-rules"}, 5, 2, 0, env.token)
	tokOK := env.createWorker(t, charterID, "w1", env.token)
	tokBad := env.createWorker(t, charterID, "w2", env.token)

	okID, _ := env.sshRequest(t, tokOK, "deploy", 600)
	// Rule not in the charter: hidden from the supervisor's list.
	badID, _ := env.sshRequest(t, tokBad, "fullshell", 3600)

	code, out := env.post(t, "GET", "/api/agent/pending", env.token, nil)
	if code != 200 {
		t.Fatalf("pending: status %d body %v", code, out)
	}
	// The response is a JSON array, not an object. Use a raw GET.
	req := httptest.NewRequest("GET", "/api/agent/pending", nil)
	req.Header.Set("Authorization", "Bearer "+env.token)
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("pending: status %d body %s", rec.Code, rec.Body.String())
	}
	var items []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &items); err != nil {
		t.Fatal(err)
	}
	byID := map[string]map[string]any{}
	for _, it := range items {
		byID[it["id"].(string)] = it
	}
	if _, ok := byID[okID]; !ok {
		t.Fatalf("pending list misses the in-charter worker request %s: %v", okID, items)
	}
	if _, ok := byID[badID]; ok {
		t.Fatalf("pending list contains the out-of-charter request %s: %v", badID, items)
	}
	if byID[okID]["charter"] != charterID {
		t.Fatalf("charter = %v, want %s", byID[okID]["charter"], charterID)
	}

	// A worker never sees its own (or its sibling's) requests.
	code, out = env.post(t, "GET", "/api/agent/pending", tokOK, nil)
	if code != 403 || out["error"] != "not_an_approver" {
		t.Fatalf("worker pending: %d %v, want 403 not_an_approver", code, out)
	}
}
