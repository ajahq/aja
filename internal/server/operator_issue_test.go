package server_test

// Operator integration, part 2: issue through the operator.
// The AccessGrant create body, the status polling (Issued/Rejected/timeout),
// the sealed-token response, the 409-as-success rule, the delete at expiry,
// and the unchanged direct mode.

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

const opSealedToken = "c2VhbGVkLXRva2VuLXBheWxvYWQ=" // "sealed-token-payload"

// opStatusJSON builds the AccessGrant status JSON exactly in the operator's
// shape (the raw JSON the operator writes, not a marshal of aja's own
// struct) so the test cannot agree with itself.
func opStatusJSON(phase string, expiresAt int64, sealedToken string) string {
	var b strings.Builder
	b.WriteString(`{"phase":"` + phase + `"`)
	if phase == "Issued" {
		b.WriteString(`,"grantDigest":"ab..","namespace":"aja-lab","serviceAccount":"aja-identities/aja-x","issuedAt":1700000000`)
		if expiresAt != 0 {
			b.WriteString(`,"expiresAt":` + strconv.FormatInt(expiresAt, 10))
		}
		if sealedToken != "" {
			b.WriteString(`,"sealedToken":"` + sealedToken + `"`)
		}
	}
	if phase == "Rejected" {
		b.WriteString(`,"reason":"out_of_budget"`)
	}
	b.WriteString(`}`)
	return b.String()
}

// opApprovalAssertion is the assertion the single approver used (the body the
// test posts to /approve); it must appear verbatim in spec.approvals of the
// AccessGrant create body.
type opApprovalAssertion struct {
	credentialID      string
	clientDataJSON    string
	authenticatorData string
	signature         string
}

// approveOperator creates an operator-mode request, approves it with the
// stored soft passkey (over the grant digest), and returns the request id and
// the assertion that was posted.
func approveOperator(t *testing.T, env *k8sTestEnv) (string, opApprovalAssertion) {
	t.Helper()
	code, out := env.k8sRequest(t, opBody(nil), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	code, out = env.approveK8s(t, id)
	if code != http.StatusOK {
		t.Fatalf("approve: %d %v", code, out)
	}
	// Reconstruct the posted assertion from the state file (the exact bytes
	// the server stored, which is what spec.approvals must carry).
	aps := opStateFileAssertions(t, env.srv.StateFile(), id)
	if len(aps) != 1 {
		t.Fatalf("state file assertions = %d, want 1", len(aps))
	}
	return id, opApprovalAssertion{
		credentialID:      aps[0]["credential_id"].(string),
		clientDataJSON:    aps[0]["client_data_json"].(string),
		authenticatorData: aps[0]["authenticator_data"].(string),
		signature:         aps[0]["signature"].(string),
	}
}

// TestOperatorCreateBody: on approval the server
// POSTs the AccessGrant with exactly apiVersion, kind, metadata.name (the
// grant id with _ replaced by -), spec.grant (base64 of the stored grant
// bytes) and spec.approvals (the stored assertions). No ServiceAccount, Role,
// RoleBinding or TokenRequest is created.
func TestOperatorCreateBody(t *testing.T) {
	t.Parallel()
	env := setupOperatorK8sServer(t, "")
	id, ap := approveOperator(t, env)

	// The direct issue sequence never ran.
	for _, c := range env.fake.callList() {
		if strings.Contains(c, "serviceaccounts") || strings.Contains(c, "/roles") || strings.Contains(c, "/rolebindings") || strings.Contains(c, "/token") {
			t.Fatalf("direct issue sequence ran in operator mode: %s", c)
		}
	}

	body := env.fake.bodyAt("/apis/aja.dev/v1alpha1/accessgrants/")
	if body == nil {
		t.Fatalf("no AccessGrant create call; calls: %v", env.fake.callList())
	}
	if body["apiVersion"] != "aja.dev/v1alpha1" {
		t.Fatalf("apiVersion = %v, want aja.dev/v1alpha1", body["apiVersion"])
	}
	if body["kind"] != "AccessGrant" {
		t.Fatalf("kind = %v, want AccessGrant", body["kind"])
	}
	meta, _ := body["metadata"].(map[string]any)
	if meta == nil {
		t.Fatalf("no metadata: %v", body)
	}
	wantName := strings.ReplaceAll(id, "_", "-")
	if meta["name"] != wantName {
		t.Fatalf("metadata.name = %v, want %s", meta["name"], wantName)
	}
	spec, _ := body["spec"].(map[string]any)
	if spec == nil {
		t.Fatalf("no spec: %v", body)
	}
	grantBytes := k8sGrantBytes(t, env, env.h, id)
	wantGrant := base64.StdEncoding.EncodeToString(grantBytes)
	if spec["grant"] != wantGrant {
		t.Fatalf("spec.grant = %v, want base64 of the stored v4 grant bytes", spec["grant"])
	}
	raw, err := base64.StdEncoding.DecodeString(spec["grant"].(string))
	if err != nil || string(raw) != string(grantBytes) {
		t.Fatalf("spec.grant does not decode to the stored grant bytes")
	}
	if strings.Contains(string(grantBytes), "aja/k8s-grant/4") == false {
		t.Fatalf("stored grant is not v4: %s", grantBytes)
	}
	approvals, _ := spec["approvals"].([]any)
	if len(approvals) != 1 {
		t.Fatalf("spec.approvals = %v, want the one stored assertion", approvals)
	}
	a0, _ := approvals[0].(map[string]any)
	if a0["credential_id"] != ap.credentialID || a0["client_data_json"] != ap.clientDataJSON ||
		a0["authenticator_data"] != ap.authenticatorData || a0["signature"] != ap.signature {
		t.Fatalf("spec.approvals[0] = %v, want the stored assertion", a0)
	}

	// The request is approved (issuing) while the operator has not
	// responded. Before the operator stores the sealed token the
	// agent sees "issuing", not "approved" (the stored state stays approved).
	_, status := env.getK8sStatus(t, id, env.token)
	if status["state"] != "issuing" {
		t.Fatalf("state = %v, want issuing", status["state"])
	}
	if _, ok := status["token"]; ok {
		t.Fatalf("plaintext token present on an operator request: %v", status)
	}
	if _, ok := status["sealed_token"]; ok {
		t.Fatalf("sealed_token present before the operator issued: %v", status)
	}
}

// TestOperatorTerminalStatusFailsTheRequest: an operator that reports
// Rejected (with a reason, including the v3-only stub refusing a v4 grant),
// Expired before it ever issued, or nothing at all for two minutes, fails
// the request with a matching error that is also audited, never a hang.
func TestOperatorTerminalStatusFailsTheRequest(t *testing.T) {
	cases := []struct {
		name    string
		agRaw   string
		advance time.Duration
		want    string
	}{
		{"rejected", `{"apiVersion":"aja.dev/v1alpha1","kind":"AccessGrant","status":` + opStatusJSON("Rejected", 0, "") + `}`, 0, "operator_rejected:out_of_budget"},
		// The reason is written by whoever can write the AccessGrant status:
		// anything but a short snake_case code becomes invalid_reason.
		{"reason with a terminal escape", `{"apiVersion":"aja.dev/v1alpha1","kind":"AccessGrant","status":{"phase":"Rejected","reason":"bad\u001b[2Jgrant"}}`, 0, "operator_rejected:invalid_reason"},
		{"reason with spaces", `{"apiVersion":"aja.dev/v1alpha1","kind":"AccessGrant","status":{"phase":"Rejected","reason":"Upgrade now"}}`, 0, "operator_rejected:invalid_reason"},
		{"reason too long", `{"apiVersion":"aja.dev/v1alpha1","kind":"AccessGrant","status":{"phase":"Rejected","reason":"` + strings.Repeat("a", 65) + `"}}`, 0, "operator_rejected:invalid_reason"},
		{"empty reason", `{"apiVersion":"aja.dev/v1alpha1","kind":"AccessGrant","status":{"phase":"Rejected"}}`, 0, "operator_rejected:invalid_reason"},
		{"expired before issued", `{"apiVersion":"aja.dev/v1alpha1","kind":"AccessGrant","status":{"phase":"Expired"}}`, 0, "operator_expired"},
		// No agResp would make the fake return 404 (the AccessGrant is gone),
		// which also fails the request; an empty object exercises the timeout.
		{"no status after 2 minutes", `{"apiVersion":"aja.dev/v1alpha1","kind":"AccessGrant"}`, 2*time.Minute + time.Second, "operator_timeout"},
		{"v3-only operator refuses v4", `{"apiVersion":"aja.dev/v1alpha1","kind":"AccessGrant","status":{"phase":"Rejected","reason":"bad_grant"}}`, 0, "operator_rejected:bad_grant"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := setupOperatorK8sServer(t, "")
			id, _ := approveOperator(t, env)
			env.fake.mu.Lock()
			env.fake.agRaw = tc.agRaw
			env.fake.mu.Unlock()
			if tc.advance > 0 {
				base := time.Now()
				env.srv.SetNow(func() time.Time { return base.Add(tc.advance) })
			}
			env.srv.SetK8sCleanupInterval(10 * time.Millisecond)
			env.srv.StartK8sCleanup()
			defer env.srv.Stop()
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				_, status := env.getK8sStatus(t, id, env.token)
				if status["state"] == "failed" {
					if status["error"] != tc.want {
						t.Fatalf("error = %v, want %s", status["error"], tc.want)
					}
					if raw := auditRaw(t, env); !strings.Contains(raw, tc.want) {
						t.Fatalf("%s missing from audit", tc.want)
					}
					return
				}
				time.Sleep(20 * time.Millisecond)
			}
			t.Fatal("request never became failed")
		})
	}
}

// TestOperatorCreate409IsSuccess: a 409 (already
// exists) on the AccessGrant create counts as success — the request is
// approved (issuing), not failed.
func TestOperatorCreate409IsSuccess(t *testing.T) {
	t.Parallel()
	env := setupOperatorK8sServer(t, "")
	code, out := env.k8sRequest(t, opBody(nil), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	env.fake.mu.Lock()
	env.fake.agFail = http.StatusConflict
	env.fake.mu.Unlock()
	if code, out := env.approveK8s(t, id); code != http.StatusOK {
		t.Fatalf("approve: %d %v", code, out)
	}
	_, status := env.getK8sStatus(t, id, env.token)
	if status["state"] != "issuing" {
		t.Fatalf("state = %v, want issuing (a 409 counts as success); the stored state stays approved", status["state"])
	}
	if rec := env.srv.RequestForTest(id); rec == nil || rec.StateForTest() != "approved" {
		t.Fatalf("stored state = %v, want approved (a 409 counts as success)", rec)
	}
	if _, ok := status["error"]; ok {
		t.Fatalf("error present after a 409 create: %v", status)
	}
}

// TestOperatorCreateFailure: any other create
// failure (e.g. 500) fails the request with k8s_error, audited, and nothing
// is retried (only one POST to the accessgrants path).
func TestOperatorCreateFailure(t *testing.T) {
	t.Parallel()
	env := setupOperatorK8sServer(t, "")
	code, out := env.k8sRequest(t, opBody(nil), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	env.fake.mu.Lock()
	env.fake.agFail = http.StatusInternalServerError
	env.fake.mu.Unlock()
	if code, out := env.approveK8s(t, id); code != http.StatusOK {
		t.Fatalf("approve: %d %v", code, out)
	}
	_, status := env.getK8sStatus(t, id, env.token)
	if status["state"] != "failed" {
		t.Fatalf("state = %v, want failed", status["state"])
	}
	if status["error"] != "k8s_error" {
		t.Fatalf("error = %v, want k8s_error", status["error"])
	}
	if raw := auditRaw(t, env); !strings.Contains(raw, "issue_failed") {
		t.Fatal("issue_failed missing from audit")
	}
	// Nothing is retried: exactly one POST to the accessgrants path.
	posts := 0
	for _, c := range env.fake.callList() {
		if strings.HasPrefix(c, "POST /apis/aja.dev/v1alpha1/accessgrants/") {
			posts++
		}
	}
	if posts != 1 {
		t.Fatalf("accessgrant POSTs = %d, want exactly 1 (no retry)", posts)
	}
}

// TestOperatorDeleteAtExpiry: when an operator-
// mode request expires, aja deletes its AccessGrant (nothing else) so the
// cluster garbage-collects the rest.
func TestOperatorDeleteAtExpiry(t *testing.T) {
	env := setupOperatorK8sServer(t, "")
	id, _ := approveOperator(t, env)
	base := time.Now()
	env.fake.mu.Lock()
	env.fake.agRaw = `{"apiVersion":"aja.dev/v1alpha1","kind":"AccessGrant","status":` + opStatusJSON("Issued", base.Add(1800*time.Second).Unix(), opSealedToken) + `}`
	env.fake.mu.Unlock()
	env.srv.SetK8sCleanupInterval(10 * time.Millisecond)
	env.srv.StartK8sCleanup()
	// Wait for issued.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_, status := env.getK8sStatus(t, id, env.token)
		if status["sealed_token"] != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, status := env.getK8sStatus(t, id, env.token); status["sealed_token"] == nil {
		t.Fatal("not issued before expiry test")
	}
	// Expire it and hold the clock there so the sweep never re-times-out.
	env.srv.SetNow(func() time.Time { return base.Add(1801 * time.Second) })
	deleted := false
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, c := range env.fake.callList() {
			if c == "DELETE /apis/aja.dev/v1alpha1/accessgrants/"+strings.ReplaceAll(id, "_", "-") {
				deleted = true
			}
		}
		// The delete call is seen before the server writes the "cleaned"
		// audit entry, so wait for the audit as well.
		if deleted && strings.Contains(auditRaw(t, env), "cleaned") {
			env.srv.Stop()
			// No other object was touched.
			for _, c := range env.fake.callList() {
				if strings.Contains(c, "serviceaccounts") || strings.Contains(c, "/roles") || strings.Contains(c, "/rolebindings") {
					t.Fatalf("direct objects touched in operator cleanup: %s", c)
				}
			}
			// The sealed token is dropped once cleaned.
			_, status := env.getK8sStatus(t, id, env.token)
			if _, ok := status["sealed_token"]; ok {
				t.Fatalf("sealed_token present after cleanup: %v", status)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	env.srv.Stop()
	if !deleted {
		t.Fatal("AccessGrant not deleted at expiry")
	}
	t.Fatal("cleaned missing from audit")
}

// TestOperatorSealedTokenResponse fields: the agent gets sealed_token
// (base64) instead of token, with the kubeconfig fields (server, CA,
// namespace) it already uses and valid_before.
func TestOperatorSealedTokenResponse(t *testing.T) {
	env := setupOperatorK8sServer(t, "")
	id, _ := approveOperator(t, env)
	base := time.Now()
	env.fake.mu.Lock()
	env.fake.agRaw = `{"apiVersion":"aja.dev/v1alpha1","kind":"AccessGrant","status":` + opStatusJSON("Issued", base.Add(1800*time.Second).Unix(), opSealedToken) + `}`
	env.fake.mu.Unlock()
	env.srv.SetK8sCleanupInterval(10 * time.Millisecond)
	env.srv.StartK8sCleanup()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_, status := env.getK8sStatus(t, id, env.token)
		if status["sealed_token"] != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	env.srv.Stop()
	_, status := env.getK8sStatus(t, id, env.token)
	if status["state"] != "approved" {
		t.Fatalf("state = %v, want approved", status["state"])
	}
	if status["sealed_token"] != opSealedToken {
		t.Fatalf("sealed_token = %v, want %s", status["sealed_token"], opSealedToken)
	}
	if _, ok := status["token"]; ok {
		t.Fatalf("token present: %v", status)
	}
	if status["cluster"] != k8sCluster {
		t.Fatalf("cluster = %v", status["cluster"])
	}
	if status["api_server"] != env.apiServer {
		t.Fatalf("api_server = %v, want %s", status["api_server"], env.apiServer)
	}
	if status["ca"] == nil {
		t.Fatalf("ca missing: %v", status)
	}
	if status["namespace"] != k8sTargetNS {
		t.Fatalf("namespace = %v, want %s", status["namespace"], k8sTargetNS)
	}
	if status["valid_before"] == nil {
		t.Fatalf("valid_before missing: %v", status)
	}
	// The sealed token survives a server restart (it is persisted).
	raw := stateFileRaw(t, env)
	if !strings.Contains(string(raw), opSealedToken) {
		t.Fatalf("sealed_token not persisted in the state file")
	}
}

// TestOperatorDirectUnchanged covers the last case: direct-mode
// clusters are unchanged. They still run the direct issue sequence, return
// the plaintext token and never touch the accessgrants API.
func TestOperatorDirectUnchanged(t *testing.T) {
	t.Parallel()
	env := setupK8sServer(t)
	code, out := env.k8sRequest(t, k8sBody(nil), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	env.fake.tokenResp = tokenBody("DIRECT-TOK", time.Now().Add(1800*time.Second))
	if code, out := env.approveK8s(t, id); code != http.StatusOK {
		t.Fatalf("approve: %d %v", code, out)
	}
	_, status := env.getK8sStatus(t, id, env.token)
	if status["state"] != "approved" {
		t.Fatalf("state = %v, want approved", status["state"])
	}
	if status["token"] != "DIRECT-TOK" {
		t.Fatalf("token = %v, want DIRECT-TOK", status["token"])
	}
	if _, ok := status["sealed_token"]; ok {
		t.Fatalf("sealed_token present on a direct request: %v", status)
	}
	for _, c := range env.fake.callList() {
		if strings.Contains(c, "accessgrants") {
			t.Fatalf("direct mode touched the accessgrants API: %s", c)
		}
	}
}

// TestOperatorExpiryTooLong: operator twin of TestK8sTokenExpiryTooLong. An
// Issued status whose expiresAt is past now+ttl+60s fails the request with
// k8s_error and no token is served.
func TestOperatorExpiryTooLong(t *testing.T) {
	env := setupOperatorK8sServer(t, "")
	id, _ := approveOperator(t, env)
	far := time.Now().Add(365 * 24 * time.Hour).Unix()
	env.fake.mu.Lock()
	env.fake.agRaw = `{"apiVersion":"aja.dev/v1alpha1","kind":"AccessGrant","status":` + opStatusJSON("Issued", far, opSealedToken) + `}`
	env.fake.mu.Unlock()
	env.srv.SweepOperatorGrantsForTest()
	st, status := env.getK8sStatus(t, id, env.token)
	if st != http.StatusOK || status["state"] != "failed" || status["error"] != "k8s_error" {
		t.Fatalf("status = %d %v", st, status)
	}
	if status["sealed_token"] != nil {
		t.Fatalf("sealed token served for an over-long expiry: %v", status)
	}
	// The failed-grant sweep deletes the AccessGrant.
	env.srv.SweepFailedOperatorGrantsForTest()
	want := "DELETE /apis/aja.dev/v1alpha1/accessgrants/" + strings.ReplaceAll(id, "_", "-")
	deleted := false
	for _, c := range env.fake.callList() {
		if c == want {
			deleted = true
		}
	}
	if !deleted {
		t.Fatalf("AccessGrant not deleted; calls: %v", env.fake.callList())
	}
}

// TestOperatorUnsupportedGrantVersion: an operator that refuses the grant
// format with unsupported_grant_version fails the request with that code and a
// message that names the cluster, the grant format aja sends, the way to fix
// it and the operator's own words; the message reaches the agent, the
// summary the request page reads, and survives a restart. An older operator
// that says bad_grant keeps the plain code and has no message.
func TestOperatorUnsupportedGrantVersion(t *testing.T) {
	t.Parallel()
	const opWords = `grant format "aja/k8s-grant/4" is not accepted; this operator accepts aja/k8s-grant/5`
	quoted, _ := json.Marshal(opWords + "\x1b[31m")
	env := setupOperatorK8sServer(t, "")
	id, _ := approveOperator(t, env)
	env.fake.mu.Lock()
	env.fake.agRaw = `{"apiVersion":"aja.dev/v1alpha1","kind":"AccessGrant","status":{"phase":"Rejected","reason":"unsupported_grant_version","message":` + string(quoted) + `}}`
	env.fake.mu.Unlock()
	env.srv.SweepOperatorGrantsForTest()

	check := func(t *testing.T, e *k8sTestEnv) {
		t.Helper()
		_, status := e.getK8sStatus(t, id, e.token)
		if status["state"] != "failed" || status["error"] != "operator_rejected:unsupported_grant_version" {
			t.Fatalf("status = %v, want failed operator_rejected:unsupported_grant_version", status)
		}
		msg, _ := status["message"].(string)
		for _, want := range []string{"in cluster ", "aja/k8s-grant/4", "Upgrade the operator", "compatibility table", "The operator says: " + opWords + " [31m."} {
			if !strings.Contains(msg, want) {
				t.Fatalf("message %q lacks %q", msg, want)
			}
		}
		if strings.Contains(msg, "\x1b") {
			t.Fatalf("message %q has a control character", msg)
		}
		sumJSON, err := json.Marshal(e.srv.SummaryForTest(e.srv.RequestForTest(id)))
		if err != nil {
			t.Fatal(err)
		}
		var sum map[string]any
		if err := json.Unmarshal(sumJSON, &sum); err != nil {
			t.Fatal(err)
		}
		if sum["fail_error"] != "operator_rejected:unsupported_grant_version" || sum["fail_message"] != msg {
			t.Fatalf("summary = %v, want the code and the same message", sum)
		}
	}
	check(t, env)
	check(t, restartedEnv(t, env))

	// An older operator: bad_grant, no message.
	env2 := setupOperatorK8sServer(t, "")
	id2, _ := approveOperator(t, env2)
	env2.fake.mu.Lock()
	env2.fake.agRaw = `{"apiVersion":"aja.dev/v1alpha1","kind":"AccessGrant","status":{"phase":"Rejected","reason":"bad_grant"}}`
	env2.fake.mu.Unlock()
	env2.srv.SweepOperatorGrantsForTest()
	_, status := env2.getK8sStatus(t, id2, env2.token)
	if status["error"] != "operator_rejected:bad_grant" || status["message"] != nil {
		t.Fatalf("older operator: %v, want operator_rejected:bad_grant and no message", status)
	}

	// A new operator that sends no message still gets the clear words.
	env3 := setupOperatorK8sServer(t, "")
	id3, _ := approveOperator(t, env3)
	env3.fake.mu.Lock()
	env3.fake.agRaw = `{"apiVersion":"aja.dev/v1alpha1","kind":"AccessGrant","status":{"phase":"Rejected","reason":"unsupported_grant_version"}}`
	env3.fake.mu.Unlock()
	env3.srv.SweepOperatorGrantsForTest()
	_, status = env3.getK8sStatus(t, id3, env3.token)
	msg, _ := status["message"].(string)
	if !strings.Contains(msg, "Upgrade the operator") || strings.Contains(msg, "The operator says") {
		t.Fatalf("no operator message: %q", msg)
	}
}
