package server_test

import (
	"encoding/json"
	"github.com/ajahq/aja/internal/passkey/softkey"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestInviteNameValidation: handleCreateInvite rejects invalid names with
// 400 bad_name.
func TestInviteNameValidation(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	// Invalid names that should be rejected with 400 bad_name.
	badNames := []string{
		"",          // empty
		"  ",        // whitespace only
		"UPPER",     // uppercase first char
		"has space", // space
		"has/slash", // slash
		"sam_ops",   // underscore not allowed
		"sam.ops",   // dot not allowed
		"emoji😀",    // non-ASCII
		"1leading",  // digit first
		"too-long-name-that-exceeds-thirty-two-characters", // >32 chars
	}

	for _, name := range badNames {
		name := name
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/api/invites", strings.NewReader(`{"person":"`+name+`"}`))
			req.Header.Set("Cookie", "aja_session="+cookie)
			req.Header.Set("X-Aja", "1")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != 400 {
				t.Fatalf("name %q: status = %d, want 400; body %s", name, rec.Code, rec.Body.String())
			}
			var out map[string]string
			_ = json.Unmarshal(rec.Body.Bytes(), &out)
			if out["error"] != "bad_name" {
				t.Fatalf("name %q: error = %q, want bad_name", name, out["error"])
			}
			if out["message"] != "Use 1-32 lowercase letters, digits or '-', starting with a letter (for example: sam or sam-ops)." {
				t.Fatalf("name %q: message = %q, want the exact bad_name message", name, out["message"])
			}
		})
	}
}

// TestInviteRejectsInvisibleChars: names with zero-width or other invisible
// (Unicode Cf) characters are rejected with 400 bad_name.
func TestInviteRejectsInvisibleChars(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	// Zero-width space (U+200B, Cf), zero-width joiner (U+200D, Cf),
	// and a valid name with an invisible char embedded.
	cases := []struct {
		name  string
		value string
	}{
		{"zero-width space", "gr\u200Baham"},
		{"zero-width joiner", "gr\u200Daham"},
		{"bidi control", "gr\u202Eaham"},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			raw, _ := json.Marshal(map[string]string{"person": c.value})
			req := httptest.NewRequest("POST", "/api/invites", strings.NewReader(string(raw)))
			req.Header.Set("Cookie", "aja_session="+cookie)
			req.Header.Set("X-Aja", "1")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != 400 {
				t.Fatalf("status = %d, want 400; body %s", rec.Code, rec.Body.String())
			}
			var out map[string]string
			_ = json.Unmarshal(rec.Body.Bytes(), &out)
			if out["error"] != "bad_name" {
				t.Fatalf("error = %q, want bad_name", out["error"])
			}
			if out["message"] != "Use 1-32 lowercase letters, digits or '-', starting with a letter (for example: sam or sam-ops)." {
				t.Fatalf("message = %q, want the exact bad_name message", out["message"])
			}
		})
	}
}

// TestInvitePersonHasPasskeysMessage: 409 person_has_passkeys carries the
// exact human-readable message.
func TestInvitePersonHasPasskeysMessage(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	// "gracie" already has a passkey. Inviting "gracie" (exact match)
	// → 409 person_has_passkeys with the exact message.
	req := httptest.NewRequest("POST", "/api/invites", strings.NewReader(`{"person":"gracie"}`))
	req.Header.Set("Cookie", "aja_session="+cookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 409 {
		t.Fatalf("status = %d, want 409; body %s", rec.Code, rec.Body.String())
	}
	var out map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["error"] != "person_has_passkeys" {
		t.Fatalf("error = %q, want person_has_passkeys", out["error"])
	}
	if out["message"] != "Someone called gracie already has access. Pick a different name." {
		t.Fatalf("message = %q, want the exact person_has_passkeys message", out["message"])
	}
}

// TestInviteCaseInsensitiveCollision: inviting a name that case-insensitively
// matches an existing person (who has a passkey) is rejected with 400
// bad_name (uppercase fails the name rule, and the name collides anyway).
func TestInviteCaseInsensitiveCollision(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	// "gracie" already has a passkey. Inviting "Gracie" (different case)
	// → 400 bad_name (names are lowercase-only after validation).
	req := httptest.NewRequest("POST", "/api/invites", strings.NewReader(`{"person":"Gracie"}`))
	req.Header.Set("Cookie", "aja_session="+cookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Fatalf("status = %d, want 400; body %s", rec.Code, rec.Body.String())
	}
	var out map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["error"] != "bad_name" {
		t.Fatalf("error = %q, want bad_name", out["error"])
	}
	if out["message"] != "Use 1-32 lowercase letters, digits or '-', starting with a letter (for example: sam or sam-ops)." {
		t.Fatalf("message = %q, want the exact bad_name message", out["message"])
	}
}

// TestInviteReplacesPending: a second invite for the same name replaces the
// first; the old link stops working (bad_invite on redeem).
func TestInviteReplacesPending(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()

	// Create invite 1 for "dave".
	token1 := createInvite(t, env, h, "dave")

	// Create invite 2 for "dave" (same name → replaces the first).
	token2 := createInvite(t, env, h, "dave")

	// Redeem token1: should be gone (bad_invite).
	_, priv, _ := softkey.NewEd25519()
	req1 := httptest.NewRequest("POST", "/api/invites/redeem", strings.NewReader(attJSON(t, map[string]any{"token": token1, "name": "dave-phone"}, attest(t, h, "invite", token1, priv, "cred-dave1_-"))))
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Code != 403 {
		t.Fatalf("redeem old token: status = %d, want 403; body %s", rec1.Code, rec1.Body.String())
	}
	var out1 map[string]string
	_ = json.Unmarshal(rec1.Body.Bytes(), &out1)
	if out1["error"] != "bad_invite" {
		t.Fatalf("old token: error = %q, want bad_invite", out1["error"])
	}

	// Redeem token2: should work.
	_, priv2, _ := softkey.NewEd25519()
	req2 := httptest.NewRequest("POST", "/api/invites/redeem", strings.NewReader(attJSON(t, map[string]any{"token": token2, "name": "dave-phone"}, attest(t, h, "invite", token2, priv2, "cred-dave2_-"))))
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("redeem new token: status = %d, want 200; body %s", rec2.Code, rec2.Body.String())
	}
	_ = priv
	_ = priv2
}

// TestListInvites: GET /api/invites returns pending invites (name, created,
// expires). Requires a session.
func TestListInvites(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	// No session: 401.
	req := httptest.NewRequest("GET", "/api/invites", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("no session: status = %d, want 401", rec.Code)
	}

	// With session: 200, empty list.
	req2 := httptest.NewRequest("GET", "/api/invites", nil)
	req2.Header.Set("Cookie", "aja_session="+cookie)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("with session: status = %d, want 200; body %s", rec2.Code, rec2.Body.String())
	}
	var empty []map[string]any
	_ = json.Unmarshal(rec2.Body.Bytes(), &empty)
	if len(empty) != 0 {
		t.Fatalf("empty list: len = %d, want 0", len(empty))
	}

	// Create an invite, then list it.
	createInvite(t, env, h, "frank")
	req3 := httptest.NewRequest("GET", "/api/invites", nil)
	req3.Header.Set("Cookie", "aja_session="+cookie)
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != 200 {
		t.Fatalf("list after create: status = %d, want 200", rec3.Code)
	}
	var list []map[string]any
	_ = json.Unmarshal(rec3.Body.Bytes(), &list)
	if len(list) != 1 {
		t.Fatalf("list: len = %d, want 1; body %s", len(list), rec3.Body.String())
	}
	inv := list[0]
	if inv["name"] != "frank" {
		t.Fatalf("name = %v, want frank", inv["name"])
	}
	if _, ok := inv["created_at"]; !ok {
		t.Fatal("missing created_at field")
	}
	if _, ok := inv["expires_at"]; !ok {
		t.Fatal("missing expires_at field")
	}
}

// TestDeleteInvite: DELETE /api/invites/{name} cancels a pending invite.
// Requires a session and a policy approver.
func TestDeleteInvite(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	// No session: 401.
	req := httptest.NewRequest("DELETE", "/api/invites/frank", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("no session: status = %d, want 401", rec.Code)
	}

	// Create an invite for "frank".
	createInvite(t, env, h, "frank")

	// Delete it (gracie is a policy approver).
	req2 := httptest.NewRequest("DELETE", "/api/invites/frank", nil)
	req2.Header.Set("Cookie", "aja_session="+cookie)
	req2.Header.Set("X-Aja", "1")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("delete: status = %d, want 200; body %s", rec2.Code, rec2.Body.String())
	}

	// List: should be empty.
	req3 := httptest.NewRequest("GET", "/api/invites", nil)
	req3.Header.Set("Cookie", "aja_session="+cookie)
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	var list []map[string]any
	_ = json.Unmarshal(rec3.Body.Bytes(), &list)
	if len(list) != 0 {
		t.Fatalf("after delete: len = %d, want 0", len(list))
	}

	// Delete again: 404 not_found.
	req4 := httptest.NewRequest("DELETE", "/api/invites/frank", nil)
	req4.Header.Set("Cookie", "aja_session="+cookie)
	req4.Header.Set("X-Aja", "1")
	rec4 := httptest.NewRecorder()
	h.ServeHTTP(rec4, req4)
	if rec4.Code != 404 {
		t.Fatalf("delete again: status = %d, want 404", rec4.Code)
	}
}

// TestDeleteInviteRequiresPolicyApprover: a member (here: bob, who is in
// the security team and is neither an admin nor the bootstrap person)
// cannot delete invites. The invite endpoints need an admin,
// so the code is not_an_admin.
func TestDeleteInviteRequiresPolicyApprover(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()

	// bob is in the security team, not a policy approver.
	// Register bob's passkey via an invite.
	bobCookie := registerPersonViaInvite(t, env, h, "bob")

	// Create an invite (as gracie, the bootstrap person).
	createInvite(t, env, h, "frank")

	// bob tries to delete: 403 not_an_admin.
	req := httptest.NewRequest("DELETE", "/api/invites/frank", nil)
	req.Header.Set("Cookie", "aja_session="+bobCookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("bob delete: status = %d, want 403; body %s", rec.Code, rec.Body.String())
	}
	var out map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["error"] != "not_an_admin" {
		t.Fatalf("error = %q, want not_an_admin", out["error"])
	}
}

// TestDeleteInviteAudit: cancelling an invite audits invite_cancelled with
// the cancelled invite's person (inv.person) and the inviter as
// credential_name.
func TestDeleteInviteAudit(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	// Create an invite for "dave" and cancel it.
	createInvite(t, env, h, "dave")
	req := httptest.NewRequest("DELETE", "/api/invites/dave", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("delete: status = %d, want 200; body %s", rec.Code, rec.Body.String())
	}

	type recAudit struct {
		Event          string  `json:"event"`
		Person         *string `json:"person"`
		CredentialName *string `json:"credential_name"`
	}
	var evs []recAudit
	data, err := os.ReadFile(filepath.Join(filepath.Dir(env.srv.PasskeysFile()), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var ev recAudit
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("bad audit line %q: %v", line, err)
		}
		evs = append(evs, ev)
	}
	var found bool
	for _, ev := range evs {
		if ev.Event != "invite_cancelled" {
			continue
		}
		found = true
		person := ""
		if ev.Person != nil {
			person = *ev.Person
		}
		cred := ""
		if ev.CredentialName != nil {
			cred = *ev.CredentialName
		}
		if person != "dave" {
			t.Errorf("invite_cancelled person = %q, want dave (inv.person)", person)
		}
		if cred != "gracie" {
			t.Errorf("invite_cancelled credential_name = %q, want gracie", cred)
		}
	}
	if !found {
		t.Fatal("no invite_cancelled audit event written")
	}
}

// registerPersonViaInvite registers a person via an invite and returns their
// session cookie.
func registerPersonViaInvite(t *testing.T, env *testEnv, h http.Handler, person string) string {
	t.Helper()
	spki, priv, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	token := createInvite(t, env, h, person)
	code, out := env.post(t, h, "POST", "/api/invites/redeem", "", withAtt(map[string]any{
		"token": token,
		"name":  person + "-phone",
	}, attest(t, h, "invite", token, priv, canonID("cred-"+person))))
	if code != 200 {
		t.Fatalf("redeem: %d %v", code, out)
	}
	_ = priv
	return signinSoftPasskey(t, env, h, &softPasskey{spki: spki, credID: canonID("cred-" + person), priv: priv})
}

// inviteWith posts an invite as the owner; ttl < 0 leaves ttl_hours out.
func inviteWith(t *testing.T, e *agentsEnv, person string, ttl int) (int, map[string]any) {
	t.Helper()
	body := map[string]any{"person": person}
	if ttl >= 0 {
		body["ttl_hours"] = ttl
	}
	code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/invites", body)
	return code, out
}

// inviteTokenOf reads the token out of the invite's link.
func inviteTokenOf(t *testing.T, out map[string]any) string {
	t.Helper()
	url, _ := out["url"].(string)
	tok := inviteToken(url)
	if tok == "" {
		t.Fatalf("no token in %v", out)
	}
	return tok
}

// Each lifetime the inviter may choose is stored, shown in the list and
// honoured by the link: it works until the expiry and not after.
func TestInviteLifetimeChosenByInviter(t *testing.T) {
	cases := []struct {
		ttl   int // sent; -1 = not sent
		hours int // expected
	}{{1, 1}, {24, 24}, {72, 72}, {168, 168}, {-1, 24}, {0, 24}}
	for _, c := range cases {
		e := setupAgentsServer(t)
		start := time.Now()
		now := start
		e.srv.SetNow(func() time.Time { return now })
		code, out := inviteWith(t, e, "sam", c.ttl)
		if code != 200 {
			t.Fatalf("ttl %d: %d %v", c.ttl, code, out)
		}
		tok := inviteTokenOf(t, out)
		want := start.Add(time.Duration(c.hours) * time.Hour).Unix()
		if got, _ := out["expires_at"].(float64); int64(got) != want {
			t.Errorf("ttl %d: expires_at %v, want %d", c.ttl, out["expires_at"], want)
		}
		// The list shows the same expiry.
		list := incListInvites(t, e)
		if len(list) != 1 || int64(list[0]["expires_at"].(float64)) != want {
			t.Errorf("ttl %d: list %v, want expires_at %d", c.ttl, list, want)
		}
		// Just before the expiry the link is good; just after, it is dead.
		now = start.Add(time.Duration(c.hours)*time.Hour - time.Minute)
		if _, body := getPage(t, e.h, "/invite?token="+tok); strings.Contains(body, "not valid") {
			t.Errorf("ttl %d: the link is dead a minute before its expiry", c.ttl)
		}
		now = start.Add(time.Duration(c.hours)*time.Hour + time.Minute)
		if _, body := getPage(t, e.h, "/invite?token="+tok); !strings.Contains(body, "not valid") {
			t.Errorf("ttl %d: the link still works a minute after its expiry", c.ttl)
		}
	}
}

// incListInvites reads GET /api/invites as the owner.
func incListInvites(t *testing.T, e *agentsEnv) []map[string]any {
	t.Helper()
	code, raw := e.fetchDocument(t, e.ownerCookie, "/api/invites")
	if code != 200 {
		t.Fatalf("list invites: %d %s", code, raw)
	}
	var list []map[string]any
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	return list
}

// A lifetime that is not one of the four is refused with bad_ttl and no
// invite is stored.
func TestInviteLifetimeRejectsOtherValues(t *testing.T) {
	e := setupAgentsServer(t)
	for _, ttl := range []int{2, 12, 25, 48, 169, 720} {
		code, out := inviteWith(t, e, "sam", ttl)
		if code != 400 || out["error"] != "bad_ttl" {
			t.Errorf("ttl %d: %d %v, want 400 bad_ttl", ttl, code, out)
		}
	}
	if list := incListInvites(t, e); len(list) != 0 {
		t.Errorf("invites stored after refusals: %v", list)
	}
}

// invites.max_ttl_hours caps the choice.
func TestInviteLifetimeCappedByConfig(t *testing.T) {
	e := setupInactiveServer(t, "", func(cfg map[string]any) {
		cfg["invites"] = map[string]any{"max_ttl_hours": 72}
	})
	for _, ttl := range []int{1, 24, 72} {
		if code, out := inviteWith(t, e.agentsEnv, "sam", ttl); code != 200 {
			t.Errorf("ttl %d under the cap: %d %v", ttl, code, out)
		}
	}
	code, out := inviteWith(t, e.agentsEnv, "sam", 168)
	if code != 400 || out["error"] != "bad_ttl" {
		t.Errorf("ttl 168 over the cap: %d %v", code, out)
	}
	if msg, _ := out["message"].(string); !strings.Contains(msg, "72") {
		t.Errorf("message does not say the cap: %q", msg)
	}
}

// With a cap under 24 hours, an invite that names no lifetime gets the
// longest allowed one instead of being refused.
func TestInviteLifetimeDefaultUnderASmallCap(t *testing.T) {
	e := setupInactiveServer(t, "", func(cfg map[string]any) {
		cfg["invites"] = map[string]any{"max_ttl_hours": 12}
	})
	start := time.Now()
	e.srv.SetNow(func() time.Time { return start })
	code, out := inviteWith(t, e.agentsEnv, "sam", -1)
	if code != 200 {
		t.Fatalf("invite with no lifetime under a 12 h cap: %d %v", code, out)
	}
	if got, _ := out["expires_at"].(float64); int64(got) != start.Add(time.Hour).Unix() {
		t.Errorf("expires_at %v, want one hour from now", out["expires_at"])
	}
}

func TestInviteEndpointsRateLimited(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	// Redeem has a budget of 20 a minute; page views do not spend it.
	for i := 0; i < 20; i++ {
		if code, e := redeemForTest(t, env, "nope", "x", "cred"); code == 429 {
			t.Fatalf("redeem %d limited too early (%s)", i, e)
		}
	}
	if code, e := redeemForTest(t, env, "nope", "x", "cred"); code != 429 || e != "rate_limited" {
		t.Fatalf("redeem: %d %s (want JSON 429 rate_limited)", code, e)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/invite?token=nope", nil))
	if rec.Code != 200 {
		t.Fatalf("page view after redeem limit: %d", rec.Code)
	}
	// Page views have their own, looser budget (60 a minute).
	for i := 0; i < 59; i++ {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "/invite?token=nope", nil))
		if rec.Code == 429 {
			t.Fatalf("GET %d limited too early", i)
		}
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/invite?token=nope", nil))
	body := rec.Body.String()
	if rec.Code != 429 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") ||
		rec.Header().Get("Retry-After") != "60" ||
		!strings.Contains(body, "Too many attempts") || !strings.Contains(body, "<html") ||
		strings.Contains(body, `"error"`) {
		t.Fatalf("GET: %d %s %q", rec.Code, rec.Header().Get("Content-Type"), body)
	}
}

func TestRedeemAuditCarriesNoToken(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	tok := newInviteToken(t, env, "carol")
	if code, e := redeemForTest(t, env, tok, "", "cred-audit_-"); code != 200 {
		t.Fatalf("redeem: %d %s", code, e)
	}
	data, err := os.ReadFile(env.auditFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), tok) {
		t.Fatalf("audit log contains the invite token:\n%s", data)
	}
	if !strings.Contains(string(data), "invite_redeemed") {
		t.Fatalf("no invite_redeemed event:\n%s", data)
	}
}

// redeemInviteForTest creates an invite for person and returns its token.
func newInviteToken(t *testing.T, env *testEnv, person string) string {
	t.Helper()
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)
	req := httptest.NewRequest("POST", "/api/invites", strings.NewReader(`{"person":"`+person+`"}`))
	req.Header.Set("Cookie", "aja_session="+cookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("invite: %d %s", rec.Code, rec.Body.String())
	}
	var inv struct {
		URL string `json:"url"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &inv)
	return inviteToken(inv.URL)
}

func redeemForTest(t *testing.T, env *testEnv, token, name, cred string) (int, string) {
	t.Helper()
	h := env.srv.Routes()
	// A token that has no invite gets no challenge; the redeem is then sent
	// over one nobody issued.
	code, ch, _ := beginReg(t, h, "invite", token)
	if code != 200 {
		ch = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	}
	b, _ := json.Marshal(withAtt(map[string]any{"token": token, "name": name}, attestChallenge(t, ch, freshKey(t), cred, softkey.RegOptions{})))
	req := httptest.NewRequest("POST", "/api/invites/redeem", strings.NewReader(string(b)))
	rec := httptest.NewRecorder()
	env.srv.Routes().ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	e, _ := out["error"].(string)
	return rec.Code, e
}

// Names are unique per person: carol may reuse gracie's passkey name.
func TestPasskeyNameSharedAcrossPeople(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	tok := newInviteToken(t, env, "carol")
	if code, e := redeemForTest(t, env, tok, "gracie-phone", "cred-carol-1"); code != 200 {
		t.Fatalf("redeem: %d %s", code, e)
	}
}

// A failed registration leaves the invite usable; success consumes it.
func TestInviteSurvivesFailedRedeem(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	tok := newInviteToken(t, env, "carol")
	if code, e := redeemForTest(t, env, tok, strings.Repeat("x", 100), "cred-c_-"); code != 400 || e != "bad_name" {
		t.Fatalf("bad name: %d %s", code, e)
	}
	if code, e := redeemForTest(t, env, tok, "ok", "cred-gracie-"); code != 409 || e != "duplicate_credential" {
		t.Fatalf("dup cred: %d %s", code, e)
	}
	// A registration that is not an attestation is refused, and the invite
	// stays usable.
	_, ch, _ := beginReg(t, env.srv.Routes(), "invite", tok)
	junk := httptest.NewRequest("POST", "/api/invites/redeem", strings.NewReader(
		`{"token":"`+tok+`","name":"ok","client_data_json":"`+attestChallenge(t, ch, freshKey(t), "cred-c_-", softkey.RegOptions{})["client_data_json"].(string)+`","attestation_object":"AAAA"}`))
	junkRec := httptest.NewRecorder()
	env.srv.Routes().ServeHTTP(junkRec, junk)
	if junkRec.Code != 400 || !strings.Contains(junkRec.Body.String(), "bad_attestation") {
		t.Fatalf("bad attestation: %d %s", junkRec.Code, junkRec.Body.String())
	}
	if code, e := redeemForTest(t, env, tok, "", "cred-c_-"); code != 200 {
		t.Fatalf("retry: %d %s", code, e)
	}
	if code, e := redeemForTest(t, env, tok, "", "cred-c2-"); code != 403 || e != "bad_invite" {
		t.Fatalf("reuse: %d %s", code, e)
	}
}

// Two concurrent redeems of one link: at most one succeeds.
func TestInviteConcurrentRedeemOneWinner(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	tok := newInviteToken(t, env, "carol")
	var wg sync.WaitGroup
	codes := make([]int, 8)
	for i := range codes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes[i], _ = redeemForTest(t, env, tok, "", "cred-race-_"+string(rune('a'+i)))
		}(i)
	}
	wg.Wait()
	ok := 0
	for _, c := range codes {
		if c == 200 {
			ok++
		}
	}
	if ok != 1 {
		t.Fatalf("successes = %d, want 1 (%v)", ok, codes)
	}
}

// TestInvites: a policy approver with a recent sign-in creates a one-time
// invite for a person; redeeming registers a passkey bound to that person
// (visible in /api/people); the invite cannot be reused; an expired invite
// is refused.
func TestInvites(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	_, _, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}

	// Create an invite for "carol".
	req := httptest.NewRequest("POST", "/api/invites", strings.NewReader(`{"person":"carol"}`))
	req.Header.Set("Cookie", "aja_session="+cookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("invite: %d %s", rec.Code, rec.Body.String())
	}
	var inv struct {
		URL       string `json:"url"`
		ExpiresAt int64  `json:"expires_at"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &inv)
	token := inviteToken(inv.URL)
	if d := time.Until(time.Unix(inv.ExpiresAt, 0)); d < 23*time.Hour || d > 25*time.Hour {
		t.Fatalf("invite expiry = %s, want ~24h", d)
	}

	// Redeem: registers a passkey for carol.
	req2 := httptest.NewRequest("POST", "/api/invites/redeem", strings.NewReader(attJSON(t, map[string]any{"token": token, "name": "carol-phone"}, attest(t, h, "invite", token, freshKey(t), "cred-carol_-"))))
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("redeem: %d %s", rec2.Code, rec2.Body.String())
	}

	// One-time: reuse → 403 bad_invite.
	req3 := httptest.NewRequest("POST", "/api/invites/redeem", strings.NewReader(attJSON(t, map[string]any{"token": token, "name": "carol-phone2"}, attest(t, h, "invite", token, freshKey(t), "cred-carol2-"))))
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != 403 {
		t.Fatalf("reuse invite: %d %s, want 403", rec3.Code, rec3.Body.String())
	}
	var out3 map[string]any
	_ = json.Unmarshal(rec3.Body.Bytes(), &out3)
	if out3["error"] != "bad_invite" {
		t.Fatalf("reuse error = %v, want bad_invite", out3["error"])
	}

	// /api/people shows carol with her passkey.
	req4 := httptest.NewRequest("GET", "/api/people", nil)
	req4.Header.Set("Cookie", "aja_session="+cookie)
	rec4 := httptest.NewRecorder()
	h.ServeHTTP(rec4, req4)
	var people []map[string]any
	_ = json.Unmarshal(rec4.Body.Bytes(), &people)
	found := false
	for _, p := range people {
		if p["person"] == "carol" {
			found = true
			if p["passkeys"] != float64(1) {
				t.Fatalf("carol passkeys = %v, want 1", p["passkeys"])
			}
		}
	}
	if !found {
		t.Fatalf("people = %v, carol missing", people)
	}

	// Expired invite: create another, move the clock past 24 h → refuse.
	req5 := httptest.NewRequest("POST", "/api/invites", strings.NewReader(`{"person":"dave"}`))
	req5.Header.Set("Cookie", "aja_session="+cookie)
	req5.Header.Set("X-Aja", "1")
	rec5 := httptest.NewRecorder()
	h.ServeHTTP(rec5, req5)
	if rec5.Code != 200 {
		t.Fatalf("invite2: %d %s", rec5.Code, rec5.Body.String())
	}
	var inv2 struct {
		URL string `json:"url"`
	}
	_ = json.Unmarshal(rec5.Body.Bytes(), &inv2)
	token2 := inviteToken(inv2.URL)

	future := time.Now().Add(25 * time.Hour)
	env.srv.SetNow(func() time.Time { return future })
	defer env.srv.SetNow(func() time.Time { return time.Now() })

	req6 := httptest.NewRequest("POST", "/api/invites/redeem", strings.NewReader(attJSON(t, map[string]any{"token": token2, "name": "dave-phone"}, attest(t, h, "invite", token2, freshKey(t), "cred-dave-_-"))))
	rec6 := httptest.NewRecorder()
	h.ServeHTTP(rec6, req6)
	if rec6.Code != 403 {
		t.Fatalf("expired invite: %d %s, want 403", rec6.Code, rec6.Body.String())
	}
	var out6 map[string]any
	_ = json.Unmarshal(rec6.Body.Bytes(), &out6)
	if out6["error"] != "bad_invite" {
		t.Fatalf("expired error = %v, want bad_invite", out6["error"])
	}
}

// TestNonApproverInviteRefused: a person who is not an admin cannot create
// invites (403 not_an_admin). The invite endpoints need an
// admin; bob is neither an admin nor the bootstrap
// person, so he is refused.
func TestNonApproverInviteRefused(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()

	// bob (security, not in policy_approvers) registers a passkey via an
	// invite created by gracie.
	spki, priv, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	token := createInvite(t, env, h, "bob")
	req2 := httptest.NewRequest("POST", "/api/invites/redeem", strings.NewReader(attJSON(t, map[string]any{"token": token, "name": "bob-phone"}, attest(t, h, "invite", token, priv, "cred-bob2-_-"))))
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("redeem bob: %d %s", rec2.Code, rec2.Body.String())
	}

	// bob signs in and tries to create an invite: 403 not_an_admin.
	bobReg := &softPasskey{spki: spki, credID: "cred-bob2-_-", priv: priv}
	cookieB := signinSoftPasskeyWithCredential(t, env, h, bobReg, "cred-bob2-_-")
	req3 := httptest.NewRequest("POST", "/api/invites", strings.NewReader(`{"person":"eve"}`))
	req3.Header.Set("Cookie", "aja_session="+cookieB)
	req3.Header.Set("X-Aja", "1")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != 403 {
		t.Fatalf("bob invite: %d %s, want 403", rec3.Code, rec3.Body.String())
	}
	var out3 map[string]any
	_ = json.Unmarshal(rec3.Body.Bytes(), &out3)
	if out3["error"] != "not_an_admin" {
		t.Fatalf("error = %v, want not_an_admin", out3["error"])
	}
}

// TestInviteExistingPersonRefused: creating an invite for a person who
// already has at least one passkey is refused with 409 person_has_passkeys.
func TestInviteExistingPersonRefused(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	// gracie already has a passkey. Creating an invite for him → 409.
	req := httptest.NewRequest("POST", "/api/invites", strings.NewReader(`{"person":"gracie"}`))
	req.Header.Set("Cookie", "aja_session="+cookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 409 {
		t.Fatalf("invite for gracie: %d %s, want 409", rec.Code, rec.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["error"] != "person_has_passkeys" {
		t.Fatalf("error = %v, want person_has_passkeys", out["error"])
	}
}

// TestInviteRedeemPersonGainedPasskey: an invite is created for a new
// person, then that person gains a passkey (via a second invite), then the
// first invite is redeemed → 409 person_has_passkeys.
func TestInviteRedeemPersonGainedPasskey(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	_, _, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}

	// Create invite 1 for "carol".
	req := httptest.NewRequest("POST", "/api/invites", strings.NewReader(`{"person":"carol"}`))
	req.Header.Set("Cookie", "aja_session="+cookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("invite1: %d %s", rec.Code, rec.Body.String())
	}
	var inv1 struct {
		URL string `json:"url"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &inv1)
	token1 := inviteToken(inv1.URL)

	// Create invite 2 for "carol" (still no passkey, so this is allowed).
	req2 := httptest.NewRequest("POST", "/api/invites", strings.NewReader(`{"person":"carol"}`))
	req2.Header.Set("Cookie", "aja_session="+cookie)
	req2.Header.Set("X-Aja", "1")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("invite2: %d %s", rec2.Code, rec2.Body.String())
	}
	var inv2 struct {
		URL string `json:"url"`
	}
	_ = json.Unmarshal(rec2.Body.Bytes(), &inv2)
	token2 := inviteToken(inv2.URL)

	// Redeem invite 2: carol gets a passkey.
	req3 := httptest.NewRequest("POST", "/api/invites/redeem", strings.NewReader(attJSON(t, map[string]any{"token": token2, "name": "carol-phone"}, attest(t, h, "invite", token2, freshKey(t), "cred-carol_-"))))
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != 200 {
		t.Fatalf("redeem invite2: %d %s", rec3.Code, rec3.Body.String())
	}

	// Redeem invite 1: it was replaced by invite 2, so the old link is gone
	// → 403 bad_invite.
	req4 := httptest.NewRequest("POST", "/api/invites/redeem", strings.NewReader(attJSON(t, map[string]any{"token": token1, "name": "carol-phone2"}, attest(t, h, "invite", token1, freshKey(t), "cred-carol2-"))))
	rec4 := httptest.NewRecorder()
	h.ServeHTTP(rec4, req4)
	if rec4.Code != 403 {
		t.Fatalf("redeem invite1: %d %s, want 403", rec4.Code, rec4.Body.String())
	}
	var out4 map[string]any
	_ = json.Unmarshal(rec4.Body.Bytes(), &out4)
	if out4["error"] != "bad_invite" {
		t.Fatalf("error = %v, want bad_invite", out4["error"])
	}
}

// TestInviteListDropsExpired: an expired invite is not listed as pending
// and is purged.
func TestInviteListDropsExpired(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	_ = newInviteToken(t, env, "carol")
	cookie := gracieCookie(t, env, h)
	list := func() []map[string]any {
		req := httptest.NewRequest("GET", "/api/invites", nil)
		req.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var out []map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	if got := list(); len(got) != 1 {
		t.Fatalf("pending invites: %v, want carol's", got)
	}
	env.srv.SetNow(func() time.Time { return time.Now().Add(25 * time.Hour) })
	defer env.srv.SetNow(func() time.Time { return time.Now() })
	cookie = gracieCookie(t, env, h)
	if got := list(); len(got) != 0 {
		t.Errorf("an expired invite is listed as pending: %v", got)
	}
	if n := env.srv.InviteCountForTest(); n != 0 {
		t.Errorf("expired invites in memory: %d, want 0", n)
	}
}

// TestRedeemJudgesTheCreatorNow: an invite for a name that comes to carry
// authority is redeemable only while its creator is still an owner; the
// verdict at creation time does not stand.
func TestRedeemJudgesTheCreatorNow(t *testing.T) {
	t.Parallel()
	// frank is an owner and a policy approver here.
	policyText := strings.Replace(authorityPolicy, `policy_approvers = ["sec"]`, `policy_approvers = ["sec", "founders"]`, 1)
	env, keys := setupAuthorityServer(t, policyText, []string{"gracie", "alice", "frank"}, nil)
	h := env.srv.Routes()
	gracieC := signinSoftPasskey(t, env, h, keys["gracie"])
	code, out := authorityInvite(t, h, gracieC, "carol")
	if code != http.StatusOK {
		t.Fatalf("owner's invite for carol: %d %v", code, out)
	}
	token := inviteToken(out["url"].(string))

	// frank (an owner) proposes: gracie is no longer an owner and carol is
	// in the group the rule uses as approvers. alice (a policy approver)
	// and frank (the owner's signature) approve.
	frankC := signinSoftPasskey(t, env, h, keys["frank"])
	canon, _ := getText(t, h, frankC, "people")
	text := strings.Replace(canon, `owners = ["gracie", "frank"]`, `owners = ["frank"]`, 1)
	text = strings.Replace(text, `  members = ["gracie", "alice", "dave"]`, `  members = ["gracie", "alice", "carol", "dave"]`, 1)
	if text == canon {
		t.Fatalf("the People text was not changed:\n%s", canon)
	}
	pcode, pout := proposeText(t, h, frankC, "people", text, "gracie steps down")
	if pcode != http.StatusCreated {
		t.Fatalf("proposal: %d %v", pcode, pout)
	}
	var pr struct {
		ID string `json:"id"`
	}
	pr.ID, _ = pout["id"].(string)
	aliceC := signinSoftPasskey(t, env, h, keys["alice"])
	if code, out := proposalDecision(t, env, h, aliceC, pr.ID, "/approve", keys["alice"]); code != 200 {
		t.Fatalf("alice approves: %d %v", code, out)
	}
	if code, out := proposalDecision(t, env, h, frankC, pr.ID, "/approve", keys["frank"]); code != 200 || out["state"] != "applied" {
		t.Fatalf("frank approves: %d %v", code, out)
	}

	_, _, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	if code, e := redeemForTest(t, env, token, "phone", "cred-carol-smc_-"); code != http.StatusConflict || e != "needs_owner_invite" {
		t.Fatalf("redeem after the creator lost ownership: %d %q, want 409 needs_owner_invite", code, e)
	}
}
