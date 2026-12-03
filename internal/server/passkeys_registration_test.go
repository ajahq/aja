package server_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"github.com/ajahq/aja/internal/passkey/softkey"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Registration proves possession: every path takes only an attestation, and
// the id and key stored are the ones inside it.

type storedKey struct {
	Person        string `json:"person"`
	CredentialID  string `json:"credential_id"`
	PublicKeySPKI string `json:"public_key_spki"`
	Alg           int    `json:"alg"`
	SignCount     uint32 `json:"sign_count"`
}

func storedPasskeys(t *testing.T, env *testEnv) []storedKey {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(env.auditFile), "passkeys.json"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []storedKey
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func findStored(t *testing.T, env *testEnv, credID string) *storedKey {
	t.Helper()
	// A passkey added to a person who has one waits for approval (0.4.6);
	// these tests are about what the registration stores, so put it in force.
	env.srv.ApplyPasskeyAdditionsForTest()
	for _, k := range storedPasskeys(t, env) {
		if k.CredentialID == credID {
			k := k
			return &k
		}
	}
	return nil
}

// regPath is one registration flow under test.
type regPath struct {
	kind string // bootstrap, invite or add
	// setup returns the env, the handler and the begin context.
	setup func(t *testing.T) (*testEnv, http.Handler, string)
	// post sends a registration body.
	post func(t *testing.T, env *testEnv, h http.Handler, ctx string, body map[string]any) (int, map[string]any)
}

func regPaths() []regPath {
	return []regPath{
		{"bootstrap",
			func(t *testing.T) (*testEnv, http.Handler, string) {
				env := setupServer(t)
				return env, env.srv.Routes(), env.regToken
			},
			func(t *testing.T, env *testEnv, h http.Handler, ctx string, body map[string]any) (int, map[string]any) {
				body["token"] = ctx
				return env.post(t, h, "POST", "/api/register", "", body)
			}},
		{"invite",
			func(t *testing.T) (*testEnv, http.Handler, string) {
				env, _, _ := setupTwoPersonServer(t, "")
				return env, env.srv.Routes(), newInviteToken(t, env, "carol")
			},
			func(t *testing.T, env *testEnv, h http.Handler, ctx string, body map[string]any) (int, map[string]any) {
				body["token"] = ctx
				return env.post(t, h, "POST", "/api/invites/redeem", "", body)
			}},
		{"add",
			func(t *testing.T) (*testEnv, http.Handler, string) {
				env, _, _ := setupTwoPersonServer(t, "")
				h := env.srv.Routes()
				return env, h, gracieCookie(t, env, h)
			},
			func(t *testing.T, env *testEnv, h http.Handler, ctx string, body map[string]any) (int, map[string]any) {
				return postJSONWithCookie(t, h, "POST", "/api/passkeys", ctx, body)
			}},
	}
}

// A forged registration (a key and id made up by the client, with no
// attestation, or an attestation without user verification) is refused and
// stores nothing. A real one is accepted and stores the attested id and key.
func TestRegistrationRefusesForgedKeyAcceptsReal(t *testing.T) {
	t.Parallel()
	for _, p := range regPaths() {
		t.Run(p.kind, func(t *testing.T) {
			t.Parallel()
			env, h, ctx := p.setup(t)
			before := len(storedPasskeys(t, env))
			spki, key, _ := softkey.NewEd25519()

			// The old body: a credential id and a key, nothing proved.
			code, out := p.post(t, env, h, ctx, map[string]any{
				"name": "forged", "credential_id": "cred-forged_", "public_key_spki": spki, "alg": -8,
			})
			if code != 400 || out["error"] != "bad_client_data" {
				t.Fatalf("forged key: %d %v", code, out)
			}
			// An attestation over a challenge the server never issued.
			code, out = p.post(t, env, h, ctx, withAtt(map[string]any{"name": "forged"},
				attestChallenge(t, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", key, "cred-forged_", softkey.RegOptions{})))
			if code != 403 || out["error"] != "bad_challenge" {
				t.Fatalf("unissued challenge: %d %v", code, out)
			}
			// An authenticator that did not verify the user.
			code, out = p.post(t, env, h, ctx, withAtt(map[string]any{"name": "noUV"},
				attestOpts(t, h, p.kind, ctx, key, "cred-forged_", softkey.RegOptions{Flags: 0x01})))
			if code != 400 || out["error"] != "user_not_verified" {
				t.Fatalf("no UV: %d %v", code, out)
			}
			if n := len(storedPasskeys(t, env)); n != before {
				t.Fatalf("a refused registration stored a passkey (%d -> %d)", before, n)
			}

			// A real one, with an initial counter.
			code, out = p.post(t, env, h, ctx, withAtt(map[string]any{"name": "real"},
				attestOpts(t, h, p.kind, ctx, key, "cred-real-_-", softkey.RegOptions{Counter: 7, Fmt: "packed"})))
			if code != 200 {
				t.Fatalf("real registration: %d %v", code, out)
			}
			got := findStored(t, env, "cred-real-_-")
			if got == nil || got.PublicKeySPKI != spki || got.Alg != -8 || got.SignCount != 7 {
				t.Fatalf("stored = %+v, want the attested key with counter 7", got)
			}
		})
	}
}

// The credential id and key a client sends beside the attestation are not
// read: what is stored is what the authenticator attested.
func TestRegistrationIgnoresClientSuppliedKey(t *testing.T) {
	t.Parallel()
	for _, p := range regPaths() {
		t.Run(p.kind, func(t *testing.T) {
			t.Parallel()
			env, h, ctx := p.setup(t)
			realSPKI, realKey, _ := softkey.NewEd25519()
			otherSPKI, _, _ := softkey.NewEd25519()
			body := withAtt(map[string]any{
				"name": "mixed", "credential_id": "cred-fake-_-", "public_key_spki": otherSPKI, "alg": -7,
			}, attest(t, h, p.kind, ctx, realKey, "cred-real-_-"))
			if code, out := p.post(t, env, h, ctx, body); code != 200 {
				t.Fatalf("register: %d %v", code, out)
			}
			if findStored(t, env, "cred-fake-_-") != nil {
				t.Fatal("the client-supplied credential id was stored")
			}
			got := findStored(t, env, "cred-real-_-")
			if got == nil || got.PublicKeySPKI != realSPKI || got.PublicKeySPKI == otherSPKI || got.Alg != -8 {
				t.Fatalf("stored = %+v, want the attested key", got)
			}
		})
	}
}

// A challenge works once, even when the registration it came with is refused.
func TestRegistrationChallengeSingleUse(t *testing.T) {
	t.Parallel()
	for _, p := range regPaths() {
		t.Run(p.kind, func(t *testing.T) {
			t.Parallel()
			env, h, ctx := p.setup(t)
			_, key, _ := softkey.NewEd25519()

			// Refused (bad origin): the challenge is spent all the same.
			code, ch, _ := beginReg(t, h, p.kind, ctx)
			if code != 200 {
				t.Fatalf("begin: %d", code)
			}
			bad := attestChallenge(t, ch, key, "cred-once-_-", softkey.RegOptions{})
			r := softkey.RegisterChallenge(key, "cred-once-_-", ch, "https://evil.example.com", testRPID)
			code, out := p.post(t, env, h, ctx, map[string]any{"name": "evil",
				"client_data_json": r.ClientDataJSON, "attestation_object": r.AttestationObject})
			if code != 400 || out["error"] != "bad_origin" {
				t.Fatalf("bad origin: %d %v", code, out)
			}
			code, out = p.post(t, env, h, ctx, withAtt(map[string]any{"name": "again"}, bad))
			if code != 403 || out["error"] != "bad_challenge" {
				t.Fatalf("reuse after a refusal: %d %v", code, out)
			}

			// Accepted once; the same body again is refused.
			good := attest(t, h, p.kind, ctx, key, "cred-once-_-")
			if p.kind == "invite" {
				// The invite is gone after a success, so keep it for the replay:
				// the replay is judged on its challenge, not the invite.
				_ = good
			}
			code, out = p.post(t, env, h, ctx, withAtt(map[string]any{"name": "once"}, good))
			if code != 200 {
				t.Fatalf("first use: %d %v", code, out)
			}
			code, out = p.post(t, env, h, ctx, withAtt(map[string]any{"name": "twice"}, good))
			if code == 200 {
				t.Fatalf("replay accepted: %v", out)
			}
			if p.kind == "add" && (code != 403 || out["error"] != "bad_challenge") {
				t.Fatalf("replay: %d %v", code, out)
			}
		})
	}
}

// A challenge belongs to the flow and the session or invite that asked for it.
func TestRegistrationChallengeIsBound(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	gCookie := gracieCookie(t, env, h)
	tokA := newInviteToken(t, env, "carol")
	tokB := newInviteToken(t, env, "dave")
	_, key, _ := softkey.NewEd25519()

	// An invite's challenge does not finish another invite, or an add.
	_, chA, _ := beginReg(t, h, "invite", tokA)
	code, out := env.post(t, h, "POST", "/api/invites/redeem", "", withAtt(map[string]any{"token": tokB, "name": "x"},
		attestChallenge(t, chA, key, "cred-x_-", softkey.RegOptions{})))
	if code != 403 || out["error"] != "bad_challenge" {
		t.Fatalf("other invite: %d %v", code, out)
	}
	_, chA, _ = beginReg(t, h, "invite", tokA)
	code, out = postJSONWithCookie(t, h, "POST", "/api/passkeys", gCookie, withAtt(map[string]any{"name": "x"},
		attestChallenge(t, chA, key, "cred-x_-", softkey.RegOptions{})))
	if code != 403 || out["error"] != "bad_challenge" {
		t.Fatalf("invite challenge at add: %d %v", code, out)
	}

	// An add challenge of one session does not work in another session of
	// the same person.
	cookie2 := signinSoftPasskeyWithCredential(t, env, h, gracieKey(t, env), "cred-gracie-")
	_, chG, _ := beginReg(t, h, "add", gCookie)
	code, out = postJSONWithCookie(t, h, "POST", "/api/passkeys", cookie2, withAtt(map[string]any{"name": "x"},
		attestChallenge(t, chG, key, "cred-x_-", softkey.RegOptions{})))
	if code != 403 || out["error"] != "bad_challenge" {
		t.Fatalf("other session: %d %v", code, out)
	}
}

// A challenge that is not used within five minutes is gone.
func TestRegistrationChallengeExpires(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	now := time.Now()
	env.srv.SetNow(func() time.Time { return now })
	_, key, _ := softkey.NewEd25519()
	_, ch, _ := beginReg(t, h, "bootstrap", env.regToken)
	now = now.Add(5*time.Minute + time.Second)
	code, out := env.post(t, h, "POST", "/api/register", "", withAtt(map[string]any{"token": env.regToken, "name": "late"},
		attestChallenge(t, ch, key, "cred-late-_-", softkey.RegOptions{})))
	if code != 403 || out["error"] != "bad_challenge" {
		t.Fatalf("expired: %d %v", code, out)
	}
}

// A new begin replaces the previous challenge of the same scope, so asking
// many times keeps one challenge and cannot push out anybody else's.
func TestRegistrationChallengeOnePerScope(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	gCookie := gracieCookie(t, env, h)
	tok := newInviteToken(t, env, "carol")
	_, key, _ := softkey.NewEd25519()

	// Carol's invite challenge, then gracie asks for 500 add challenges:
	// more than the store holds.
	_, carolCh, _ := beginReg(t, h, "invite", tok)
	var first, last string
	for i := 0; i < 500; i++ {
		code, c, out := beginReg(t, h, "add", gCookie)
		if code != 200 {
			t.Fatalf("begin %d: %d %v", i, code, out)
		}
		if i == 0 {
			first = c
		}
		last = c
	}
	// Gracie's earlier challenge was replaced; his latest one works.
	code, out := postJSONWithCookie(t, h, "POST", "/api/passkeys", gCookie, withAtt(map[string]any{"name": "old"},
		attestChallenge(t, first, key, "cred-g-first", softkey.RegOptions{})))
	if code != 403 || out["error"] != "bad_challenge" {
		t.Fatalf("a replaced challenge still worked: %d %v", code, out)
	}
	_, key2, _ := softkey.NewEd25519()
	code, out = postJSONWithCookie(t, h, "POST", "/api/passkeys", gCookie, withAtt(map[string]any{"name": "new"},
		attestChallenge(t, last, key2, "cred-g-last-", softkey.RegOptions{})))
	if code != 200 {
		t.Fatalf("latest challenge: %d %v", code, out)
	}
	// Carol's challenge survived gracie's 500 begins.
	_, key3, _ := softkey.NewEd25519()
	code, out = env.post(t, h, "POST", "/api/invites/redeem", "", withAtt(map[string]any{"token": tok, "name": "carol phone"},
		attestChallenge(t, carolCh, key3, "cred-carol-_", softkey.RegOptions{})))
	if code != 200 {
		t.Fatalf("another person's begins pushed out carol's challenge: %d %v", code, out)
	}
}

// The begin steps refuse what the registration would refuse.
func TestRegistrationBeginRefusals(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	if code, _, out := beginReg(t, h, "bootstrap", "wrong"); code != 403 || out["error"] != "bad_token" {
		t.Fatalf("bootstrap bad token: %d %v", code, out)
	}
	if code, _, out := beginReg(t, h, "invite", "nope"); code != 403 || out["error"] != "bad_invite" {
		t.Fatalf("invite: %d %v", code, out)
	}
	if code, _, _ := beginReg(t, h, "add", "no-session"); code != 401 {
		t.Fatalf("add without a session: %d", code)
	}
	reg := registerSoftPasskey(t, env, h, "cred-first_-")
	_ = reg
	if code, _, out := beginReg(t, h, "bootstrap", env.regToken); code != 403 || out["error"] != "bootstrap_closed" {
		t.Fatalf("bootstrap after setup: %d %v", code, out)
	}
}

// beginReg runs the begin step of a registration flow and returns the
// challenge. kind is "bootstrap" (ctx is the setup token), "invite" (ctx is
// the invite token) or "add" (ctx is the session cookie value).
func beginReg(t *testing.T, h http.Handler, kind, ctx string) (int, string, map[string]any) {
	t.Helper()
	var req *http.Request
	switch kind {
	case "bootstrap":
		req = httptest.NewRequest("POST", "/api/register/begin", strings.NewReader(`{"token":"`+ctx+`"}`))
	case "invite":
		req = httptest.NewRequest("POST", "/api/invites/redeem/begin", strings.NewReader(`{"token":"`+ctx+`"}`))
	case "add":
		req = httptest.NewRequest("POST", "/api/passkeys/begin", strings.NewReader(`{}`))
		req.Header.Set("X-Aja", "1")
		req.AddCookie(&http.Cookie{Name: "aja_session", Value: ctx})
	default:
		t.Fatalf("beginReg: kind %q", kind)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	c, _ := out["challenge"].(string)
	return rec.Code, c, out
}

// attestOpts is attest with registration options (to build a bad one).
func attestOpts(t *testing.T, h http.Handler, kind, ctx string, key any, credID string, o softkey.RegOptions) map[string]any {
	t.Helper()
	code, c, _ := beginReg(t, h, kind, ctx)
	if code != http.StatusOK {
		// No challenge was issued (the flow refuses first). Send the
		// registration over one nobody issued, so the refusal of the flow,
		// which comes before the challenge check, is what the test sees.
		c = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	}
	return attestChallenge(t, c, key, credID, o)
}

// attestChallenge builds the attestation fields over a given challenge.
func attestChallenge(t *testing.T, challenge string, key any, credID string, o softkey.RegOptions) map[string]any {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(challenge)
	if err != nil {
		t.Fatal(err)
	}
	r := softkey.Register(key, credID, raw, testOrigin, testRPID, o)
	return map[string]any{"client_data_json": r.ClientDataJSON, "attestation_object": r.AttestationObject}
}

// attest does the begin step and returns the attestation fields of a real
// registration of key under credID.
func attest(t *testing.T, h http.Handler, kind, ctx string, key any, credID string) map[string]any {
	t.Helper()
	return attestOpts(t, h, kind, ctx, key, credID, softkey.RegOptions{})
}

// withAtt adds the attestation fields to a registration body.
func withAtt(base, att map[string]any) map[string]any {
	for k, v := range att {
		base[k] = v
	}
	return base
}

// attJSON is withAtt as the JSON text of the body.
func attJSON(t *testing.T, base, att map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(withAtt(base, att))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// freshKey makes a new Ed25519 key for a registration.
func freshKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// canonID pads a credential id label to canonical base64url text, which
// registration needs (the id is stored as the encoding of its bytes).
func canonID(label string) string {
	return label + map[int]string{0: "", 1: "-_-", 2: "_-", 3: "-"}[len(label)%4]
}
