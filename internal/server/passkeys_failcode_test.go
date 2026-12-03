// Tests that a passkey failure code comes from its own request only: a
// counter refusal for one person must not change the answer to another
// person's failed decision.

package server_test

import (
	"crypto/sha256"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/passkey/softkey"
)

// counterAssert is siteAssert with the authenticator's signature counter set.
func counterAssert(reg *softPasskey, doc []byte, counter uint32) map[string]any {
	a := siteAssert(reg, doc)
	digest := sha256.Sum256(doc)
	res := softkey.AssertCounter(reg.priv, reg.spki, -8, reg.credID, digest[:], testOrigin, testRPID, 0x05, counter)
	a["authenticator_data"] = res.AuthenticatorData
	a["client_data_json"] = res.ClientDataJSON
	a["signature"] = res.Signature
	return a
}

func wantCode(t *testing.T, what string, code int, out map[string]any, status int, want string) {
	t.Helper()
	if code != status || out["error"] != want {
		t.Errorf("%s: %d %v, want %d %s", what, code, out, status, want)
	}
}

// TestPasskeyFailCodeNotStale: after a regressed-counter refusal for one
// person, another person's failed resume, pause and site webhook add answer
// "passkey", not a counter code.
func TestPasskeyFailCodeNotStale(t *testing.T) {
	e := setupAgentsServer(t)
	now := time.Now()
	e.srv.SetNow(func() time.Time { return now })
	t.Cleanup(func() { e.srv.SetNow(time.Now) })
	unknown := func(doc []byte) map[string]any {
		a := e.docAssertionCounter(t, e.owner, doc, 1)
		a["credential_id"] = "no-such-credential"
		return a
	}

	// The owner is refused with a regressed counter (a recent one).
	e.suspend(t, "assistant")
	doc := e.resumeDoc(t, "assistant")
	if code, out := e.resume(t, "assistant", e.docAssertionCounter(t, e.owner, doc, 5)); code != 200 {
		t.Fatalf("counter 5: %d %v", code, out)
	}
	e.suspend(t, "assistant")
	doc = e.resumeDoc(t, "assistant")
	code, out := e.resume(t, "assistant", e.docAssertionCounter(t, e.owner, doc, 4))
	wantCode(t, "owner regressed resume", code, out, 403, "passkey_counter")

	// A member's resume (not an owner) and her pause with an unknown
	// credential id are plain passkey failures.
	code, out, _ = e.sessionPost(t, e.memberCookie, "/api/agents/assistant/resume", e.docAssertionCounter(t, e.member, doc, 1))
	wantCode(t, "member resume (not an owner)", code, out, 403, "passkey")
	pdoc := pauseDocBytes("pause", 0, "x", 0)
	body := unknown(pdoc)
	body["reason"] = "x"
	code, out, _ = e.sessionPost(t, e.memberCookie, "/api/pause", body)
	wantCode(t, "member pause, unknown credential", code, out, 403, "passkey")

	// The other way round: a member is refused with a regressed counter on
	// pause, then the owner's resume with an unknown credential id.
	body = e.docAssertionCounter(t, e.member, pdoc, 7)
	body["reason"] = "x"
	if code, out, _ = e.sessionPost(t, e.memberCookie, "/api/pause", body); code != 200 {
		t.Fatalf("member pause counter 7: %d %v", code, out)
	}
	code, out, _ = e.sessionPost(t, e.ownerCookie, "/api/pause/resume", e.docAssertionCounter(t, e.owner, pauseDocBytes("resume", 1, "", now.Unix()), 6))
	if code != 200 {
		t.Fatalf("owner lifts the pause: %d %v", code, out)
	}
	// The member used their one pause: an owner clears the flag.
	_, _, clearDoc := enrollSessionReq(t, e.h, e.ownerCookie, "GET", "/api/people/alice/pause-flag/decision-document", nil)
	if code, out, _ = e.sessionPost(t, e.ownerCookie, "/api/people/alice/pause-flag/clear", e.docAssertionCounter(t, e.owner, clearDoc, 8)); code != 200 {
		t.Fatalf("clear the pause flag: %d %v", code, out)
	}
	body = e.docAssertionCounter(t, e.member, pauseDocBytes("pause", 2, "x", 0), 6)
	body["reason"] = "x"
	code, out, _ = e.sessionPost(t, e.memberCookie, "/api/pause", body)
	wantCode(t, "member regressed pause", code, out, 403, "passkey_counter")
	code, out = e.resume(t, "assistant", unknown(doc))
	wantCode(t, "owner agent resume, unknown credential", code, out, 403, "passkey")
}
