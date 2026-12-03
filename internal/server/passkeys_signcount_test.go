package server_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"github.com/ajahq/aja/internal/passkey/softkey"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Tests for the passkey hardening: a resume signature is bound to one
// suspension (a random suspension id, not a 1-second timestamp), and the
// WebAuthn signature counter is enforced by the server's live decisions and
// sign-ins (clone detection).

// docAssertionCounter is docAssertion with the authenticator's signature
// counter set.
func (e *agentsEnv) docAssertionCounter(t *testing.T, reg *softPasskey, doc []byte, counter uint32) map[string]any {
	t.Helper()
	digest := sha256.Sum256(doc)
	res := softkey.AssertCounter(reg.priv, reg.spki, -8, reg.credID, digest[:], testOrigin, testRPID, 0x05, counter)
	return map[string]any{
		"credential_id":      res.CredentialID,
		"client_data_json":   res.ClientDataJSON,
		"authenticator_data": res.AuthenticatorData,
		"signature":          res.Signature,
	}
}

func (e *agentsEnv) dir() string { return filepath.Dir(e.auditFile) }

// storedSignCount reads the sign_count of a credential from the passkeys file.
func (e *agentsEnv) storedSignCount(t *testing.T, credID string) uint32 {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(e.dir(), "passkeys.json"))
	if err != nil {
		t.Fatal(err)
	}
	var pks []struct {
		CredentialID string `json:"credential_id"`
		SignCount    uint32 `json:"sign_count"`
	}
	if err := json.Unmarshal(raw, &pks); err != nil {
		t.Fatal(err)
	}
	for _, p := range pks {
		if p.CredentialID == credID {
			return p.SignCount
		}
	}
	t.Fatalf("credential %s not in the passkeys file", credID)
	return 0
}

// counterEvents returns the passkey_counter_replayed and
// passkey_counter_regressed audit events.
func (e *agentsEnv) counterEvents(t *testing.T) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(e.auditFile)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var ev map[string]any
		if json.Unmarshal([]byte(line), &ev) == nil && (ev["event"] == "passkey_counter_regressed" || ev["event"] == "passkey_counter_replayed") {
			out = append(out, ev)
		}
	}
	return out
}

func (e *agentsEnv) suspend(t *testing.T, name string) {
	t.Helper()
	code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/"+name+"/suspend", map[string]any{"reason": "test"})
	if code != 200 {
		t.Fatalf("suspend %s: %d %v", name, code, out)
	}
}

func (e *agentsEnv) resumeDoc(t *testing.T, name string) []byte {
	t.Helper()
	code, doc := e.fetchDocument(t, e.ownerCookie, "/api/agents/decision-document?name="+name+"&action=resume")
	if code != 200 {
		t.Fatalf("resume document %s: %d", name, code)
	}
	return doc
}

func (e *agentsEnv) resume(t *testing.T, name string, assertion map[string]any) (int, map[string]any) {
	t.Helper()
	code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/"+name+"/resume", assertion)
	return code, out
}

// TestResumeAssertionBoundToOneSuspension: a resume assertion captured for
// one suspension is refused after resume then re-suspend, even inside the
// same second (the clock is frozen), for an enrolled and a config agent.
func TestResumeAssertionBoundToOneSuspension(t *testing.T) {
	for _, name := range []string{"helper", "assistant"} {
		t.Run(name, func(t *testing.T) {
			e := setupAgentsServer(t)
			if name == "helper" {
				e.enrollAgent(t, "helper", "helper-6")
			}
			frozen := time.Now()
			e.srv.SetNow(func() time.Time { return frozen })
			t.Cleanup(func() { e.srv.SetNow(time.Now) })

			e.suspend(t, name)
			doc1 := e.resumeDoc(t, name)
			var d map[string]any
			if err := json.Unmarshal(doc1, &d); err != nil {
				t.Fatal(err)
			}
			if id, _ := d["suspension_id"].(string); !strings.HasPrefix(id, "sus_") || len(id) != 4+26 {
				t.Errorf("suspension_id = %q", d["suspension_id"])
			}
			if _, ok := d["suspended_at"]; !ok {
				t.Error("suspended_at (display) is gone from the document")
			}
			// Both are enrolled agents (the 0.3 config agents were enrolled at
			// the first start): the document names the enrollment.
			if _, hasEnr := d["enrollment_id"]; !hasEnr {
				t.Errorf("enrollment_id missing for %s", name)
			}
			captured := signDoc(t, e.owner, doc1)
			if code, out := e.resume(t, name, captured); code != 200 {
				t.Fatalf("resume: %d %v", code, out)
			}

			// Same second, suspended again: the captured assertion is dead.
			e.suspend(t, name)
			doc2 := e.resumeDoc(t, name)
			if string(doc1) == string(doc2) {
				t.Fatal("two suspensions in one second produce the same resume document")
			}
			if code, out := e.resume(t, name, captured); code != 403 || out["error"] != "passkey" {
				t.Fatalf("replayed resume assertion: %d %v, want 403 passkey", code, out)
			}
			if code, _ := e.agentCall(t, "POST", "/api/requests", map[string]string{"helper": "helper-6", "assistant": "assistant-6"}[name]); code != 401 {
				t.Errorf("agent is not still suspended: %d", code)
			}
			if code, out := e.resume(t, name, signDoc(t, e.owner, doc2)); code != 200 {
				t.Fatalf("fresh resume: %d %v", code, out)
			}
		})
	}
}

// TestSignCountEnforcedOnDecision: a rising counter is accepted and stored;
// an equal or lower one is refused with 403 passkey and audited, nothing is
// applied; a jump (not +1) is fine; 0 after a stored value is a regression.
func TestSignCountEnforcedOnDecision(t *testing.T) {
	e := setupAgentsServer(t)
	cred := e.owner.credID
	e.suspend(t, "assistant")
	doc := e.resumeDoc(t, "assistant")

	if got := e.storedSignCount(t, cred); got != 0 {
		t.Fatalf("fresh passkey sign_count = %d", got)
	}
	if code, out := e.resume(t, "assistant", e.docAssertionCounter(t, e.owner, doc, 5)); code != 200 {
		t.Fatalf("counter 5: %d %v", code, out)
	}
	if got := e.storedSignCount(t, cred); got != 5 {
		t.Errorf("stored sign_count = %d, want 5", got)
	}

	e.suspend(t, "assistant")
	doc = e.resumeDoc(t, "assistant")
	for _, bad := range []uint32{5, 4, 0} {
		code, out := e.resume(t, "assistant", e.docAssertionCounter(t, e.owner, doc, bad))
		// An equal counter is a replay (suspect); a lower one right after the
		// store is the likely same-moment race (passkey_counter).
		wantCode := "passkey_counter"
		if bad == 5 {
			wantCode = "passkey_counter_suspect"
		}
		if code != 403 || out["error"] != wantCode {
			t.Errorf("counter %d after 5: %d %v, want 403 %s", bad, code, out, wantCode)
		}
		if got := e.storedSignCount(t, cred); got != 5 {
			t.Errorf("stored sign_count moved to %d by a refused assertion", got)
		}
	}
	if code, _ := e.agentCall(t, "POST", "/api/requests", "assistant-6"); code != 401 {
		t.Errorf("a refused regression resumed the agent: %d", code)
	}
	evs := e.counterEvents(t)
	if len(evs) != 3 {
		t.Fatalf("%d counter events, want 3: %v", len(evs), evs)
	}
	// seen == stored is a replay; seen < stored (also 0) is a regression.
	wantEvent := []string{"passkey_counter_replayed", "passkey_counter_regressed", "passkey_counter_regressed"}
	for i, ev := range evs {
		if ev["event"] != wantEvent[i] || ev["credential_name"] == nil || ev["stored_counter"] != float64(5) || ev["seen_counter"] == nil {
			t.Errorf("event %d = %v, want %s with credential_name, stored 5 and seen_counter", i, ev, wantEvent[i])
		}
	}

	// A jump is fine: never stored+1.
	if code, out := e.resume(t, "assistant", e.docAssertionCounter(t, e.owner, doc, 1000)); code != 200 {
		t.Fatalf("counter 1000: %d %v", code, out)
	}
	if got := e.storedSignCount(t, cred); got != 1000 {
		t.Errorf("stored sign_count = %d, want 1000", got)
	}
}

// TestSignCountZeroSkipped: a passkey that reports 0 (synced) is never
// refused and nothing is stored.
func TestSignCountZeroSkipped(t *testing.T) {
	e := setupAgentsServer(t)
	for i := 0; i < 3; i++ {
		e.suspend(t, "assistant")
		doc := e.resumeDoc(t, "assistant")
		if code, out := e.resume(t, "assistant", e.docAssertionCounter(t, e.owner, doc, 0)); code != 200 {
			t.Fatalf("round %d: %d %v", i, code, out)
		}
	}
	if got := e.storedSignCount(t, e.owner.credID); got != 0 {
		t.Errorf("sign_count = %d, want 0", got)
	}
	raw, _ := os.ReadFile(filepath.Join(e.dir(), "passkeys.json"))
	if strings.Contains(string(raw), "sign_count") {
		t.Errorf("sign_count written for a counter-less passkey: %s", raw)
	}
	if n := len(e.counterEvents(t)); n != 0 {
		t.Errorf("%d regression events for 0/0", n)
	}
}

// signinWithCounter is a sign-in finish with the given counter; it returns the
// status code of /api/signin/finish.
func signinWithCounter(t *testing.T, h http.Handler, reg *softPasskey, counter uint32) int {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/signin/begin", nil))
	var begin struct {
		Nonce string `json:"nonce"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &begin); err != nil || begin.Nonce == "" {
		t.Fatalf("signin begin: %d %s", rec.Code, rec.Body.String())
	}
	nb, _ := base64.RawURLEncoding.DecodeString(begin.Nonce)
	challenge := sha256.Sum256(append(append([]byte("aja-poc signin"), 0x00), nb...))
	res := softkey.AssertCounter(reg.priv, reg.spki, -8, reg.credID, challenge[:], testOrigin, testRPID, 0x05, counter)
	raw, _ := json.Marshal(map[string]any{
		"nonce": begin.Nonce, "credential_id": res.CredentialID, "client_data_json": res.ClientDataJSON,
		"authenticator_data": res.AuthenticatorData, "signature": res.Signature,
	})
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest("POST", "/api/signin/finish", strings.NewReader(string(raw))))
	return rec2.Code
}

// TestSignCountEnforcedOnSignin: the sign-in path enforces the counter too.
func TestSignCountEnforcedOnSignin(t *testing.T) {
	e := setupAgentsServer(t)
	if code := signinWithCounter(t, e.h, e.owner, 3); code != 200 {
		t.Fatalf("counter 3: %d", code)
	}
	if got := e.storedSignCount(t, e.owner.credID); got != 3 {
		t.Errorf("stored = %d, want 3", got)
	}
	for _, bad := range []uint32{3, 2} {
		if code := signinWithCounter(t, e.h, e.owner, bad); code != 403 {
			t.Errorf("sign-in with counter %d: %d, want 403", bad, code)
		}
	}
	if n := len(e.counterEvents(t)); n != 2 {
		t.Errorf("%d regression events, want 2", n)
	}
	if code := signinWithCounter(t, e.h, e.owner, 4); code != 200 {
		t.Errorf("counter 4: %d", code)
	}
}

// TestSignCountConcurrentSameCounter: many concurrent sign-ins by one key
// with the same counter let exactly one through (run with -race).
func TestSignCountConcurrentSameCounter(t *testing.T) {
	e := setupAgentsServer(t)
	const n = 16
	var ok atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if signinWithCounter(t, e.h, e.owner, 9) == 200 {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 1 {
		t.Errorf("%d concurrent sign-ins with one counter succeeded, want 1", ok.Load())
	}
	if got := e.storedSignCount(t, e.owner.credID); got != 9 {
		t.Errorf("stored = %d, want 9", got)
	}
}

// TestSignCountConcurrentRising: concurrent sign-ins with distinct rising
// counters leave the stored value at the highest accepted one.
func TestSignCountConcurrentRising(t *testing.T) {
	e := setupAgentsServer(t)
	const n = 16
	var mu sync.Mutex
	var best uint32
	var wg sync.WaitGroup
	for i := 1; i <= n; i++ {
		wg.Add(1)
		go func(c uint32) {
			defer wg.Done()
			if signinWithCounter(t, e.h, e.owner, c) == 200 {
				mu.Lock()
				if c > best {
					best = c
				}
				mu.Unlock()
			}
		}(uint32(i * 10))
	}
	wg.Wait()
	if best == 0 {
		t.Fatal("no sign-in accepted")
	}
	if got := e.storedSignCount(t, e.owner.credID); got != best {
		t.Errorf("stored = %d, highest accepted = %d", got, best)
	}
}

// TestSignCountRecentHint: a regression right after the stored counter was
// raised (two approvals in flight from one key) is marked recent; one long
// after is not. The refusal carries the passkey_counter code.
func TestSignCountRecentHint(t *testing.T) {
	e := setupAgentsServer(t)
	now := time.Now()
	e.srv.SetNow(func() time.Time { return now })
	t.Cleanup(func() { e.srv.SetNow(time.Now) })

	e.suspend(t, "assistant")
	doc := e.resumeDoc(t, "assistant")
	if code, out := e.resume(t, "assistant", e.docAssertionCounter(t, e.owner, doc, 11)); code != 200 {
		t.Fatalf("counter 11: %d %v", code, out)
	}
	// The older assertion (counter 10) arrives second.
	e.suspend(t, "assistant")
	doc = e.resumeDoc(t, "assistant")
	now = now.Add(5 * time.Second)
	if code, out := e.resume(t, "assistant", e.docAssertionCounter(t, e.owner, doc, 10)); code != 403 || out["error"] != "passkey_counter" {
		t.Fatalf("counter 10 after 11: %d %v", code, out)
	}
	now = now.Add(60 * time.Second)
	if code, out := e.resume(t, "assistant", e.docAssertionCounter(t, e.owner, doc, 9)); code != 403 || out["error"] != "passkey_counter_suspect" {
		t.Fatalf("counter 9 (not recent): %d %v, want 403 passkey_counter_suspect", code, out)
	}
	evs := e.counterEvents(t)
	if len(evs) != 2 {
		t.Fatalf("%d events, want 2: %v", len(evs), evs)
	}
	if evs[0]["event"] != "passkey_counter_regressed" || evs[0]["recent"] != true {
		t.Errorf("first event = %v, want regressed with recent=true", evs[0])
	}
	if evs[1]["event"] != "passkey_counter_regressed" || evs[1]["recent"] != nil {
		t.Errorf("late event = %v, want regressed without recent", evs[1])
	}
}
