package server_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// 0.3.24: who is notified, per event. Approval needed goes to every person
// who can approve the request; a join request and a pause go to the owners.

// recipientsWaitPosts waits until the capture holds n POSTs, lets a stray one
// arrive, and returns the topics of the POSTs after the first `from`.
func recipientsWaitPosts(t *testing.T, c *ntfyCapture, from, n int) []string {
	t.Helper()
	c.assertCount(t, n, 3*time.Second)
	time.Sleep(300 * time.Millisecond)
	urls, _ := c.assertCount(t, n, time.Second)
	return urls[from:]
}

func recipientsSet(topics []string) map[string]bool {
	m := map[string]bool{}
	for _, u := range topics {
		m[strings.TrimPrefix(u, "/")] = true
	}
	return m
}

func recipientsExpect(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	m := recipientsSet(got)
	if len(got) != len(want) || len(m) != len(want) {
		t.Fatalf("%s: POSTs to %v, want exactly %v", what, got, want)
	}
	for _, w := range want {
		if !m[w] {
			t.Fatalf("%s: POSTs to %v, want exactly %v", what, got, want)
		}
	}
}

// TestNotifyRecipientsApproverVersusOwner: in the policy gracie (owner),
// alice (admin) and bob (member) are all approvers of the rule. An approval
// notice reaches all three; a join request and a pause reach the owner only.
func TestNotifyRecipientsApproverVersusOwner(t *testing.T) {
	ntfy := newNTFYCapture()
	defer ntfy.close()
	e := setupAgentAdminServerWith(t, func(cfg map[string]any) {
		cfg["ntfy"] = map[string]any{"allowed_hosts": []string{ntfyHostOf(t, ntfy.url())}}
	})
	for _, p := range []string{"gracie", "alice", "bob"} {
		e.srv.SetNotifyPrefForTest(p, ntfy.url(), p, "")
	}

	// Approval needed: every eligible approver.
	body := charterMustJSON(t, map[string]any{"host": "web1", "login": "deploy", "public_key": newAgentPubLine(t), "ttl_seconds": 600, "command": "echo hi", "reason": "r"})
	req := httptest.NewRequest("POST", "/api/requests", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer assistant-8")
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create request: %d %s", rec.Code, rec.Body.String())
	}
	recipientsExpect(t, "approval needed", recipientsWaitPosts(t, ntfy, 0, 3), "gracie", "alice", "bob")

	// Join request: the owner only.
	if code, out := enrollPost(t, e.h, "10.7.0.1", enrollBody("helper", "helper-r24")); code != 202 {
		t.Fatalf("enroll: %d %v", code, out)
	}
	recipientsExpect(t, "join request", recipientsWaitPosts(t, ntfy, 3, 4), "gracie")

	// Pause (by a member): the owner only.
	member := &pauseCtl{t, e.h, e.memberCookie, e.member}
	if code, out := member.pause("r24"); code != 200 {
		t.Fatalf("pause: %d %v", code, out)
	}
	recipientsExpect(t, "pause", recipientsWaitPosts(t, ntfy, 4, 5), "gracie")
}
