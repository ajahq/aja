// Tests for POST /api/site/webhooks/check: the URL pre-check the Site page
// calls before it asks for the passkey.

package server_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestSiteWebhookCheckMatchesAdd: the check gives the same answer as add for
// every URL rule, answers {"ok":true} for a good URL, and never echoes or logs
// the URL.
func TestSiteWebhookCheckMatchesAdd(t *testing.T) {
	e := setupSite(t, func(cfg map[string]any) {
		cfg["site_webhook_allowed_hosts"] = []string{"loki.lan"}
	})
	urls := []string{
		"http://hooks.example.com/x",
		"http://loki.lan:3100/loki/api/v1/push",
		"https://hooks.slack.com/services/T0/B0/" + siteSecret,
		"https://127.0.0.1/x",
		"https://localhost/x",
		"https://10.1.2.3/x",
		"https://169.254.169.254/latest/meta-data",
		"https://[::1]/x",
		"ftp://hooks.example.com/x",
		"https:///x",
		"https://user:pass@hooks.example.com/x",
		"https://hooks.example.com/a b",
		"",
	}
	for i, raw := range urls {
		addCode, addOut, _ := e.add(t, fmt.Sprintf("n%d", i), "slack", raw, nil)
		code, out, body := e.req(t, e.ownerC, "POST", "/api/site/webhooks/check", map[string]any{"url": raw})
		if addCode == 200 {
			if code != 200 || out["ok"] != true {
				t.Errorf("%q: check %d %s, want 200 ok", raw, code, body)
			}
		} else if code != addCode || out["error"] != addOut["error"] {
			t.Errorf("%q: check %d %v, add %d %v", raw, code, out["error"], addCode, addOut["error"])
		}
		if strings.Contains(string(body), siteSecret) {
			t.Errorf("%q: the answer echoes the URL: %s", raw, body)
		}
	}
	if strings.Contains(e.logs.String(), siteSecret) {
		t.Errorf("the log holds the URL:\n%s", e.logs.String())
	}
}

// TestSiteWebhookCheckResolvesName: a host name whose addresses are all
// private is refused before the passkey; one with a public address is not;
// an allowed host is not resolved. The check connects to nothing.
func TestSiteWebhookCheckResolvesName(t *testing.T) {
	e := setupSite(t, func(cfg map[string]any) {
		cfg["site_webhook_allowed_hosts"] = []string{"loki.lan"}
	})
	var mu sync.Mutex
	asked := map[string]int{}
	e.srv.SetSiteLookupForTest(func(ctx context.Context, host string) ([]netip.Addr, error) {
		mu.Lock()
		asked[host]++
		mu.Unlock()
		switch host {
		case "internal.example.test":
			return []netip.Addr{netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("127.0.0.1")}, nil
		case "gone.example.test":
			return nil, fmt.Errorf("no such host")
		}
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	})
	check := func(raw string) (int, map[string]any) {
		code, out, _ := e.req(t, e.ownerC, "POST", "/api/site/webhooks/check", map[string]any{"url": raw})
		return code, out
	}
	if code, out := check("https://internal.example.test/hook"); code != 400 || out["error"] != "blocked_address" {
		t.Errorf("private name: %d %v, want 400 blocked_address", code, out)
	}
	if code, out := check("https://public.example.test/hook"); code != 200 || out["ok"] != true {
		t.Errorf("public name: %d %v, want 200 ok", code, out)
	}
	if code, out := check("https://gone.example.test/hook"); code != 200 || out["ok"] != true {
		t.Errorf("unresolved name: %d %v, want 200 ok", code, out)
	}
	if code, out := check("https://loki.lan/hook"); code != 200 || out["ok"] != true {
		t.Errorf("allowed host: %d %v, want 200 ok", code, out)
	}
	mu.Lock()
	defer mu.Unlock()
	if asked["loki.lan"] != 0 {
		t.Error("an allowed host was resolved")
	}
	if asked["internal.example.test"] != 1 {
		t.Errorf("internal name resolved %d times, want 1", asked["internal.example.test"])
	}
}

// TestSiteWebhookCheckAccessAndRate: admin and above only (a member gets 403,
// no session 401, no X-Aja header 403 csrf), and 20 checks a minute per person.
func TestSiteWebhookCheckAccessAndRate(t *testing.T) {
	e := setupSite(t, nil)
	body := map[string]any{"url": "https://hooks.slack.com/x"}
	if code, out, _ := e.req(t, e.memberC, "POST", "/api/site/webhooks/check", body); code != 403 || out["error"] != "not_an_admin" {
		t.Errorf("member: %d %v, want 403 not_an_admin", code, out)
	}
	if code, _, _ := e.req(t, "", "POST", "/api/site/webhooks/check", body); code != 401 {
		t.Errorf("no session: %d, want 401", code)
	}
	req := httptest.NewRequest("POST", "/api/site/webhooks/check", strings.NewReader(`{"url":"https://hooks.slack.com/x"}`))
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: e.adminC})
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != 403 || !strings.Contains(rec.Body.String(), "csrf") {
		t.Errorf("no X-Aja: %d %s, want 403 csrf", rec.Code, rec.Body.String())
	}
	for i := 0; i < 20; i++ {
		if code, _, raw := e.req(t, e.adminC, "POST", "/api/site/webhooks/check", body); code != 200 {
			t.Fatalf("check %d: %d %s", i+1, code, raw)
		}
	}
	if code, out, _ := e.req(t, e.adminC, "POST", "/api/site/webhooks/check", body); code != 429 || out["error"] != "rate_limited" {
		t.Errorf("21st check: %d %v, want 429 rate_limited", code, out)
	}
	// The limit is per person.
	if code, _, _ := e.req(t, e.ownerC, "POST", "/api/site/webhooks/check", body); code != 200 {
		t.Errorf("owner after the admin's limit: %d, want 200", code)
	}
}

// TestSiteWebhookFailCodeNotStale: the same for a site webhook add.
func TestSiteWebhookFailCodeNotStale(t *testing.T) {
	e := setupSite(t, nil)
	add := func(cookie, name string, assert func(doc []byte) map[string]any) (int, map[string]any) {
		q := url.Values{"action": {"add"}, "name": {name}, "format": {"json"}, "url_sha256": {sha256Hex("https://example.com/h")}}
		code, _, doc := e.req(t, cookie, "GET", "/api/site/webhooks/decision-document?"+q.Encode(), nil)
		if code != 200 {
			t.Fatalf("document: %d %s", code, doc)
		}
		code, out, _ := e.req(t, cookie, "POST", "/api/site/webhooks", map[string]any{
			"name": name, "format": "json", "url": "https://example.com/h", "assertion": assert(doc),
		})
		return code, out
	}
	// The owner is refused with a regressed counter: counter 9, then 8.
	if code, out := add(e.ownerC, "hook1", func(d []byte) map[string]any { return counterAssert(e.owner, d, 9) }); code != 200 {
		t.Fatalf("owner add counter 9: %d %v", code, out)
	}
	code, out := add(e.ownerC, "hook2", func(d []byte) map[string]any { return counterAssert(e.owner, d, 8) })
	wantCode(t, "owner regressed add", code, out, 403, "passkey_counter")
	// The admin's add with an unknown credential id.
	code, out = add(e.adminC, "hook3", func(d []byte) map[string]any {
		a := counterAssert(e.admin, d, 1)
		a["credential_id"] = "no-such-credential"
		return a
	})
	wantCode(t, "admin add, unknown credential", code, out, 403, "passkey")
}

// TestSiteCheckRateNotSharedWithIPMap: heavy use of the per-IP limiter does
// not reset or evict the URL check limit of a person.
func TestSiteCheckRateNotSharedWithIPMap(t *testing.T) {
	e := setupSite(t, nil)
	now := time.Now()
	e.srv.SetNow(func() time.Time { return now })
	t.Cleanup(func() { e.srv.SetNow(time.Now) })
	check := func() int {
		code, _, _ := e.req(t, e.ownerC, "POST", "/api/site/webhooks/check", map[string]any{"url": "https://example.com/h"})
		return code
	}
	for i := 0; i < 20; i++ {
		if code := check(); code != 200 {
			t.Fatalf("check %d: %d", i, code)
		}
	}
	if code := check(); code != 429 {
		t.Fatalf("21st check: %d, want 429", code)
	}
	// More than the 1000 IPs the shared map keeps, then more.
	for i := 0; i < 1200; i++ {
		e.srv.AllowRateForTest(fmt.Sprintf("10.1.%d.%d", i/250, i%250))
	}
	if code := check(); code != 429 {
		t.Errorf("check after IP-map traffic: %d, want 429 (limit must survive)", code)
	}
}

// TestSiteCheckIsLogged: each URL check logs the person and the verdict,
// never the URL or the host.
func TestSiteCheckIsLogged(t *testing.T) {
	e := setupSite(t, nil)
	for _, raw := range []string{"https://secret-host.example.com/tok", "http://secret-host.example.com/tok"} {
		e.req(t, e.ownerC, "POST", "/api/site/webhooks/check", map[string]any{"url": raw})
	}
	logs := e.logs.String()
	if !strings.Contains(logs, "site webhook url checked") || !strings.Contains(logs, "verdict=ok") || !strings.Contains(logs, "person=") {
		t.Errorf("no check log line with person and verdict: %s", logs)
	}
	if strings.Contains(logs, "secret-host") || strings.Contains(logs, "/tok") {
		t.Errorf("the check log has the URL: %s", logs)
	}
}
