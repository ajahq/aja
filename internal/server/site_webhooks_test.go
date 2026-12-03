// Tests for the webhooks set in Site settings: the API (admin only, passkey
// over a document that never holds the URL), the secrecy of the URL, the
// address guard, the hot swap of the dispatcher, persistence and the
// attention count.

package server_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/passkey/softkey"
	"github.com/ajahq/aja/internal/server"
)

// siteSecret is the path of every test webhook URL. It stands for the part of
// a Slack URL that is a credential, and it must never be echoed.
const siteSecret = "T0KEN-SECRET-PATH-9f3a"

const sitePolicyText = `group "ops" {
  members = ["gracie", "alice", "bob"]
}

roles {
  owners = ["gracie"]
  admins = ["alice"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-access" {
  agents = ["*"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`

// siteEnv is a server with an owner (gracie), an admin (alice) and a member
// (bob), each with a passkey and a session.
type siteEnv struct {
	srv     *server.Server
	h       http.Handler
	dir     string
	cfgPath string
	logs    *syncBuf
	owner   *softPasskey
	admin   *softPasskey
	member  *softPasskey
	ownerC  string
	adminC  string
	memberC string
}

// syncBuf is a goroutine-safe log buffer.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// setupSite builds the env. mutate edits the config map (allowed hosts,
// config webhooks).
func setupSite(t *testing.T, mutate func(cfg map[string]any)) *siteEnv {
	t.Helper()
	dir := t.TempDir()
	env := setupServerInDir(t, dir, func(cfg map[string]any) {
		histDir := filepath.Join(dir, "policy-history")
		if err := os.MkdirAll(histDir, 0700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "policy.aja")
		if err := os.WriteFile(path, []byte(sitePolicyText), 0600); err != nil {
			t.Fatal(err)
		}
		cfg["policy_file"] = path
		cfg["policy_history_dir"] = histDir
		if mutate != nil {
			mutate(cfg)
		}
	})
	return siteFromEnv(t, env, dir)
}

func siteFromEnv(t *testing.T, env *testEnv, dir string) *siteEnv {
	t.Helper()
	logs := &syncBuf{}
	env.srv.SetLogger(slog.New(slog.NewTextHandler(logs, nil)))
	// These tests move the clock by hours; their sessions stay alive.
	env.srv.SetSessionIdleForTest(100 * 365 * 24 * time.Hour)
	h := env.srv.Routes()
	owner := registerSoftPasskey(t, env, h, "site-owner-cred-")
	ownerC := signinSoftPasskey(t, env, h, owner)
	admin, adminC := enrollMember(t, env, h, ownerC, "alice", "site-admin-cred-")
	member, memberC := enrollMember(t, env, h, ownerC, "bob", "site-member-cred")
	return &siteEnv{
		srv: env.srv, h: h, dir: dir, cfgPath: filepath.Join(dir, "poc.json"), logs: logs,
		owner: owner, admin: admin, member: member,
		ownerC: ownerC, adminC: adminC, memberC: memberC,
	}
}

// req does a request with the session cookie and returns the status, the
// decoded object and the raw bytes.
func (e *siteEnv) req(t *testing.T, cookie, method, path string, body any) (int, map[string]any, []byte) {
	t.Helper()
	return enrollSessionReq(t, e.h, cookie, method, path, body)
}

// sign fetches the document for query and signs it with reg.
func (e *siteEnv) sign(t *testing.T, cookie string, reg *softPasskey, query string) map[string]any {
	t.Helper()
	code, _, doc := e.req(t, cookie, "GET", "/api/site/webhooks/decision-document?"+query, nil)
	if code != 200 {
		t.Fatalf("document %s: %d %s", query, code, doc)
	}
	return siteAssert(reg, doc)
}

// siteAssert signs doc. The assertion carries the nonce of the document,
// when it has one.
func siteAssert(reg *softPasskey, doc []byte) map[string]any {
	digest := sha256.Sum256(doc)
	res := softkey.Assert(reg.priv, reg.spki, -8, reg.credID, digest[:], testOrigin, testRPID, 0x05)
	var d struct {
		Nonce string `json:"nonce"`
	}
	_ = json.Unmarshal(doc, &d)
	return map[string]any{
		"credential_id":      res.CredentialID,
		"client_data_json":   res.ClientDataJSON,
		"authenticator_data": res.AuthenticatorData,
		"signature":          res.Signature,
		"nonce":              d.Nonce,
	}
}

// signChange signs the change document for the fields of body, as the page
// does: name, enabled and events, and the URL by its hash. A request the
// document endpoint refuses is signed with an empty document: the change
// request must refuse it before it looks at the signature.
func (e *siteEnv) signChange(t *testing.T, id string, body map[string]any) map[string]any {
	t.Helper()
	q := url.Values{"action": {"change"}, "id": {id}}
	if n, ok := body["name"].(string); ok {
		q.Set("name", n)
	}
	if en, ok := body["enabled"].(bool); ok {
		q.Set("enabled", fmt.Sprint(en))
	}
	if ev, ok := body["events"].([]string); ok {
		q.Set("events", strings.Join(ev, ","))
	}
	if u, ok := body["url"].(string); ok && u != "" {
		q.Set("url_sha256", sha256Hex(u))
	}
	code, _, doc := e.req(t, e.ownerC, "GET", "/api/site/webhooks/decision-document?"+q.Encode(), nil)
	if code != 200 {
		doc = []byte("{}")
	}
	return siteAssert(e.owner, doc)
}

// badSig returns an assertion over the real document of query with one byte
// added: the nonce is good, the signature is over other bytes.
func (e *siteEnv) badSig(t *testing.T, cookie string, reg *softPasskey, query string) map[string]any {
	t.Helper()
	code, _, doc := e.req(t, cookie, "GET", "/api/site/webhooks/decision-document?"+query, nil)
	if code != 200 {
		t.Fatalf("document %s: %d", query, code)
	}
	return siteAssert(reg, append(doc, ' '))
}

// add adds a webhook as the owner, and returns the status, object and raw body.
func (e *siteEnv) add(t *testing.T, name, format, rawURL string, extra map[string]any) (int, map[string]any, []byte) {
	t.Helper()
	body := map[string]any{"name": name, "format": format, "url": rawURL}
	for k, v := range extra {
		body[k] = v
	}
	// The document binds every field, the URL by its hash. A request the
	// document endpoint refuses is signed by hand: the add request must
	// refuse it too, before it looks at the signature.
	q := url.Values{"action": {"add"}, "name": {name}, "format": {format}, "url_sha256": {sha256Hex(rawURL)}}
	if ev, ok := extra["events"].([]string); ok {
		q.Set("events", strings.Join(ev, ","))
	}
	if en, ok := extra["enabled"].(bool); ok {
		q.Set("enabled", fmt.Sprint(en))
	}
	code, _, doc := e.req(t, e.ownerC, "GET", "/api/site/webhooks/decision-document?"+q.Encode(), nil)
	if code != 200 {
		doc, _ = json.Marshal(map[string]string{"action": "site_webhook_add", "name": strings.TrimSpace(name)})
	}
	body["assertion"] = siteAssert(e.owner, doc)
	return e.req(t, e.ownerC, "POST", "/api/site/webhooks", body)
}

// mustAdd adds a webhook and returns its id.
func (e *siteEnv) mustAdd(t *testing.T, name, format, rawURL string) string {
	t.Helper()
	code, out, raw := e.add(t, name, format, rawURL, nil)
	if code != 200 {
		t.Fatalf("add %s: %d %s", name, code, raw)
	}
	return out["webhook"].(map[string]any)["id"].(string)
}

func (e *siteEnv) list(t *testing.T) (map[string]any, []byte) {
	t.Helper()
	code, out, raw := e.req(t, e.ownerC, "GET", "/api/site/webhooks", nil)
	if code != 200 {
		t.Fatalf("list: %d %s", code, raw)
	}
	return out, raw
}

func (e *siteEnv) hook(t *testing.T, id string) map[string]any {
	t.Helper()
	out, _ := e.list(t)
	for _, h := range out["webhooks"].([]any) {
		m := h.(map[string]any)
		if m["id"] == id {
			return m
		}
	}
	t.Fatalf("webhook %s not in the list", id)
	return nil
}

func (e *siteEnv) test(t *testing.T, id string) map[string]any {
	t.Helper()
	body := map[string]any{"assertion": e.sign(t, e.ownerC, e.owner, "action=test&id="+id)}
	code, out, raw := e.req(t, e.ownerC, "POST", "/api/site/webhooks/"+id+"/test", body)
	if code != 200 {
		t.Fatalf("test: %d %s", code, raw)
	}
	return out
}

// receiver is a destination that records what it gets.
type receiver struct {
	*httptest.Server
	mu     sync.Mutex
	bodies []string
	status int
}

func newReceiver(t *testing.T, status int) *receiver {
	t.Helper()
	r := &receiver{status: status}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b := new(bytes.Buffer)
		_, _ = b.ReadFrom(req.Body)
		r.mu.Lock()
		r.bodies = append(r.bodies, b.String())
		st := r.status
		r.mu.Unlock()
		w.WriteHeader(st)
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *receiver) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.bodies)
}

func (r *receiver) setStatus(s int) {
	r.mu.Lock()
	r.status = s
	r.mu.Unlock()
}

func (r *receiver) all() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.bodies, "\n")
}

func (r *receiver) url() string { return r.URL + "/hook/" + siteSecret }

// allowLoopback lets a test use http receivers on 127.0.0.1.
func allowLoopback(cfg map[string]any) {
	cfg["site_webhook_allowed_hosts"] = []string{"127.0.0.1"}
}

func waitUntil(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// auditText returns the audit file.
func (e *siteEnv) auditText(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(e.dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// ---------------------------------------------------------------------------

// TestSiteWebhookCRUD: add, list, change, turn off, test, remove, each with a
// passkey. The URL is never in a response.
func TestSiteWebhookCRUD(t *testing.T) {
	e := setupSite(t, allowLoopback)
	rcv := newReceiver(t, 200)
	var all strings.Builder

	code, out, raw := e.add(t, "team-slack", "slack", rcv.url(), nil)
	all.Write(raw)
	if code != 200 {
		t.Fatalf("add: %d %s", code, raw)
	}
	wh := out["webhook"].(map[string]any)
	id := wh["id"].(string)
	if wh["name"] != "team-slack" || wh["format"] != "slack" || wh["enabled"] != true || wh["source"] != "site" {
		t.Errorf("webhook = %v", wh)
	}
	hint, _ := wh["url_hint"].(string)
	if !strings.HasPrefix(hint, "http://127.0.0.1:") || !strings.HasSuffix(hint, "…9f3a") {
		t.Errorf("url_hint = %q, want scheme, host, ellipsis and the last 4 characters", hint)
	}
	if _, has := out["signing_secret"]; has {
		t.Error("a slack webhook has no signing secret")
	}

	listOut, listRaw := e.list(t)
	all.Write(listRaw)
	if n := len(listOut["webhooks"].([]any)); n != 1 {
		t.Fatalf("list has %d webhooks, want 1", n)
	}

	// Change: rename and set an event filter, keep the URL.
	body := map[string]any{
		"name":      "ops-slack",
		"events":    []string{"approved", "denied"},
		"assertion": e.sign(t, e.ownerC, e.owner, "action=change&id="+id+"&name=ops-slack&events=approved,denied"),
	}
	code, out, raw = e.req(t, e.ownerC, "PUT", "/api/site/webhooks/"+id, body)
	all.Write(raw)
	if code != 200 {
		t.Fatalf("change: %d %s", code, raw)
	}
	wh = out["webhook"].(map[string]any)
	if wh["name"] != "ops-slack" || len(wh["events"].([]any)) != 2 {
		t.Errorf("changed webhook = %v", wh)
	}
	if !strings.HasSuffix(wh["url_hint"].(string), "9f3a") {
		t.Errorf("the URL was not kept: %v", wh["url_hint"])
	}

	// Turn off, then on.
	for _, on := range []bool{false, true} {
		body = map[string]any{"enabled": on, "assertion": e.sign(t, e.ownerC, e.owner, fmt.Sprintf("action=change&id=%s&enabled=%v", id, on))}
		code, out, raw = e.req(t, e.ownerC, "PUT", "/api/site/webhooks/"+id, body)
		all.Write(raw)
		if code != 200 || out["webhook"].(map[string]any)["enabled"] != on {
			t.Fatalf("enable=%v: %d %s", on, code, raw)
		}
	}

	// Test sends a clearly marked message.
	res := e.test(t, id)
	if res["ok"] != true {
		t.Fatalf("test result = %v", res)
	}
	if got := rcv.all(); !strings.Contains(got, "Test message, no action needed") {
		t.Errorf("receiver got %q, want the marked test message", got)
	}
	if h := e.hook(t, id); h["status"] != "ok" {
		t.Errorf("status after a good test = %v", h["status"])
	}

	// Remove.
	body = map[string]any{"assertion": e.sign(t, e.ownerC, e.owner, "action=remove&id="+id)}
	code, _, raw = e.req(t, e.ownerC, "DELETE", "/api/site/webhooks/"+id, body)
	all.Write(raw)
	if code != 200 {
		t.Fatalf("remove: %d %s", code, raw)
	}
	listOut, listRaw = e.list(t)
	all.Write(listRaw)
	if n := len(listOut["webhooks"].([]any)); n != 0 {
		t.Errorf("list has %d webhooks after remove, want 0", n)
	}

	// The URL is in no response, no audit line and no log line.
	if strings.Contains(all.String(), siteSecret) {
		t.Errorf("a response held the URL secret")
	}
	if strings.Contains(e.auditText(t), siteSecret) {
		t.Errorf("the audit file holds the URL secret")
	}
	if strings.Contains(e.logs.String(), siteSecret) {
		t.Errorf("the log holds the URL secret")
	}
	// Audit: the four events with the name and the format.
	audit := e.auditText(t)
	for _, ev := range []string{"site_webhook_added", "site_webhook_changed", "site_webhook_tested", "site_webhook_removed"} {
		if !strings.Contains(audit, `"event":"`+ev+`"`) {
			t.Errorf("audit has no %s", ev)
		}
	}
	if !strings.Contains(audit, `"webhook":{"name":"team-slack","format":"slack"}`) {
		t.Errorf("audit does not name the webhook and its format:\n%s", audit)
	}
}

// TestSiteWebhookJSONSigningSecret: a json webhook gets a signing key, shown
// once and signed over the body.
func TestSiteWebhookJSONSigningSecret(t *testing.T) {
	e := setupSite(t, allowLoopback)
	rcv := newReceiver(t, 200)
	code, out, raw := e.add(t, "siem", "json", rcv.url(), nil)
	if code != 200 {
		t.Fatalf("add: %d %s", code, raw)
	}
	key, _ := out["signing_secret"].(string)
	if len(key) != 64 {
		t.Fatalf("signing_secret = %q, want 64 hex characters", key)
	}
	id := out["webhook"].(map[string]any)["id"].(string)
	_, listRaw := e.list(t)
	if strings.Contains(string(listRaw), key) {
		t.Error("the list shows the signing key again")
	}
	if e.test(t, id)["ok"] != true {
		t.Fatal("test failed")
	}
}

// TestSiteWebhookNonAdminRefused: a member gets 403 on every endpoint, no
// session gets 401, and an admin (not only an owner) is allowed.
func TestSiteWebhookNonAdminRefused(t *testing.T) {
	e := setupSite(t, allowLoopback)
	rcv := newReceiver(t, 200)
	id := e.mustAdd(t, "one", "slack", rcv.url())

	for _, c := range []struct {
		method, path string
		body         any
	}{
		{"GET", "/api/site/webhooks", nil},
		{"GET", "/api/site/webhooks/decision-document?action=add&name=x", nil},
		{"POST", "/api/site/webhooks", map[string]any{"name": "x", "format": "slack", "url": rcv.url(), "assertion": siteAssert(e.member, []byte(`{"action":"site_webhook_add","name":"x"}`))}},
		{"PUT", "/api/site/webhooks/" + id, map[string]any{"enabled": false}},
		{"DELETE", "/api/site/webhooks/" + id, map[string]any{}},
		{"POST", "/api/site/webhooks/" + id + "/test", map[string]any{}},
	} {
		code, out, _ := e.req(t, e.memberC, c.method, c.path, c.body)
		if code != 403 || out["error"] != "not_an_admin" {
			t.Errorf("member %s %s: %d %v, want 403 not_an_admin", c.method, c.path, code, out)
		}
		code, _, _ = e.req(t, "", c.method, c.path, c.body)
		if code != 401 {
			t.Errorf("no session %s %s: %d, want 401", c.method, c.path, code)
		}
	}
	if out, _ := e.list(t); len(out["webhooks"].([]any)) != 1 {
		t.Error("a refused request changed the list")
	}

	// An admin may manage them (admin and above), with their own passkey.
	body := map[string]any{
		"name": "by-admin", "format": "slack", "url": rcv.url(),
		"assertion": e.sign(t, e.adminC, e.admin, "action=add&name=by-admin&format=slack&url_sha256="+sha256Hex(rcv.url())),
	}
	code, out, raw := e.req(t, e.adminC, "POST", "/api/site/webhooks", body)
	if code != 200 {
		t.Fatalf("admin add: %d %s", code, raw)
	}
	if out["webhook"].(map[string]any)["created_by"] != "alice" {
		t.Errorf("created_by = %v, want alice", out["webhook"].(map[string]any)["created_by"])
	}
}

// TestSiteWebhookPasskeyRefusals: no assertion, an assertion over other
// bytes, another person's passkey and a stale revision are all refused, and
// nothing changes.
func TestSiteWebhookPasskeyRefusals(t *testing.T) {
	e := setupSite(t, allowLoopback)
	rcv := newReceiver(t, 200)

	addBody := func(assertion any) map[string]any {
		b := map[string]any{"name": "w", "format": "slack", "url": rcv.url()}
		if assertion != nil {
			b["assertion"] = assertion
		}
		return b
	}
	addQ := "action=add&name=w&format=slack&url_sha256=" + sha256Hex(rcv.url())
	realDoc := func() []byte {
		code, _, doc := e.req(t, e.ownerC, "GET", "/api/site/webhooks/decision-document?"+addQ, nil)
		if code != 200 {
			t.Fatalf("document: %d", code)
		}
		return doc
	}
	for name, a := range map[string]func() any{
		"none":        func() any { return nil },
		"other bytes": func() any { return siteAssert(e.owner, append(realDoc(), ' ')) },
		"other name": func() any {
			return siteAssert(e.owner, bytes.Replace(realDoc(), []byte(`"name":"w"`), []byte(`"name":"other"`), 1))
		},
		"wrong action": func() any { return siteAssert(e.owner, bytes.Replace(realDoc(), []byte("_add"), []byte("_remove"), 1)) },
		"member key":   func() any { return siteAssert(e.member, realDoc()) },
		"no nonce":     func() any { return siteAssert(e.owner, []byte(`{"action":"site_webhook_add","name":"w"}`)) },
	} {
		code, out, _ := e.req(t, e.ownerC, "POST", "/api/site/webhooks", addBody(a()))
		want := "passkey"
		if name == "no nonce" {
			want = "document_expired"
		}
		if code != 403 || out["error"] != want {
			t.Errorf("%s: %d %v, want 403 %s", name, code, out, want)
		}
	}
	if out, _ := e.list(t); len(out["webhooks"].([]any)) != 0 {
		t.Fatal("a refused add stored a webhook")
	}

	id := e.mustAdd(t, "w", "slack", rcv.url())
	waitUntil(t, "the added event", func() bool { return rcv.count() == 1 })
	staleDoc := e.sign(t, e.ownerC, e.owner, "action=change&id="+id+"&enabled=false")
	body := map[string]any{"enabled": false, "assertion": e.sign(t, e.ownerC, e.owner, "action=change&id="+id+"&enabled=false")}
	if code, _, raw := e.req(t, e.ownerC, "PUT", "/api/site/webhooks/"+id, body); code != 200 {
		t.Fatalf("change: %d %s", code, raw)
	}
	// The document of the old revision no longer works.
	body = map[string]any{"enabled": false, "assertion": staleDoc}
	code, out, _ := e.req(t, e.ownerC, "PUT", "/api/site/webhooks/"+id, body)
	if code != 403 || out["error"] != "passkey" {
		t.Errorf("stale document: %d %v, want 403 passkey", code, out)
	}
	if e.hook(t, id)["enabled"] != false {
		t.Error("a refused change was applied")
	}
	// Remove and test refuse a bad passkey too.
	for _, c := range []struct{ method, path string }{
		{"DELETE", "/api/site/webhooks/" + id},
		{"POST", "/api/site/webhooks/" + id + "/test"},
	} {
		action := map[string]string{"DELETE": "remove", "POST": "test"}[c.method]
		code, out, _ = e.req(t, e.ownerC, c.method, c.path, map[string]any{"assertion": e.badSig(t, e.ownerC, e.owner, "action="+action+"&id="+id)})
		if code != 403 || out["error"] != "passkey" {
			t.Errorf("%s %s with a bad passkey: %d %v", c.method, c.path, code, out)
		}
	}
	time.Sleep(100 * time.Millisecond)
	if rcv.count() != 1 {
		t.Errorf("receiver got %d messages, want only the added event: a refused test sent one", rcv.count())
	}
	e.hook(t, id) // still there
}

// TestSiteWebhookDocumentNamesNoURL: the document names the action and the
// webhook name, and never the URL.
func TestSiteWebhookDocumentNamesNoURL(t *testing.T) {
	e := setupSite(t, allowLoopback)
	rcv := newReceiver(t, 200)
	id := e.mustAdd(t, "docs", "slack", rcv.url())
	urlSHA := sha256Hex(rcv.url())
	for _, q := range []string{"action=add&name=docs&format=slack&url_sha256=" + urlSHA, "action=change&id=" + id, "action=change&id=" + id + "&url_sha256=" + urlSHA, "action=remove&id=" + id, "action=test&id=" + id} {
		code, _, doc := e.req(t, e.ownerC, "GET", "/api/site/webhooks/decision-document?"+q, nil)
		if code != 200 {
			t.Fatalf("%s: %d", q, code)
		}
		var d map[string]any
		if err := json.Unmarshal(doc, &d); err != nil {
			t.Fatal(err)
		}
		if d["name"] != "docs" || !strings.HasPrefix(d["action"].(string), "site_webhook_") {
			t.Errorf("%s: document = %s", q, doc)
		}
		if strings.Contains(string(doc), siteSecret) || strings.Contains(string(doc), "127.0.0.1") {
			t.Errorf("%s: the document holds the URL: %s", q, doc)
		}
		if n, _ := d["nonce"].(string); len(n) != 32 {
			t.Errorf("%s: the document has no nonce: %s", q, doc)
		}
		if strings.HasPrefix(q, "action=change") {
			if strings.Contains(q, "url_sha256") && d["url_sha256"] != urlSHA || !strings.Contains(q, "url_sha256") && d["url"] != "keep" {
				t.Errorf("%s: the document does not bind the URL: %s", q, doc)
			}
			if d["format"] != "slack" || d["enabled"] != true || d["events"] == nil {
				t.Errorf("%s: the document does not bind the whole change: %s", q, doc)
			}
		}
	}
	if code, _, _ := e.req(t, e.ownerC, "GET", "/api/site/webhooks/decision-document?action=remove&id=nope", nil); code != 404 {
		t.Errorf("unknown id: %d, want 404", code)
	}
	if code, _, _ := e.req(t, e.ownerC, "GET", "/api/site/webhooks/decision-document?action=zap", nil); code != 400 {
		t.Errorf("unknown action: %d, want 400", code)
	}
}

// TestSiteWebhookURLRules: https is required unless the host is allowed, and
// private, loopback, link-local, CGNAT, unique-local and metadata address
// literals are refused unless the host is allowed.
func TestSiteWebhookURLRules(t *testing.T) {
	e := setupSite(t, func(cfg map[string]any) {
		cfg["site_webhook_allowed_hosts"] = []string{"loki.lan"}
	})
	cases := []struct {
		name, url, want string
	}{
		{"http", "http://hooks.example.com/x", "url_not_https"},
		{"http allowed host", "http://loki.lan:3100/loki/api/v1/push", ""},
		{"https allowed host", "https://loki.lan/x", ""},
		{"public https", "https://hooks.slack.com/services/T0/B0/" + siteSecret, ""},
		{"loopback", "https://127.0.0.1/x", "blocked_address"},
		{"loopback 127.1.2.3", "https://127.1.2.3/x", "blocked_address"},
		{"localhost", "https://localhost/x", "blocked_address"},
		{"localhost subdomain", "https://a.localhost/x", "blocked_address"},
		{"private 10", "https://10.1.2.3/x", "blocked_address"},
		{"private 172", "https://172.16.0.9/x", "blocked_address"},
		{"private 192", "https://192.168.0.1/x", "blocked_address"},
		{"metadata", "https://169.254.169.254/latest/meta-data", "blocked_address"},
		{"link-local", "https://169.254.1.1/x", "blocked_address"},
		{"cgnat", "https://100.64.0.1/x", "blocked_address"},
		{"this network", "https://0.0.0.0/x", "blocked_address"},
		{"ipv6 loopback", "https://[::1]/x", "blocked_address"},
		{"ipv6 unique-local", "https://[fd00::1]/x", "blocked_address"},
		{"ipv6 link-local", "https://[fe80::1]/x", "blocked_address"},
		{"ipv4-mapped loopback", "https://[::ffff:127.0.0.1]/x", "blocked_address"},
		{"nat64 metadata", "https://[64:ff9b::a9fe:a9fe]/x", "blocked_address"},
		{"ftp", "ftp://hooks.example.com/x", "invalid_url"},
		{"no host", "https:///x", "invalid_url"},
		{"user info", "https://user:pass@hooks.example.com/x", "invalid_url"},
		{"space", "https://hooks.example.com/a b", "invalid_url"},
		{"too long", "https://hooks.example.com/" + strings.Repeat("a", 2100), "invalid_url"},
		{"empty", "", "invalid_url"},
	}
	for i, c := range cases {
		code, out, raw := e.add(t, fmt.Sprintf("n%d", i), "slack", c.url, nil)
		if c.want == "" {
			if code != 200 {
				t.Errorf("%s: %d %s, want 200", c.name, code, raw)
			}
			continue
		}
		if code != 400 || out["error"] != c.want {
			t.Errorf("%s: %d %s, want 400 %s", c.name, code, raw, c.want)
		}
		if out["message"] == nil || out["message"] == "" {
			t.Errorf("%s: no message for the page", c.name)
		}
	}
	// The refused URLs are never echoed.
	if code, _, raw := e.add(t, "echo", "slack", "https://10.9.9.9/"+siteSecret, nil); code != 400 || strings.Contains(string(raw), siteSecret) {
		t.Errorf("a refusal echoed the URL: %d %s", code, raw)
	}
}

// TestSiteWebhookFieldValidation: name, format, events, duplicate names and
// the count cap.
func TestSiteWebhookFieldValidation(t *testing.T) {
	e := setupSite(t, func(cfg map[string]any) {
		allowLoopback(cfg)
		cfg["webhooks"] = []map[string]any{{"name": "From-Config", "url": "https://hooks.example.com/c", "format": "slack"}}
	})
	rcv := newReceiver(t, 200)
	u := rcv.url()
	check := func(what, name, format string, extra map[string]any, code int, errCode string) {
		t.Helper()
		got, out, raw := e.add(t, name, format, u, extra)
		if got != code || (errCode != "" && out["error"] != errCode) {
			t.Errorf("%s: %d %s, want %d %s", what, got, raw, code, errCode)
		}
	}
	check("empty name", "  ", "slack", nil, 400, "invalid_name")
	check("long name", strings.Repeat("n", 65), "slack", nil, 400, "invalid_name")
	check("control in name", "a\x07b", "slack", nil, 400, "invalid_name")
	check("64 chars", strings.Repeat("n", 64), "slack", nil, 200, "")
	check("bad format", "f", "xml", nil, 400, "invalid_format")
	check("bad events", "ev", "slack", map[string]any{"events": []string{"Not Valid"}}, 400, "invalid_events")
	check("good events", "ev2", "slack", map[string]any{"events": []string{"approved", "approved", "denied"}}, 200, "")
	check("duplicate", "ev2", "slack", nil, 409, "name_taken")
	check("duplicate ignoring case", "EV2", "slack", nil, 409, "name_taken")
	check("config name", "from-config", "slack", nil, 409, "name_taken")

	// The cap: 20 webhooks, the 21st is refused.
	out, _ := e.list(t)
	have := len(out["webhooks"].([]any))
	for i := have; i < 20; i++ {
		check("fill", fmt.Sprintf("fill-%d", i), "slack", nil, 200, "")
	}
	check("21st", "one-too-many", "slack", nil, 409, "too_many_webhooks")
	out, _ = e.list(t)
	if n := len(out["webhooks"].([]any)); n != 20 {
		t.Errorf("list has %d webhooks, want 20", n)
	}
	// A webhook can be removed to make room.
	id := out["webhooks"].([]any)[0].(map[string]any)["id"].(string)
	body := map[string]any{"assertion": e.sign(t, e.ownerC, e.owner, "action=remove&id="+id)}
	if code, _, raw := e.req(t, e.ownerC, "DELETE", "/api/site/webhooks/"+id, body); code != 200 {
		t.Fatalf("remove: %d %s", code, raw)
	}
	check("after remove", "room-again", "slack", nil, 200, "")
}

// TestSiteWebhookChangeRules: the format is fixed, a new URL is checked
// like an added one, and a URL that is left blank is kept.
func TestSiteWebhookChangeRules(t *testing.T) {
	e := setupSite(t, allowLoopback)
	rcv := newReceiver(t, 200)
	id := e.mustAdd(t, "c", "slack", rcv.url())
	put := func(body map[string]any) (int, map[string]any) {
		body["assertion"] = e.signChange(t, id, body)
		code, out, _ := e.req(t, e.ownerC, "PUT", "/api/site/webhooks/"+id, body)
		return code, out
	}
	if code, out := put(map[string]any{"format": "json"}); code != 400 || out["error"] != "format_fixed" {
		t.Errorf("format change: %d %v", code, out)
	}
	if code, out := put(map[string]any{"url": "https://10.0.0.5/x"}); code != 400 || out["error"] != "blocked_address" {
		t.Errorf("private URL on change: %d %v", code, out)
	}
	if code, out := put(map[string]any{"url": ""}); code != 200 || !strings.HasSuffix(out["webhook"].(map[string]any)["url_hint"].(string), "9f3a") {
		t.Errorf("blank URL: %d %v", code, out)
	}
	if code, out := put(map[string]any{"name": "  "}); code != 400 || out["error"] != "invalid_name" {
		t.Errorf("blank name: %d %v", code, out)
	}
	if code, out := put(map[string]any{"events": []string{"x y"}}); code != 400 || out["error"] != "invalid_events" {
		t.Errorf("bad events: %d %v", code, out)
	}
	if code, _ := put(map[string]any{"url": rcv.URL + "/new/ABCD"}); code != 200 {
		t.Errorf("new URL: %d", code)
	}
	if h := e.hook(t, id); !strings.HasSuffix(h["url_hint"].(string), "ABCD") {
		t.Errorf("the URL did not change: %v", h["url_hint"])
	}
	// Unknown id.
	body := map[string]any{"enabled": true, "assertion": siteAssert(e.owner, []byte("x"))}
	if code, _, _ := e.req(t, e.ownerC, "PUT", "/api/site/webhooks/nope", body); code != 404 {
		t.Errorf("unknown id: %d, want 404", code)
	}
	// A PUT without the CSRF header is refused.
	req := httptest.NewRequest("PUT", "/api/site/webhooks/"+id, strings.NewReader("{}"))
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: e.ownerC})
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Errorf("PUT without X-Aja: %d, want 403", rec.Code)
	}
}

// TestSiteWebhookDialTimeGuard: a host name that passes the save-time check
// but resolves to a private address is refused when the connection is made,
// and nothing reaches the destination. The resolver is asked at every
// connection, so a name that answers with a public address first and a
// private one later is judged on the address it has when it is dialed.
func TestSiteWebhookDialTimeGuard(t *testing.T) {
	e := setupSite(t, nil) // no allowed hosts
	rcv := newReceiver(t, 200)
	var mu sync.Mutex
	asked := 0
	e.srv.SetSiteLookupForTest(func(ctx context.Context, host string) ([]netip.Addr, error) {
		mu.Lock()
		asked++
		mu.Unlock()
		// The name now resolves to the loopback, where the receiver listens.
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	})
	port := hostPort(t, rcv.URL)
	// The URL is https to a name: the save-time check accepts it.
	id := e.mustAdd(t, "rebind", "slack", "https://rebind.example.test:"+port+"/hook/"+siteSecret)
	res := e.test(t, id)
	if res["ok"] != false || res["code"] != "blocked_address" {
		t.Fatalf("test result = %v, want ok false, code blocked_address", res)
	}
	mu.Lock()
	n := asked
	mu.Unlock()
	if n == 0 {
		t.Error("the resolver was not asked at connection time")
	}
	if rcv.count() != 0 {
		t.Errorf("the destination got %d requests, want 0", rcv.count())
	}
	if h := e.hook(t, id); h["status"] != "failing" || h["last_code"] != "blocked_address" {
		t.Errorf("health = %v", h)
	}
	// A real delivery is refused the same way and is not retried.
	e.srv.PublishForTest(server.AuditEvent{Event: "approved", Agent: "a"})
	time.Sleep(200 * time.Millisecond)
	if rcv.count() != 0 {
		t.Error("an event reached a private address")
	}
}

func hostPort(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Port()
}

// TestSiteWebhookAllowedHostOverridesGuard: a host in
// site_webhook_allowed_hosts may use http and a private address.
func TestSiteWebhookAllowedHostOverridesGuard(t *testing.T) {
	e := setupSite(t, func(cfg map[string]any) {
		cfg["site_webhook_allowed_hosts"] = []string{"loki.lan"}
	})
	rcv := newReceiver(t, 200)
	e.srv.SetSiteLookupForTest(func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	})
	id := e.mustAdd(t, "loki", "loki", "http://loki.lan:"+hostPort(t, rcv.URL)+"/loki/api/v1/push")
	if res := e.test(t, id); res["ok"] != true {
		t.Fatalf("test result = %v, want ok", res)
	}
	if rcv.count() == 0 {
		t.Error("the destination got no request")
	}
}

// TestSiteWebhookRedirectNotFollowed: a 3xx is a failure; the Location is
// not requested.
func TestSiteWebhookRedirectNotFollowed(t *testing.T) {
	e := setupSite(t, allowLoopback)
	target := newReceiver(t, 200)
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/landed", http.StatusFound)
	}))
	defer redirector.Close()
	id := e.mustAdd(t, "redir", "slack", redirector.URL+"/hook")
	res := e.test(t, id)
	if res["ok"] != false || res["code"] != "redirect" {
		t.Fatalf("result = %v, want ok false, code redirect", res)
	}
	if target.count() != 0 {
		t.Error("the redirect was followed")
	}
}

// TestSiteWebhookGuardNotForConfigHooks: a webhook of the config file keeps
// its behaviour: plain http to a loopback address, with the guard on for UI
// webhooks. It is listed read-only.
func TestSiteWebhookGuardNotForConfigHooks(t *testing.T) {
	rcv := newReceiver(t, 200)
	e := setupSite(t, func(cfg map[string]any) {
		cfg["webhooks"] = []map[string]any{{"name": "from-config", "url": rcv.URL + "/c", "format": "slack", "insecure": true}}
	})
	// A UI webhook to the same address is refused...
	if code, out, _ := e.add(t, "ui", "slack", rcv.URL+"/ui", nil); code != 400 || out["error"] != "url_not_https" {
		t.Fatalf("ui webhook to http: %d %v", code, out)
	}
	// ...and the config webhook still delivers.
	e.srv.PublishForTest(server.AuditEvent{Event: "approved", Agent: "a"})
	waitUntil(t, "the config webhook", func() bool { return rcv.count() >= 1 })

	out, raw := e.list(t)
	cfgHooks := out["config_webhooks"].([]any)
	if len(cfgHooks) != 1 || cfgHooks[0].(map[string]any)["name"] != "from-config" || cfgHooks[0].(map[string]any)["source"] != "config" {
		t.Errorf("config_webhooks = %v", cfgHooks)
	}
	if strings.Contains(string(raw), rcv.URL) {
		t.Error("the list shows a config webhook URL")
	}
	// A config webhook can not be changed through the API.
	if code, _, _ := e.req(t, e.ownerC, "DELETE", "/api/site/webhooks/from-config", map[string]any{"assertion": siteAssert(e.owner, []byte("x"))}); code != 404 {
		t.Errorf("delete of a config webhook: %d, want 404", code)
	}
}

// TestSiteWebhookHotSwap: a webhook added while the server runs gets events
// at once, one that is turned off or removed gets none, and nothing needs a
// restart.
func TestSiteWebhookHotSwap(t *testing.T) {
	e := setupSite(t, allowLoopback)
	rcv := newReceiver(t, 200)
	id := e.mustAdd(t, "live", "slack", rcv.url())
	e.srv.PublishForTest(server.AuditEvent{Event: "approved", Agent: "first"})
	waitUntil(t, "the first event", func() bool { return strings.Contains(rcv.all(), "first") })

	off := map[string]any{"enabled": false, "assertion": e.sign(t, e.ownerC, e.owner, "action=change&id="+id+"&enabled=false")}
	if code, _, raw := e.req(t, e.ownerC, "PUT", "/api/site/webhooks/"+id, off); code != 200 {
		t.Fatalf("turn off: %d %s", code, raw)
	}
	before := rcv.count()
	e.srv.PublishForTest(server.AuditEvent{Event: "approved", Agent: "while-off"})
	time.Sleep(150 * time.Millisecond)
	if rcv.count() != before || strings.Contains(rcv.all(), "while-off") {
		t.Error("a turned-off webhook got an event")
	}

	on := map[string]any{"enabled": true, "assertion": e.sign(t, e.ownerC, e.owner, "action=change&id="+id+"&enabled=true")}
	if code, _, raw := e.req(t, e.ownerC, "PUT", "/api/site/webhooks/"+id, on); code != 200 {
		t.Fatalf("turn on: %d %s", code, raw)
	}
	e.srv.PublishForTest(server.AuditEvent{Event: "approved", Agent: "back-on"})
	waitUntil(t, "the event after turning on", func() bool { return strings.Contains(rcv.all(), "back-on") })

	rm := map[string]any{"assertion": e.sign(t, e.ownerC, e.owner, "action=remove&id="+id)}
	if code, _, raw := e.req(t, e.ownerC, "DELETE", "/api/site/webhooks/"+id, rm); code != 200 {
		t.Fatalf("remove: %d %s", code, raw)
	}
	e.srv.PublishForTest(server.AuditEvent{Event: "approved", Agent: "after-remove"})
	time.Sleep(150 * time.Millisecond)
	if strings.Contains(rcv.all(), "after-remove") {
		t.Error("a removed webhook got an event")
	}
}

// TestSiteWebhookHotSwapRace: events are published while webhooks are added,
// changed and removed. The race detector must stay quiet and nothing may
// panic (a send on a closed queue).
func TestSiteWebhookHotSwapRace(t *testing.T) {
	e := setupSite(t, allowLoopback)
	rcv := newReceiver(t, 200)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					e.srv.PublishForTest(server.AuditEvent{Event: "approved", Agent: "x"})
				}
			}
		}()
	}
	for i := 0; i < 6; i++ {
		id := e.mustAdd(t, fmt.Sprintf("r%d", i), "slack", rcv.url())
		off := map[string]any{"enabled": false, "assertion": e.sign(t, e.ownerC, e.owner, "action=change&id="+id+"&enabled=false")}
		e.req(t, e.ownerC, "PUT", "/api/site/webhooks/"+id, off)
		rm := map[string]any{"assertion": e.sign(t, e.ownerC, e.owner, "action=remove&id="+id)}
		e.req(t, e.ownerC, "DELETE", "/api/site/webhooks/"+id, rm)
	}
	close(stop)
	wg.Wait()
}

// TestSiteWebhookPersistsAcrossRestart: the webhooks are in site.json (mode
// 0600), the server loads them at start and delivers to them.
func TestSiteWebhookPersistsAcrossRestart(t *testing.T) {
	rcv := newReceiver(t, 200)
	e := setupSite(t, allowLoopback)
	id := e.mustAdd(t, "keep", "slack", rcv.url())
	body := map[string]any{"enabled": false, "assertion": e.sign(t, e.ownerC, e.owner, "action=change&id="+id+"&enabled=false")}
	e.req(t, e.ownerC, "PUT", "/api/site/webhooks/"+id, body)
	body = map[string]any{"enabled": true, "assertion": e.sign(t, e.ownerC, e.owner, "action=change&id="+id+"&enabled=true")}
	e.req(t, e.ownerC, "PUT", "/api/site/webhooks/"+id, body)

	path := filepath.Join(e.dir, "site.json")
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0600 {
		t.Errorf("site.json mode = %v, want 0600", st.Mode().Perm())
	}
	if matches, _ := filepath.Glob(filepath.Join(e.dir, ".*.tmp")); len(matches) != 0 {
		t.Errorf("temporary files left: %v", matches)
	}

	e.srv.Stop()
	srv2 := mustServer(t, e.cfgPath)
	t.Cleanup(srv2.Stop)
	e.srv = srv2
	e.h = srv2.Routes()
	e.ownerC = signinSoftPasskey(t, &testEnv{srv: srv2}, e.h, e.owner)

	h := e.hook(t, id)
	if h["name"] != "keep" || h["enabled"] != true {
		t.Errorf("after restart: %v", h)
	}
	srv2.PublishForTest(server.AuditEvent{Event: "approved", Agent: "after-restart"})
	waitUntil(t, "a delivery after the restart", func() bool { return strings.Contains(rcv.all(), "after-restart") })
}

// TestSiteWebhookAttention: the attention count is the number of enabled UI
// webhooks whose last delivery failed, for admins; 0 for a member.
func TestSiteWebhookAttention(t *testing.T) {
	e := setupSite(t, allowLoopback)
	// Adding the hook publishes a "webhook added" event to the hook itself,
	// delivered in the background. The destination answers 200 at first, so
	// nothing has failed yet whether that delivery has landed or not.
	rcv := newReceiver(t, 200)
	id := e.mustAdd(t, "bad", "slack", rcv.url())
	if n := e.srv.SiteAttentionForTest("gracie"); n != 0 {
		t.Errorf("attention before any failure = %d, want 0", n)
	}
	rcv.setStatus(400) // a 4xx is not retried: the failure is quick
	if res := e.test(t, id); res["ok"] != false || res["code"] != "http_400" {
		t.Fatalf("test result = %v", res)
	}
	for who, want := range map[string]int{"gracie": 1, "alice": 1, "bob": 0, "nobody": 0} {
		if n := e.srv.SiteAttentionForTest(who); n != want {
			t.Errorf("attention for %s = %d, want %d", who, n, want)
		}
	}
	if h := e.hook(t, id); h["status"] != "failing" || h["last_code"] != "http_400" {
		t.Errorf("health = %v", h)
	}
	// A turned-off webhook is not counted.
	off := map[string]any{"enabled": false, "assertion": e.sign(t, e.ownerC, e.owner, "action=change&id="+id+"&enabled=false")}
	e.req(t, e.ownerC, "PUT", "/api/site/webhooks/"+id, off)
	if n := e.srv.SiteAttentionForTest("gracie"); n != 0 {
		t.Errorf("attention with the webhook off = %d, want 0", n)
	}
	// A good delivery clears it.
	on := map[string]any{"enabled": true, "assertion": e.sign(t, e.ownerC, e.owner, "action=change&id="+id+"&enabled=true")}
	// The "changed" event goes to the hook too, so the destination must be
	// good before the hook is turned on: no late failure can follow.
	rcv.setStatus(200)
	e.req(t, e.ownerC, "PUT", "/api/site/webhooks/"+id, on)
	if res := e.test(t, id); res["ok"] != true {
		t.Fatalf("test result = %v", res)
	}
	if n := e.srv.SiteAttentionForTest("gracie"); n != 0 {
		t.Errorf("attention after a good delivery = %d, want 0", n)
	}
	// The error is a short code: no response body or URL in the health.
	rcv.setStatus(500)
	body := map[string]any{"assertion": e.sign(t, e.ownerC, e.owner, "action=test&id="+id)}
	_, _, raw := e.req(t, e.ownerC, "POST", "/api/site/webhooks/"+id+"/test", body)
	if strings.Contains(string(raw), siteSecret) {
		t.Error("the test answer holds the URL")
	}
}

// TestSiteWebhookLogsNeverHoldURL: a failing delivery logs, and the log has
// neither the URL nor its secret part.
func TestSiteWebhookLogsNeverHoldURL(t *testing.T) {
	e := setupSite(t, allowLoopback)
	rcv := newReceiver(t, 400)
	id := e.mustAdd(t, "noisy", "slack", rcv.url())
	e.test(t, id)
	e.srv.PublishForTest(server.AuditEvent{Event: "approved", Agent: "x"})
	waitUntil(t, "a log line", func() bool { return strings.Contains(e.logs.String(), "delivery refused") })
	if strings.Contains(e.logs.String(), siteSecret) || strings.Contains(e.logs.String(), rcv.url()) {
		t.Errorf("the log holds the URL:\n%s", e.logs.String())
	}
	if strings.Contains(e.auditText(t), siteSecret) {
		t.Error("the audit file holds the URL")
	}
}

// TestSiteWebhookEventFilter: a webhook with an event list gets only those
// events.
func TestSiteWebhookEventFilter(t *testing.T) {
	e := setupSite(t, allowLoopback)
	rcv := newReceiver(t, 200)
	code, _, raw := e.add(t, "only-denied", "json", rcv.url(), map[string]any{"events": []string{"denied"}})
	if code != 200 {
		t.Fatalf("add: %d %s", code, raw)
	}
	e.srv.PublishForTest(server.AuditEvent{Event: "approved", Agent: "skipped-agent"})
	e.srv.PublishForTest(server.AuditEvent{Event: "denied", Agent: "wanted-agent"})
	waitUntil(t, "the denied event", func() bool { return strings.Contains(rcv.all(), "wanted-agent") })
	time.Sleep(100 * time.Millisecond)
	if strings.Contains(rcv.all(), "skipped-agent") {
		t.Error("an event outside the filter was delivered")
	}
}

// TestSiteWebhookGetsPauseEvents: a webhook set in Site settings with an event
// list that does not name them still gets site_paused and site_resumed (the
// same delivery path as a config webhook), and no other event outside its list.
func TestSiteWebhookGetsPauseEvents(t *testing.T) {
	e := setupSite(t, allowLoopback)
	rcv := newReceiver(t, 200)
	code, _, raw := e.add(t, "only-denied", "json", rcv.url(), map[string]any{"events": []string{"denied"}})
	if code != 200 {
		t.Fatalf("add: %d %s", code, raw)
	}
	e.srv.PublishForTest(server.AuditEvent{Event: "approved", Agent: "skipped-agent"})
	e.srv.PublishForTest(server.AuditEvent{Event: "site_paused", Agent: "pause-agent"})
	e.srv.PublishForTest(server.AuditEvent{Event: "site_resumed", Agent: "resume-agent"})
	waitUntil(t, "both pause events", func() bool {
		return strings.Contains(rcv.all(), "pause-agent") && strings.Contains(rcv.all(), "resume-agent")
	})
	if strings.Contains(rcv.all(), "skipped-agent") {
		t.Error("an event outside the filter was delivered")
	}
}

// TestSiteWebhookSignedIntentBinds: the passkey signs the whole intent. A
// body whose url, format, enabled flag, events or name differ from what the
// admin signed is refused, for add and for change, and nothing is stored.
func TestSiteWebhookSignedIntentBinds(t *testing.T) {
	e := setupSite(t, allowLoopback)
	rcv := newReceiver(t, 200)
	good := rcv.url()
	signedAdd := func() map[string]any {
		return e.sign(t, e.ownerC, e.owner, "action=add&name=bound&format=slack&enabled=true&events=approved&url_sha256="+sha256Hex(good))
	}
	base := func() map[string]any {
		return map[string]any{"name": "bound", "format": "slack", "url": good, "enabled": true, "events": []string{"approved"}}
	}
	for field, alter := range map[string]func(b map[string]any){
		"url":     func(b map[string]any) { b["url"] = rcv.URL + "/hook/other-destination" },
		"format":  func(b map[string]any) { b["format"] = "json" },
		"enabled": func(b map[string]any) { b["enabled"] = false },
		"events":  func(b map[string]any) { b["events"] = []string{"denied"} },
		"name":    func(b map[string]any) { b["name"] = "other" },
	} {
		b := base()
		alter(b)
		b["assertion"] = signedAdd()
		code, out, raw := e.req(t, e.ownerC, "POST", "/api/site/webhooks", b)
		if code != 403 || out["error"] != "passkey" {
			t.Errorf("add with a changed %s: %d %s, want 403 passkey", field, code, raw)
		}
	}
	if out, _ := e.list(t); len(out["webhooks"].([]any)) != 0 {
		t.Fatal("a refused add stored a webhook")
	}
	b := base()
	b["assertion"] = signedAdd()
	code, out, raw := e.req(t, e.ownerC, "POST", "/api/site/webhooks", b)
	if code != 200 {
		t.Fatalf("the exact add: %d %s", code, raw)
	}
	id := out["webhook"].(map[string]any)["id"].(string)

	// Change: sign "rename, off, new events, new URL"; alter each field.
	newURL := rcv.URL + "/hook/new-" + siteSecret
	signedChange := func() map[string]any {
		return e.sign(t, e.ownerC, e.owner, "action=change&id="+id+"&name=renamed&enabled=false&events=denied&url_sha256="+sha256Hex(newURL))
	}
	cbase := func() map[string]any {
		return map[string]any{"name": "renamed", "enabled": false, "events": []string{"denied"}, "url": newURL}
	}
	for field, alter := range map[string]func(b map[string]any){
		"url":      func(b map[string]any) { b["url"] = rcv.URL + "/hook/elsewhere" },
		"keep url": func(b map[string]any) { delete(b, "url") },
		"enabled":  func(b map[string]any) { b["enabled"] = true },
		"events":   func(b map[string]any) { b["events"] = []string{"approved"} },
		"name":     func(b map[string]any) { b["name"] = "other" },
	} {
		cb := cbase()
		alter(cb)
		cb["assertion"] = signedChange()
		code, out, raw := e.req(t, e.ownerC, "PUT", "/api/site/webhooks/"+id, cb)
		if code != 403 || out["error"] != "passkey" {
			t.Errorf("change with a changed %s: %d %s, want 403 passkey", field, code, raw)
		}
	}
	if h := e.hook(t, id); h["name"] != "bound" || h["enabled"] != true {
		t.Errorf("a refused change was applied: %v", h)
	}
	cb := cbase()
	cb["assertion"] = signedChange()
	if code, _, raw := e.req(t, e.ownerC, "PUT", "/api/site/webhooks/"+id, cb); code != 200 {
		t.Fatalf("the exact change: %d %s", code, raw)
	}
}

// TestSiteWebhookNoReplay: a document is single use. The same assertion and
// body a second time is refused, for add, change, remove and test, and a
// nonce issued for one action does not serve another.
func TestSiteWebhookNoReplay(t *testing.T) {
	e := setupSite(t, allowLoopback)
	rcv := newReceiver(t, 200)

	// Add, replayed after the webhook was removed.
	addBody := map[string]any{"name": "once", "format": "slack", "url": rcv.url()}
	addBody["assertion"] = e.sign(t, e.ownerC, e.owner, "action=add&name=once&format=slack&url_sha256="+sha256Hex(rcv.url()))
	code, out, raw := e.req(t, e.ownerC, "POST", "/api/site/webhooks", addBody)
	if code != 200 {
		t.Fatalf("add: %d %s", code, raw)
	}
	id := out["webhook"].(map[string]any)["id"].(string)
	rm := map[string]any{"assertion": e.sign(t, e.ownerC, e.owner, "action=remove&id="+id)}
	if code, _, raw := e.req(t, e.ownerC, "DELETE", "/api/site/webhooks/"+id, rm); code != 200 {
		t.Fatalf("remove: %d %s", code, raw)
	}
	code, out, _ = e.req(t, e.ownerC, "POST", "/api/site/webhooks", addBody)
	if code != 403 || out["error"] != "document_expired" {
		t.Errorf("replayed add: %d %v, want 403 document_expired", code, out)
	}
	if code, _, _ = e.req(t, e.ownerC, "DELETE", "/api/site/webhooks/"+id, rm); code != 404 {
		t.Errorf("replayed remove of a gone webhook: %d, want 404", code)
	}
	if o, _ := e.list(t); len(o["webhooks"].([]any)) != 0 {
		t.Fatal("a replayed add stored a webhook")
	}

	// Test, replayed.
	id = e.mustAdd(t, "tested", "slack", rcv.url())
	testBody := map[string]any{"assertion": e.sign(t, e.ownerC, e.owner, "action=test&id="+id)}
	if code, _, raw := e.req(t, e.ownerC, "POST", "/api/site/webhooks/"+id+"/test", testBody); code != 200 {
		t.Fatalf("test: %d %s", code, raw)
	}
	waitUntil(t, "the test message", func() bool { return strings.Contains(rcv.all(), "Test message") })
	marks := func() int { return strings.Count(rcv.all(), "Test message, no action needed") }
	seen := marks()
	code, out, _ = e.req(t, e.ownerC, "POST", "/api/site/webhooks/"+id+"/test", testBody)
	if code != 403 || out["error"] != "document_expired" {
		t.Errorf("replayed test: %d %v, want 403 document_expired", code, out)
	}
	time.Sleep(100 * time.Millisecond)
	if marks() != seen {
		t.Error("a replayed test sent a message")
	}

	// Change, replayed.
	chg := map[string]any{"enabled": false, "assertion": e.sign(t, e.ownerC, e.owner, "action=change&id="+id+"&enabled=false")}
	if code, _, raw := e.req(t, e.ownerC, "PUT", "/api/site/webhooks/"+id, chg); code != 200 {
		t.Fatalf("change: %d %s", code, raw)
	}
	if code, out, _ = e.req(t, e.ownerC, "PUT", "/api/site/webhooks/"+id, chg); code != 403 || out["error"] != "document_expired" {
		t.Errorf("replayed change: %d %v", code, out)
	}

	// A nonce for one action does not serve another.
	crossBody := map[string]any{"assertion": e.sign(t, e.ownerC, e.owner, "action=remove&id="+id)}
	code, out, _ = e.req(t, e.ownerC, "POST", "/api/site/webhooks/"+id+"/test", crossBody)
	if code != 403 || out["error"] != "document_expired" {
		t.Errorf("remove document used for test: %d %v", code, out)
	}
	e.hook(t, id)

	// A refused attempt spends the nonce too.
	bad := map[string]any{"assertion": e.badSig(t, e.ownerC, e.owner, "action=test&id="+id)}
	e.req(t, e.ownerC, "POST", "/api/site/webhooks/"+id+"/test", bad)
	if code, out, _ = e.req(t, e.ownerC, "POST", "/api/site/webhooks/"+id+"/test", bad); out["error"] != "document_expired" {
		t.Errorf("second try of a refused document: %d %v", code, out)
	}

	// Another admin can not use the owner's document.
	d := map[string]any{"assertion": e.sign(t, e.ownerC, e.owner, "action=test&id="+id)}
	if code, out, _ = e.req(t, e.adminC, "POST", "/api/site/webhooks/"+id+"/test", d); code != 403 {
		t.Errorf("another person's document: %d %v", code, out)
	}
}

// TestSiteWebhookNonceExpires: a document older than its time is refused.
func TestSiteWebhookNonceExpires(t *testing.T) {
	e := setupSite(t, allowLoopback)
	rcv := newReceiver(t, 200)
	id := e.mustAdd(t, "late", "slack", rcv.url())
	body := map[string]any{"assertion": e.sign(t, e.ownerC, e.owner, "action=test&id="+id)}
	e.srv.SetNow(func() time.Time { return time.Now().Add(10 * time.Minute) })
	code, out, _ := e.req(t, e.ownerC, "POST", "/api/site/webhooks/"+id+"/test", body)
	if code != 403 || out["error"] != "document_expired" {
		t.Errorf("expired document: %d %v", code, out)
	}
}

// TestSiteWebhookTurnOffWhenURLNotAllowed: after the allow list shrinks, a
// webhook whose URL is no longer accepted can still be turned off, but not
// edited in other ways.
func TestSiteWebhookTurnOffWhenURLNotAllowed(t *testing.T) {
	rcv := newReceiver(t, 200)
	e := setupSite(t, allowLoopback)
	id := e.mustAdd(t, "legacy", "slack", rcv.url())
	e.srv.Stop()

	raw, err := os.ReadFile(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	delete(cfg, "site_webhook_allowed_hosts")
	raw, _ = json.Marshal(cfg)
	if err := os.WriteFile(e.cfgPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	srv2 := mustServer(t, e.cfgPath)
	t.Cleanup(srv2.Stop)
	e.srv, e.h = srv2, srv2.Routes()
	e.ownerC = signinSoftPasskey(t, &testEnv{srv: srv2}, e.h, e.owner)

	// Renaming is refused: the URL is no longer allowed.
	rename := map[string]any{"name": "renamed"}
	rename["assertion"] = e.signChange(t, id, rename)
	if code, out, _ := e.req(t, e.ownerC, "PUT", "/api/site/webhooks/"+id, rename); code != 400 || out["error"] != "url_not_https" {
		t.Errorf("rename: %d %v, want 400 url_not_https", code, out)
	}
	// Turning it off works.
	off := map[string]any{"enabled": false}
	off["assertion"] = e.signChange(t, id, off)
	if code, out, raw := e.req(t, e.ownerC, "PUT", "/api/site/webhooks/"+id, off); code != 200 || out["webhook"].(map[string]any)["enabled"] != false {
		t.Errorf("turn off: %d %s", code, raw)
	}
	// Turning it on is refused again.
	on := map[string]any{"enabled": true}
	on["assertion"] = e.signChange(t, id, on)
	if code, out, _ := e.req(t, e.ownerC, "PUT", "/api/site/webhooks/"+id, on); code != 400 || out["error"] != "url_not_https" {
		t.Errorf("turn on: %d %v, want 400 url_not_https", code, out)
	}
}

// TestSiteWebhookRenameKeepsDelivery: a rename or an event edit applies to
// the running hook without losing what is queued.
func TestSiteWebhookRenameKeepsDelivery(t *testing.T) {
	e := setupSite(t, allowLoopback)
	rcv := newReceiver(t, 200)
	id := e.mustAdd(t, "before", "json", rcv.url())
	waitUntil(t, "the added event", func() bool { return rcv.count() >= 1 })
	body := map[string]any{"name": "after", "events": []string{"denied"}}
	body["assertion"] = e.signChange(t, id, body)
	if code, _, raw := e.req(t, e.ownerC, "PUT", "/api/site/webhooks/"+id, body); code != 200 {
		t.Fatalf("rename: %d %s", code, raw)
	}
	e.srv.PublishForTest(server.AuditEvent{Event: "approved", Agent: "filtered-out"})
	e.srv.PublishForTest(server.AuditEvent{Event: "denied", Agent: "now-wanted"})
	waitUntil(t, "the new filter", func() bool { return strings.Contains(rcv.all(), "now-wanted") })
	time.Sleep(100 * time.Millisecond)
	if strings.Contains(rcv.all(), "filtered-out") {
		t.Error("the old event filter is still in force")
	}
}
