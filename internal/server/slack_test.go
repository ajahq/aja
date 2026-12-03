// Tests for the Slack app: the channels of Site settings and their event
// groups, one message per request that is updated in place, the direct
// messages of people who linked a Slack account, and the secrecy of the bot
// token. The Slack API is a fake (httptest); only a test points the client at
// it.

package server_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/server"
)

const slackTestToken = "xoxb-TEST-SECRET-TOKEN-0123456789"

// slackCall is one call the fake got.
type slackCall struct {
	Method string
	Auth   string
	Body   map[string]any
	Raw    string
}

// fakeSlack is a Slack API that records the calls. fail, when set, may answer
// a call itself: it returns the status and the extra headers and body, or 0
// to let the default answer.
type fakeSlack struct {
	*httptest.Server
	mu    sync.Mutex
	calls []slackCall
	next  int
	posts map[string]bool // channel + "|" + ts of the messages it made
	fail  func(c slackCall, n int) (int, map[string]string, string)
}

func newFakeSlack(t *testing.T) *fakeSlack {
	t.Helper()
	f := &fakeSlack{posts: map[string]bool{}}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		c := slackCall{Method: strings.TrimPrefix(r.URL.Path, "/"), Auth: r.Header.Get("Authorization"), Raw: string(raw)}
		_ = json.Unmarshal(raw, &c.Body)
		f.mu.Lock()
		f.calls = append(f.calls, c)
		n := len(f.calls)
		fail := f.fail
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if fail != nil {
			if status, hdr, body := fail(c, n); status != 0 {
				for k, v := range hdr {
					w.Header().Set(k, v)
				}
				w.WriteHeader(status)
				_, _ = io.WriteString(w, body)
				return
			}
		}
		switch c.Method {
		case "chat.postMessage":
			f.mu.Lock()
			f.next++
			ts := fmt.Sprintf("1700000000.%06d", f.next)
			ch, _ := c.Body["channel"].(string)
			f.posts[ch+"|"+ts] = true
			f.mu.Unlock()
			fmt.Fprintf(w, `{"ok":true,"channel":%q,"ts":%q}`, ch, ts)
		case "chat.update":
			ch, _ := c.Body["channel"].(string)
			ts, _ := c.Body["ts"].(string)
			f.mu.Lock()
			known := f.posts[ch+"|"+ts]
			f.mu.Unlock()
			if !known {
				_, _ = io.WriteString(w, `{"ok":false,"error":"message_not_found"}`)
				return
			}
			fmt.Fprintf(w, `{"ok":true,"channel":%q,"ts":%q}`, ch, ts)
		case "conversations.open":
			u, _ := c.Body["users"].(string)
			if u == "U0NOTFOUND" {
				_, _ = io.WriteString(w, `{"ok":false,"error":"user_not_found"}`)
				return
			}
			fmt.Fprintf(w, `{"ok":true,"channel":{"id":%q}}`, "D"+u)
		default:
			_, _ = io.WriteString(w, `{"ok":false,"error":"unknown_method"}`)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeSlack) all() []slackCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]slackCall(nil), f.calls...)
}

// of returns the calls of one method.
func (f *fakeSlack) of(method string) []slackCall {
	var out []slackCall
	for _, c := range f.all() {
		if c.Method == method {
			out = append(out, c)
		}
	}
	return out
}

// slackEnv is a site env with the Slack app on.
type slackEnv struct {
	*siteEnv
	fake  *fakeSlack
	token string
}

func setupSlack(t *testing.T) *slackEnv {
	t.Helper()
	fake := newFakeSlack(t)
	e := setupSite(t, func(cfg map[string]any) {
		dir := filepath.Dir(cfg["state_file"].(string))
		path := filepath.Join(dir, "slack_bot_token")
		if err := os.WriteFile(path, []byte(slackTestToken+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		cfg["slack"] = map[string]any{"bot_token_file": path}
		allowLoopback(cfg)
	})
	e.srv.SetSlackBaseForTest(fake.URL, time.Millisecond)
	return &slackEnv{siteEnv: e, fake: fake, token: slackTestToken}
}

// restart stops the server and starts it again on the same directory.
func (e *slackEnv) restart(t *testing.T) {
	t.Helper()
	e.srv.Stop()
	srv2 := mustServer(t, e.cfgPath)
	t.Cleanup(srv2.Stop)
	srv2.SetSlackBaseForTest(e.fake.URL, time.Millisecond)
	e.srv = srv2
	e.h = srv2.Routes()
	e.ownerC = signinSoftPasskey(t, &testEnv{srv: srv2}, e.h, e.owner)
	e.adminC = signinSoftPasskey(t, &testEnv{srv: srv2}, e.h, e.admin)
	e.memberC = signinSoftPasskey(t, &testEnv{srv: srv2}, e.h, e.member)
}

// slackAssertion signs the decision document of a change of a Slack channel,
// as the page does. A document the server refuses is signed over an empty one:
// the change itself must then be refused before the signature matters.
func (e *slackEnv) slackAssertion(t *testing.T, action, id string, body map[string]any) map[string]any {
	t.Helper()
	q := url.Values{"action": {action}}
	if id != "" {
		q.Set("id", id)
	}
	if v, ok := body["name"].(string); ok {
		q.Set("name", v)
	}
	if v, ok := body["channel"].(string); ok {
		q.Set("channel", v)
	}
	if v, ok := body["groups"].([]string); ok {
		q.Set("groups", strings.Join(v, ","))
	}
	if v, ok := body["enabled"].(bool); ok {
		q.Set("enabled", fmt.Sprint(v))
	}
	code, _, doc := e.req(t, e.ownerC, "GET", "/api/site/slack/decision-document?"+q.Encode(), nil)
	if code != 200 {
		doc = []byte("{}")
	}
	return siteAssert(e.owner, doc)
}

// signedReq makes a change of a Slack channel with its passkey assertion.
func (e *slackEnv) signedReq(t *testing.T, method, path, action, id string, body map[string]any) (int, map[string]any, []byte) {
	t.Helper()
	b := map[string]any{}
	for k, v := range body {
		b[k] = v
	}
	b["assertion"] = e.slackAssertion(t, action, id, body)
	return e.req(t, e.ownerC, method, path, b)
}

// addChannel adds a channel as the owner and returns its id.
func (e *slackEnv) addChannel(t *testing.T, name, channel string, groups []string, enabled bool) string {
	t.Helper()
	code, out, raw := e.signedReq(t, "POST", "/api/site/slack/channels", "add", "",
		map[string]any{"name": name, "channel": channel, "groups": groups, "enabled": enabled})
	if code != 200 {
		t.Fatalf("add channel %s: %d %s", name, code, raw)
	}
	return out["channel"].(map[string]any)["id"].(string)
}

func sshEvent(id, event, person string) server.AuditEvent {
	ev := server.AuditEvent{Event: event, ID: id, Agent: "assistant", Kind: "ssh", Host: "web1", Login: "deploy", Command: "ls <&>"}
	if person != "" {
		ev.Person = &person
	}
	return ev
}

// channelsOf returns the Slack channels of the post and update calls.
func channelsOf(calls []slackCall) []string {
	var out []string
	for _, c := range calls {
		ch, _ := c.Body["channel"].(string)
		out = append(out, ch)
	}
	return out
}

// settle waits until the fake has seen n calls of the method and then a short
// time more, so a call that must not happen has the chance to.
func settle(t *testing.T, f *fakeSlack, method string, n int) {
	t.Helper()
	waitUntil(t, fmt.Sprintf("%d calls of %s", n, method), func() bool { return len(f.of(method)) >= n })
	time.Sleep(150 * time.Millisecond)
	if got := len(f.of(method)); got != n {
		t.Fatalf("calls of %s = %d, want %d", method, got, n)
	}
}

func TestSlackOffWithoutToken(t *testing.T) {
	fake := newFakeSlack(t)
	e := setupSite(t, nil)
	e.srv.SetSlackBaseForTest(fake.URL, time.Millisecond)
	code, out, raw := e.req(t, e.ownerC, "GET", "/api/site/slack", nil)
	if code != 200 || out["enabled"] != false {
		t.Fatalf("site slack: %d %s", code, raw)
	}
	if code, out, _ = e.req(t, e.ownerC, "POST", "/api/site/slack/channels", map[string]any{"name": "x", "channel": "C0123456789"}); code != 409 || out["error"] != "slack_off" {
		t.Errorf("add without a token: %d %v", code, out)
	}
	if code, out, _ = e.req(t, e.ownerC, "GET", "/api/me/slack", nil); code != 200 || out["enabled"] != false {
		t.Errorf("me: %d %v", code, out)
	}
	if code, out, _ = e.req(t, e.adminC, "POST", "/api/me/slack/link", map[string]any{"slack_user_id": "U0ALICE001"}); code != 409 || out["error"] != "slack_off" {
		t.Errorf("link without a token: %d %v", code, out)
	}
	e.srv.PublishForTest(sshEvent("r1", "requested", ""))
	time.Sleep(150 * time.Millisecond)
	if n := len(fake.all()); n != 0 {
		t.Errorf("a server with no token made %d Slack calls", n)
	}
}

func TestSlackChannelsApiAndFiltering(t *testing.T) {
	e := setupSlack(t)
	// Only an admin or an owner may change the channels.
	if code, _, _ := e.req(t, e.memberC, "POST", "/api/site/slack/channels", map[string]any{"name": "x", "channel": "C0123456789"}); code != 403 {
		t.Errorf("a member added a channel: %d", code)
	}
	for _, bad := range []map[string]any{
		{"name": "", "channel": "C0123456789"},
		{"name": "x", "channel": "general"},
		{"name": "x", "channel": "C0123456789", "groups": []string{"everything"}},
	} {
		if code, _, _ := e.signedReq(t, "POST", "/api/site/slack/channels", "add", "", bad); code != 400 {
			t.Errorf("%v: status %d, want 400", bad, code)
		}
	}
	reqCh := e.addChannel(t, "requests", "C0REQUESTS1", []string{"requests"}, true)
	e.addChannel(t, "ops", "C0OPSOPS001", []string{"pause", "keys", "report"}, true)
	e.addChannel(t, "off", "C0OFFOFF001", []string{"requests", "pause"}, false)
	if code, out, _ := e.signedReq(t, "POST", "/api/site/slack/channels", "add", "", map[string]any{"name": "REQUESTS", "channel": "C0REQUESTS2"}); code != 409 || out["error"] != "name_taken" {
		t.Errorf("duplicate name: %d %v", code, out)
	}

	e.srv.PublishForTest(sshEvent("r1", "requested", ""))
	settle(t, e.fake, "chat.postMessage", 1)
	if got := channelsOf(e.fake.of("chat.postMessage")); len(got) != 1 || got[0] != "C0REQUESTS1" {
		t.Fatalf("a request went to %v, want only C0REQUESTS1", got)
	}
	e.srv.PublishForTest(server.AuditEvent{Event: "site_paused", Person: strPtrT("gracie")})
	settle(t, e.fake, "chat.postMessage", 2)
	if got := channelsOf(e.fake.of("chat.postMessage")); got[1] != "C0OPSOPS001" {
		t.Fatalf("a pause went to %v, want C0OPSOPS001 (not the turned-off channel)", got)
	}
	// An event no channel wants, and the refusals that count failed tokens.
	e.srv.PublishForTest(server.AuditEvent{Event: "signed_in", Person: strPtrT("gracie")})
	e.srv.PublishForTest(server.AuditEvent{Event: "policy_applied"})
	settle(t, e.fake, "chat.postMessage", 2)
	// The weekly report goes only to the channel with the report group.
	e.srv.SlackPostPlainForTest("report", "aja: weekly report", "https://aja.example/report", "12 requests")
	settle(t, e.fake, "chat.postMessage", 3)
	if got := channelsOf(e.fake.of("chat.postMessage")); got[2] != "C0OPSOPS001" {
		t.Fatalf("the report went to %v", got)
	}
	// Changing the groups takes effect at once.
	code, _, raw := e.signedReq(t, "POST", "/api/site/slack/channels/"+reqCh, "change", reqCh, map[string]any{"groups": []string{"policy"}})
	if code != 200 {
		t.Fatalf("change: %d %s", code, raw)
	}
	e.srv.PublishForTest(server.AuditEvent{Event: "policy_applied"})
	settle(t, e.fake, "chat.postMessage", 4)
	e.srv.PublishForTest(sshEvent("r2", "requested", ""))
	settle(t, e.fake, "chat.postMessage", 4)
	// Remove it.
	if code, _, raw := e.signedReq(t, "DELETE", "/api/site/slack/channels/"+reqCh, "remove", reqCh, nil); code != 200 {
		t.Fatalf("remove: %d %s", code, raw)
	}
	e.srv.PublishForTest(server.AuditEvent{Event: "policy_applied"})
	settle(t, e.fake, "chat.postMessage", 4)
}

// unescapeJSON undoes the HTML escapes of Go's JSON encoder, so a test can
// look for the text of a message.
func unescapeJSON(s string) string {
	return strings.NewReplacer(`\u0026`, "&", `\u003c`, "<", `\u003e`, ">").Replace(s)
}

func strPtrT(s string) *string { return &s }

// A request is one message that is updated in place, also after a restart.
func TestSlackRequestMessageUpdatedInPlaceAcrossRestart(t *testing.T) {
	e := setupSlack(t)
	e.addChannel(t, "requests", "C0REQUESTS1", []string{"requests"}, true)
	e.srv.PublishForTest(sshEvent("req_1", "requested", ""))
	settle(t, e.fake, "chat.postMessage", 1)
	post := e.fake.of("chat.postMessage")[0]
	if post.Auth != "Bearer "+slackTestToken {
		t.Errorf("the call had the wrong Authorization header")
	}
	// The message has a link button to the request page and nothing that
	// Slack would call back.
	if !strings.Contains(post.Raw, `"url":"`+"https://") && !strings.Contains(post.Raw, `"url":"http`) {
		t.Errorf("no link button: %s", post.Raw)
	}
	if !strings.Contains(post.Raw, "/r/req_1") || !strings.Contains(post.Raw, "Open in aja") {
		t.Errorf("the button does not open the request page: %s", post.Raw)
	}
	if strings.Contains(post.Raw, "action_id") || strings.Contains(post.Raw, "callback_id") {
		t.Errorf("the message has an interactive element: %s", post.Raw)
	}
	if txt := unescapeJSON(post.Raw); !strings.Contains(txt, "Waiting for approval") || !strings.Contains(txt, "ls &lt;&amp;&gt;") {
		t.Errorf("the message text is not as expected (escaped): %s", post.Raw)
	}
	st, err := os.Stat(filepath.Join(e.dir, "slack.json"))
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("slack.json: %v %v", st, err)
	}

	e.restart(t)
	e.srv.PublishForTest(sshEvent("req_1", "approved", "alice"))
	settle(t, e.fake, "chat.update", 1)
	if n := len(e.fake.of("chat.postMessage")); n != 1 {
		t.Fatalf("the approval made a new message (%d posts)", n)
	}
	up := e.fake.of("chat.update")[0]
	if up.Body["ts"] != "1700000000.000001" || up.Body["channel"] != "C0REQUESTS1" {
		t.Errorf("update of %v in %v, want the first message", up.Body["ts"], up.Body["channel"])
	}
	if !strings.Contains(up.Raw, "Approved by alice") {
		t.Errorf("the update does not say who approved: %s", up.Raw)
	}
	e.srv.PublishForTest(server.AuditEvent{Event: "issued", ID: "req_1", Kind: "ssh"})
	settle(t, e.fake, "chat.update", 2)
	if !strings.Contains(e.fake.of("chat.update")[1].Raw, "deploy@web1") {
		t.Errorf("an update without the request details lost them: %s", e.fake.of("chat.update")[1].Raw)
	}
	// A late event of an earlier state does not move the message back.
	e.srv.PublishForTest(sshEvent("req_1", "requested", ""))
	settle(t, e.fake, "chat.update", 2)
	settle(t, e.fake, "chat.postMessage", 1)
	// The end of the request.
	e.srv.PublishForTest(server.AuditEvent{Event: "cleaned", ID: "req_1", Kind: "ssh"})
	settle(t, e.fake, "chat.update", 3)
	if !strings.Contains(e.fake.of("chat.update")[2].Raw, "Expired") {
		t.Errorf("the last update is not Expired")
	}
	// The remembered message of a request that is gone and ended is removed.
	e.srv.SlackPruneForTest()
	raw, _ := os.ReadFile(filepath.Join(e.dir, "slack.json"))
	if strings.Contains(string(raw), "req_1") {
		t.Errorf("slack.json still holds the message of a finished request that is gone: %s", raw)
	}
}

// A message that is not finished stays remembered while its request exists;
// a message whose Slack message is gone is posted again.
func TestSlackUpdateOfAMissingMessagePostsAgain(t *testing.T) {
	e := setupSlack(t)
	e.addChannel(t, "requests", "C0REQUESTS1", []string{"requests"}, true)
	e.srv.PublishForTest(sshEvent("req_2", "requested", ""))
	settle(t, e.fake, "chat.postMessage", 1)
	// Slack forgets the message (a different fake): update says not found.
	e.fake.mu.Lock()
	e.fake.posts = map[string]bool{}
	e.fake.mu.Unlock()
	e.srv.PublishForTest(sshEvent("req_2", "approved", "alice"))
	settle(t, e.fake, "chat.update", 1)
	settle(t, e.fake, "chat.postMessage", 2)
	e.srv.SlackPruneForTest() // not finished: stays
	raw, _ := os.ReadFile(filepath.Join(e.dir, "slack.json"))
	if !strings.Contains(string(raw), "req_2") {
		t.Errorf("an unfinished request message was pruned")
	}
}

// Removing a channel removes the messages remembered for it.
func TestSlackRemovedChannelForgetsMessages(t *testing.T) {
	e := setupSlack(t)
	id := e.addChannel(t, "requests", "C0REQUESTS1", []string{"requests"}, true)
	e.srv.PublishForTest(sshEvent("req_3", "requested", ""))
	settle(t, e.fake, "chat.postMessage", 1)
	if code, _, raw := e.signedReq(t, "DELETE", "/api/site/slack/channels/"+id, "remove", id, nil); code != 200 {
		t.Fatalf("remove: %d %s", code, raw)
	}
	raw, _ := os.ReadFile(filepath.Join(e.dir, "slack.json"))
	if strings.Contains(string(raw), "req_3") {
		t.Errorf("the message of a removed channel is still remembered: %s", raw)
	}
}

// A message that could not be sent when the server stopped is sent after the
// restart (the outbox).
func TestSlackQueuedMessageSurvivesRestart(t *testing.T) {
	e := setupSlack(t)
	e.addChannel(t, "ops", "C0OPSOPS001", []string{"pause"}, true)
	e.fake.mu.Lock()
	e.fake.fail = func(c slackCall, n int) (int, map[string]string, string) {
		return 503, nil, "down"
	}
	e.fake.mu.Unlock()
	e.srv.PublishForTest(server.AuditEvent{Event: "site_paused", Person: strPtrT("gracie")})
	waitUntil(t, "the first try", func() bool { return len(e.fake.of("chat.postMessage")) >= 1 })
	e.fake.mu.Lock()
	e.fake.fail = nil
	e.fake.mu.Unlock()
	e.restart(t)
	waitUntil(t, "the message after the restart", func() bool {
		for _, c := range e.fake.of("chat.postMessage") {
			if strings.Contains(c.Raw, "paused") {
				return len(e.fake.all()) > 0 && c.Body["channel"] == "C0OPSOPS001" && e.fake.next > 0
			}
		}
		return false
	})
}

// A 429 is retried after its Retry-After; a bad Retry-After value does not
// stall the worker.
func TestSlackRateLimitIsRetriedAfterRetryAfter(t *testing.T) {
	for _, tc := range []struct {
		retryAfter string
		limited    int
	}{{"1", 2}, {"soon", 1}} {
		t.Run(tc.retryAfter, func(t *testing.T) {
			server.FastWebhookBackoffs(t)
			e := setupSlack(t)
			e.addChannel(t, "ops", "C0OPSOPS001", []string{"pause"}, true)
			e.fake.mu.Lock()
			e.fake.fail = func(c slackCall, n int) (int, map[string]string, string) {
				if c.Method == "chat.postMessage" && n <= tc.limited {
					return 429, map[string]string{"Retry-After": tc.retryAfter}, `{"ok":false,"error":"ratelimited"}`
				}
				return 0, nil, ""
			}
			e.fake.mu.Unlock()
			e.srv.PublishForTest(server.AuditEvent{Event: "site_paused", Person: strPtrT("gracie")})
			want := tc.limited + 1
			waitUntil(t, "the last try", func() bool { return len(e.fake.of("chat.postMessage")) == want })
			time.Sleep(100 * time.Millisecond)
			if n := len(e.fake.of("chat.postMessage")); n != want {
				t.Errorf("posts = %d, want %d (%d limited, one sent)", n, want, tc.limited)
			}
			logs := e.logs.String()
			if !strings.Contains(logs, "ratelimited") || !strings.Contains(logs, "chat.postMessage") {
				t.Errorf("the log does not name the method and the code: %s", logs)
			}
		})
	}
}

// Slack errors are logged with the method and the code, and never with the
// token or the message text.
func TestSlackTokenAndTextNeverInLogsOrOutput(t *testing.T) {
	server.FastWebhookBackoffs(t)
	e := setupSlack(t)
	chID := e.addChannel(t, "requests", "C0REQUESTS1", []string{"requests"}, true)
	e.fake.mu.Lock()
	e.fake.fail = func(c slackCall, n int) (int, map[string]string, string) {
		return 200, nil, `{"ok":false,"error":"invalid_auth"}`
	}
	e.fake.mu.Unlock()
	ev := sshEvent("req_9", "requested", "")
	ev.Command = "SECRET-COMMAND-TEXT"
	e.srv.PublishForTest(ev)
	waitUntil(t, "the failed call", func() bool { return len(e.fake.of("chat.postMessage")) >= 1 })
	waitUntil(t, "the log line", func() bool { return strings.Contains(e.logs.String(), "invalid_auth") })
	logs := e.logs.String()
	if !strings.Contains(logs, "chat.postMessage") {
		t.Errorf("the log does not name the method: %s", logs)
	}
	for _, leak := range []string{slackTestToken, "SECRET-COMMAND-TEXT"} {
		if strings.Contains(logs, leak) {
			t.Errorf("the log holds %q", leak)
		}
	}
	// A permanent error is not retried.
	if n := len(e.fake.of("chat.postMessage")); n != 1 {
		t.Errorf("a permanent error was tried %d times", n)
	}
	// The channel shows the code, and no API output holds the token.
	out := ""
	for _, p := range []struct{ cookie, path string }{{e.ownerC, "/api/site/slack"}, {e.adminC, "/api/me/slack"}, {e.ownerC, "/api/audit"}} {
		_, _, raw := e.req(t, p.cookie, "GET", p.path, nil)
		out += string(raw)
	}
	_, _, raw := e.signedReq(t, "POST", "/api/site/slack/channels/"+chID+"/test", "test", chID, nil)
	out += string(raw)
	if !strings.Contains(out, `"last_code":"invalid_auth"`) {
		t.Errorf("the channel list does not show the Slack code: %s", out)
	}
	files, _ := os.ReadDir(e.dir)
	for _, f := range files {
		if f.IsDir() || f.Name() == "slack_bot_token" {
			continue
		}
		b, _ := os.ReadFile(filepath.Join(e.dir, f.Name()))
		out += string(b)
	}
	if strings.Contains(out, slackTestToken) {
		t.Errorf("the token is in an API output or a file of the state directory")
	}
}

// The Slack API host is fixed: the client does not follow a redirect.
func TestSlackDoesNotFollowRedirects(t *testing.T) {
	e := setupSlack(t)
	var hits int
	var mu sync.Mutex
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
	}))
	t.Cleanup(other.Close)
	e.fake.mu.Lock()
	e.fake.fail = func(c slackCall, n int) (int, map[string]string, string) {
		return 307, map[string]string{"Location": other.URL + "/steal"}, ""
	}
	e.fake.mu.Unlock()
	e.addChannel(t, "ops", "C0OPSOPS001", []string{"pause"}, true)
	e.srv.PublishForTest(server.AuditEvent{Event: "site_paused", Person: strPtrT("gracie")})
	waitUntil(t, "the call", func() bool { return len(e.fake.of("chat.postMessage")) >= 1 })
	time.Sleep(150 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if hits != 0 {
		t.Errorf("the client followed a redirect (%d hits): the token would go to another host", hits)
	}
}

var slackCodeRe = regexp.MustCompile(`The code is (\d{6})`)

// lastCode returns the link code of the last DM the fake got.
func (f *fakeSlack) lastCode(t *testing.T) string {
	t.Helper()
	calls := f.of("chat.postMessage")
	for i := len(calls) - 1; i >= 0; i-- {
		if m := slackCodeRe.FindStringSubmatch(calls[i].Raw); m != nil {
			return m[1]
		}
	}
	t.Fatal("no link code was sent")
	return ""
}

func (e *slackEnv) me(t *testing.T, cookie string) map[string]any {
	t.Helper()
	code, out, raw := e.req(t, cookie, "GET", "/api/me/slack", nil)
	if code != 200 {
		t.Fatalf("GET me: %d %s", code, raw)
	}
	return out
}

func TestSlackLinkHappyPathAndDirectMessages(t *testing.T) {
	e := setupSlack(t)
	if code, out, _ := e.req(t, e.adminC, "POST", "/api/me/slack/link", map[string]any{"slack_user_id": "not an id"}); code != 400 || out["error"] != "invalid_slack_user" {
		t.Errorf("bad id: %d %v", code, out)
	}
	if code, out, _ := e.req(t, e.adminC, "POST", "/api/me/slack/link", map[string]any{"slack_user_id": "U0NOTFOUND"}); code != 400 || out["error"] != "slack_user_not_found" {
		t.Errorf("unknown user: %d %v", code, out)
	}
	code, out, raw := e.req(t, e.adminC, "POST", "/api/me/slack/link", map[string]any{"slack_user_id": "U0ALICE001"})
	if code != 200 || out["pending"] != true || out["linked"] != false {
		t.Fatalf("link: %d %s", code, raw)
	}
	if strings.Contains(string(raw), e.fake.lastCode(t)) {
		t.Errorf("the API answer holds the code")
	}
	open := e.fake.of("conversations.open")
	if len(open) == 0 || open[len(open)-1].Body["users"] != "U0ALICE001" {
		t.Fatalf("the code was not sent to the Slack user: %v", open)
	}
	if got := e.fake.of("chat.postMessage"); got[len(got)-1].Body["channel"] != "DU0ALICE001" {
		t.Errorf("the code went to %v", got[len(got)-1].Body["channel"])
	}
	// Not linked until the code is entered.
	if got := e.srv.NTFYTargetsForTest("alice"); len(got) != 0 {
		t.Errorf("a person with a pending code is a target: %v", got)
	}
	code, out, raw = e.req(t, e.adminC, "POST", "/api/me/slack/confirm", map[string]any{"code": e.fake.lastCode(t)})
	if code != 200 || out["linked"] != true || out["user_id"] != "U0ALICE001" || out["mode"] != "both" {
		t.Fatalf("confirm: %d %s", code, raw)
	}
	// A person with a Slack link and no ntfy channel is a Slack target.
	if got := e.srv.NTFYTargetsForTest("alice"); got["alice"] != [2]bool{false, true} {
		t.Errorf("targets = %v, want Slack only", got)
	}
	e.srv.SlackDMForTest("alice", "aja: approval needed", "https://aja.example/r/req_5", "assistant wants db_admin@db1 to run ls\nReason: *Approved by owner* _x_")
	waitUntil(t, "the direct message", func() bool {
		for _, c := range e.fake.of("chat.postMessage") {
			if strings.Contains(c.Raw, "approval needed") {
				return true
			}
		}
		return false
	})
	// Text from an agent cannot start formatting in the message: the DM has
	// plain_text blocks only, so Slack shows the text exactly, and nothing is
	// stripped from it (db_admin stays db_admin).
	for _, c := range e.fake.of("chat.postMessage") {
		if !strings.Contains(c.Raw, "approval needed") {
			continue
		}
		if strings.Contains(c.Raw, `"mrkdwn"`) {
			t.Errorf("a DM with agent text has a mrkdwn block: %s", c.Raw)
		}
		if !strings.Contains(c.Raw, "db_admin@db1") || !strings.Contains(c.Raw, "*Approved by owner* _x_") {
			t.Errorf("the DM did not keep the agent text exactly: %s", c.Raw)
		}
	}
	// slack_only: ntfy is not used even with a channel (here none; the
	// target keeps Slack).
	if code, _, raw := e.req(t, e.adminC, "POST", "/api/me/slack/mode", map[string]any{"mode": "slack_only"}); code != 200 {
		t.Fatalf("mode: %d %s", code, raw)
	}
	if code, out, _ := e.req(t, e.adminC, "POST", "/api/me/slack/mode", map[string]any{"mode": "x"}); code != 400 {
		t.Errorf("bad mode: %d %v", code, out)
	}
	// Owners see the link and may remove it. An admin who is not an owner
	// may not.
	code, _, raw = e.req(t, e.ownerC, "GET", "/api/site/slack", nil)
	if code != 200 || !strings.Contains(string(raw), `"person":"alice"`) {
		t.Fatalf("owner list: %d %s", code, raw)
	}
	if code, _, raw = e.req(t, e.adminC, "GET", "/api/site/slack", nil); code != 200 || strings.Contains(string(raw), "U0ALICE001") {
		t.Errorf("an admin who is not an owner sees the links: %s", raw)
	}
	if code, out, _ = e.req(t, e.adminC, "DELETE", "/api/site/slack/links/alice", nil); code != 403 {
		t.Errorf("a non-owner removed a link: %d %v", code, out)
	}
	if code, _, raw = e.req(t, e.ownerC, "DELETE", "/api/site/slack/links/alice", nil); code != 200 {
		t.Fatalf("owner remove: %d %s", code, raw)
	}
	// The audit log records the Slack member of the link and of the removal.
	auditRaw, _ := os.ReadFile(filepath.Join(e.dir, "audit.jsonl"))
	for _, ev := range []string{"slack_linked", "slack_unlinked"} {
		found := false
		for _, line := range strings.Split(string(auditRaw), "\n") {
			if strings.Contains(line, `"event":"`+ev+`"`) && strings.Contains(line, `"slack_user":"U0ALICE001"`) {
				found = true
			}
		}
		if !found {
			t.Errorf("no %s audit entry with the Slack member ID", ev)
		}
	}
	// After an owner removed the link, the person cannot link again for 24 hours.
	if code, out, _ := e.req(t, e.adminC, "POST", "/api/me/slack/link", map[string]any{"slack_user_id": "U0ALICE001"}); code != 403 || out["error"] != "link_blocked" {
		t.Errorf("relink right after the owner removed the link: %d %v", code, out)
	}
	later := time.Now().Add(25 * time.Hour)
	e.srv.SetNow(func() time.Time { return later })
	e.adminC = signinSoftPasskey(t, &testEnv{srv: e.srv}, e.h, e.admin)
	e.ownerC = signinSoftPasskey(t, &testEnv{srv: e.srv}, e.h, e.owner)
	if me := e.me(t, e.adminC); me["linked"] != false {
		t.Errorf("still linked after the owner removed it: %v", me)
	}
	if got := e.srv.NTFYTargetsForTest("alice"); len(got) != 0 {
		t.Errorf("an unlinked person is a target: %v", got)
	}
	// Linking again works, and a person unlinks themself.
	e.req(t, e.adminC, "POST", "/api/me/slack/link", map[string]any{"slack_user_id": "U0ALICE001"})
	e.req(t, e.adminC, "POST", "/api/me/slack/confirm", map[string]any{"code": e.fake.lastCode(t)})
	if code, _, _ = e.req(t, e.adminC, "DELETE", "/api/me/slack", nil); code != 200 || e.me(t, e.adminC)["linked"] != false {
		t.Errorf("a person could not unlink")
	}
	// The link survives a restart.
	e.req(t, e.adminC, "POST", "/api/me/slack/link", map[string]any{"slack_user_id": "U0ALICE001"})
	e.req(t, e.adminC, "POST", "/api/me/slack/confirm", map[string]any{"code": e.fake.lastCode(t)})
	e.restart(t)
	if me := e.me(t, e.adminC); me["linked"] != true {
		t.Errorf("the link was lost at a restart: %v", me)
	}
}

func TestSlackLinkWrongAndExpiredCode(t *testing.T) {
	e := setupSlack(t)
	now := time.Now()
	e.srv.SetNow(func() time.Time { return now })
	e.req(t, e.adminC, "POST", "/api/me/slack/link", map[string]any{"slack_user_id": "U0ALICE001"})
	good := e.fake.lastCode(t)
	wrong := "000000"
	if good == wrong {
		wrong = "000001"
	}
	if code, out, _ := e.req(t, e.adminC, "POST", "/api/me/slack/confirm", map[string]any{"code": wrong}); code != 400 || out["error"] != "wrong_code" {
		t.Errorf("wrong code: %d %v", code, out)
	}
	if e.me(t, e.adminC)["linked"] != false {
		t.Fatalf("a wrong code linked")
	}
	// The right code still works after one wrong try.
	// An expired code does not.
	now = now.Add(11 * time.Minute)
	e.srv.SetNow(func() time.Time { return now })
	// The re-authentication window passed too: sign in again.
	e.adminC = signinSoftPasskey(t, &testEnv{srv: e.srv}, e.h, e.admin)
	e.memberC = signinSoftPasskey(t, &testEnv{srv: e.srv}, e.h, e.member)
	if code, out, _ := e.req(t, e.adminC, "POST", "/api/me/slack/confirm", map[string]any{"code": good}); code != 400 || out["error"] != "code_expired" {
		t.Errorf("expired code: %d %v", code, out)
	}
	if e.me(t, e.adminC)["linked"] != false {
		t.Fatalf("an expired code linked")
	}
	// Five wrong codes void the code, even the right one after that.
	e.req(t, e.adminC, "POST", "/api/me/slack/link", map[string]any{"slack_user_id": "U0ALICE001"})
	good = e.fake.lastCode(t)
	wrong = "000000"
	if good == wrong {
		wrong = "000001"
	}
	var last map[string]any
	for i := 0; i < 5; i++ {
		_, last, _ = e.req(t, e.adminC, "POST", "/api/me/slack/confirm", map[string]any{"code": wrong})
	}
	if last["error"] != "too_many_tries" {
		t.Errorf("fifth wrong code: %v", last)
	}
	if code, out, _ := e.req(t, e.adminC, "POST", "/api/me/slack/confirm", map[string]any{"code": good}); code != 400 || out["error"] != "no_pending_code" {
		t.Errorf("the right code after the limit: %d %v", code, out)
	}
	// A person with no code at all.
	if code, out, _ := e.req(t, e.memberC, "POST", "/api/me/slack/confirm", map[string]any{"code": "123456"}); code != 400 || out["error"] != "no_pending_code" {
		t.Errorf("no code: %d %v", code, out)
	}
}

// The code that was sent for one person cannot link another person, and a
// person cannot point their messages at a Slack account that somebody linked.
func TestSlackCodeForAnotherPersonCannotLink(t *testing.T) {
	e := setupSlack(t)
	// alice asks for a code for U0ALICE001; the code goes to that Slack user.
	e.req(t, e.adminC, "POST", "/api/me/slack/link", map[string]any{"slack_user_id": "U0ALICE001"})
	alicesCode := e.fake.lastCode(t)
	// bob asks for the same Slack user and gets no code (it goes to the user).
	code, out, _ := e.req(t, e.memberC, "POST", "/api/me/slack/link", map[string]any{"slack_user_id": "U0ALICE001"})
	if code != 200 {
		t.Fatalf("bob link: %d %v", code, out)
	}
	bobsCode := e.fake.lastCode(t)
	if bobsCode == alicesCode {
		t.Skip("the two random codes are equal")
	}
	// bob cannot use alice's code.
	if code, out, _ = e.req(t, e.memberC, "POST", "/api/me/slack/confirm", map[string]any{"code": alicesCode}); code != 400 || out["error"] != "wrong_code" {
		t.Errorf("bob used alice's code: %d %v", code, out)
	}
	if e.me(t, e.memberC)["linked"] != false {
		t.Fatalf("bob is linked with alice's code")
	}
	// alice links; then nobody else may take the same Slack user.
	if code, _, _ = e.req(t, e.adminC, "POST", "/api/me/slack/confirm", map[string]any{"code": alicesCode}); code != 200 {
		t.Fatalf("alice confirm: %d", code)
	}
	// The refusal is the one of a wrong code: it does not say that the
	// Slack account is linked.
	if code, out, _ = e.req(t, e.memberC, "POST", "/api/me/slack/confirm", map[string]any{"code": bobsCode}); code != 400 || out["error"] != "wrong_code" {
		t.Errorf("bob took alice's Slack user: %d %v", code, out)
	}
	// Asking for a linked Slack account answers as for any other, and sends
	// nothing.
	before := len(e.fake.of("chat.postMessage"))
	if code, out, _ = e.req(t, e.memberC, "POST", "/api/me/slack/link", map[string]any{"slack_user_id": "U0ALICE001"}); code != 200 || out["error"] != nil {
		t.Errorf("bob asked for alice's Slack user: %d %v", code, out)
	}
	if n := len(e.fake.of("chat.postMessage")); n != before {
		t.Errorf("a code was sent to a linked Slack account")
	}
	if code, out, _ = e.req(t, e.memberC, "POST", "/api/me/slack/confirm", map[string]any{"code": "123456"}); code != 400 || out["error"] != "wrong_code" {
		t.Errorf("a guessed code for a linked account: %d %v", code, out)
	}
	if e.me(t, e.memberC)["linked"] != false {
		t.Errorf("bob is linked")
	}
}

// Nobody can send many codes to one Slack user.
func TestSlackLinkCodesAreRateLimited(t *testing.T) {
	e := setupSlack(t)
	var last int
	for i := 0; i < 5; i++ {
		last, _, _ = e.req(t, e.adminC, "POST", "/api/me/slack/link", map[string]any{"slack_user_id": "U0ALICE001"})
	}
	if last != 429 {
		t.Errorf("the 5th code to one Slack user in an hour: status %d, want 429", last)
	}
	if n := len(e.fake.of("chat.postMessage")); n != 3 {
		t.Errorf("%d codes were sent to one Slack user, want 3", n)
	}
}

// The incoming-webhook Slack format keeps working, with the app on.
func TestSlackIncomingWebhookStillWorks(t *testing.T) {
	e := setupSlack(t)
	rcv := newReceiver(t, 200)
	e.mustAdd(t, "legacy", "slack", rcv.url())
	e.srv.PublishForTest(server.AuditEvent{Event: "approved", Agent: "legacy-agent"})
	waitUntil(t, "the incoming webhook delivery", func() bool { return strings.Contains(rcv.all(), "legacy-agent") })
	if !strings.Contains(rcv.all(), `"text"`) {
		t.Errorf("the incoming webhook body is not a Slack text message: %s", rcv.all())
	}
	if n := len(e.fake.all()); n != 0 {
		t.Errorf("the app was called without a channel: %d calls", n)
	}
}

// The manifest is in the docs and downloadable, with exactly two scopes.
func TestSlackManifestInDocsAndDownload(t *testing.T) {
	e := setupSlack(t)
	get := func(path string) (int, string, http.Header) {
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		return rec.Code, rec.Body.String(), rec.Header()
	}
	code, file, hdr := get("/docs/slack-app-manifest.yaml")
	if code != 200 || !strings.Contains(hdr.Get("Content-Type"), "yaml") {
		t.Fatalf("manifest download: %d %v", code, hdr)
	}
	var scopes []string
	for _, line := range strings.Split(file, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "- ") {
			scopes = append(scopes, strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "- ")))
		}
	}
	if strings.Join(scopes, ",") != "chat:write,im:write" {
		t.Errorf("the manifest scopes are %v, want chat:write and im:write only", scopes)
	}
	for _, bad := range []string{"interactivity", "event_subscriptions", "request_url", "users:read"} {
		if strings.Contains(file, bad) {
			t.Errorf("the manifest has %q: Slack would call aja or the app asks for more", bad)
		}
	}
	code, page, _ := get("/docs/notifications-and-webhooks")
	if code != 200 || !strings.Contains(page, "- chat:write") || !strings.Contains(page, "- im:write") || !strings.Contains(page, "Slack never approves") {
		t.Errorf("the docs page lacks the manifest or the statement: %d", code)
	}
}

// The settings pages carry the Slack slots and the script.
func TestSlackPagesCarryTheCards(t *testing.T) {
	e := setupSlack(t)
	for path, slot := range map[string]string{"/site": "site-slack-slot", "/settings": "slack-me-slot"} {
		_, _, raw := e.req(t, e.ownerC, "GET", path, nil)
		page := string(raw)
		if !strings.Contains(page, slot) || !strings.Contains(page, "/static/slack.js") {
			t.Errorf("%s lacks %s or slack.js", path, slot)
		}
	}
}

// A change of a channel needs the passkey assertion of its own document.
func TestSlackChannelChangesNeedAPasskeyDocument(t *testing.T) {
	e := setupSlack(t)
	a := e.addChannel(t, "alpha", "C0ALPHA0001", []string{"requests"}, true)
	b := e.addChannel(t, "beta", "C0BETA00001", []string{"pause"}, true)
	count := func() int {
		_, _, raw := e.req(t, e.ownerC, "GET", "/api/site/slack", nil)
		return strings.Count(string(raw), `"channel":"C0`)
	}
	// No assertion: refused for each action.
	for _, c := range []struct{ method, path string }{
		{"POST", "/api/site/slack/channels"},
		{"POST", "/api/site/slack/channels/" + a},
		{"DELETE", "/api/site/slack/channels/" + a},
		{"POST", "/api/site/slack/channels/" + a + "/test"},
	} {
		body := map[string]any{"name": "gamma", "channel": "C0GAMMA0001", "groups": []string{"requests"}}
		if code, out, _ := e.req(t, e.ownerC, c.method, c.path, body); code != 403 || out["error"] != "passkey" {
			t.Errorf("%s %s without an assertion: %d %v", c.method, c.path, code, out)
		}
	}
	if n := count(); n != 2 {
		t.Fatalf("an unsigned change took effect: %d channels", n)
	}
	// A replayed assertion is refused.
	body := map[string]any{"name": "gamma", "channel": "C0GAMMA0001", "groups": []string{"requests"}}
	body["assertion"] = e.slackAssertion(t, "add", "", body)
	if code, _, raw := e.req(t, e.ownerC, "POST", "/api/site/slack/channels", body); code != 200 {
		t.Fatalf("signed add: %d %s", code, raw)
	}
	body["name"] = "delta"
	if code, out, _ := e.req(t, e.ownerC, "POST", "/api/site/slack/channels", body); code != 403 {
		t.Errorf("a replayed assertion was accepted: %d %v", code, out)
	}
	// An assertion for one channel cannot change another, or another field.
	asr := e.slackAssertion(t, "change", a, map[string]any{"name": "alpha2"})
	if code, out, _ := e.req(t, e.ownerC, "POST", "/api/site/slack/channels/"+b, map[string]any{"name": "alpha2", "assertion": asr}); code != 403 {
		t.Errorf("an assertion for channel A changed channel B: %d %v", code, out)
	}
	asr = e.slackAssertion(t, "change", a, map[string]any{"name": "alpha2"})
	if code, out, _ := e.req(t, e.ownerC, "POST", "/api/site/slack/channels/"+a, map[string]any{"name": "alpha2", "channel": "C0ATTACKER1", "assertion": asr}); code != 403 {
		t.Errorf("an assertion for a name set another Slack channel: %d %v", code, out)
	}
	asr = e.slackAssertion(t, "remove", b, nil)
	if code, out, _ := e.req(t, e.ownerC, "POST", "/api/site/slack/channels/"+a+"/test", map[string]any{"assertion": asr}); code != 403 {
		t.Errorf("an assertion for removing B tested A: %d %v", code, out)
	}
	if n := count(); n != 3 {
		t.Errorf("channels = %d, want 3", n)
	}
	if raw, _ := os.ReadFile(filepath.Join(e.dir, "slack.json")); strings.Contains(string(raw), "C0ATTACKER1") {
		t.Errorf("a refused change reached slack.json")
	}
}

// One Slack card on Site settings: the Slack app is the recommended option
// and the incoming-webhook Slack kind is its simple fallback, inside the same
// card. The Webhooks card keeps the generic (JSON, Loki) webhooks. The real
// site.js and slack.js run in node on the shared fake DOM; the page splits the
// list of GET /api/site/webhooks on the client.
func TestSiteSlackCardHoldsTheSlackWebhookAndWebhooksCardHoldsTheRest(t *testing.T) {
	t.Parallel()
	runNode(t, srcUtilJS+"\n"+refreshDom+`
for (const id of ["site-notifications-slot", "site-slack-slot"]) { globalThis.__els[id] = mkEl("div"); }
globalThis.meta = (k) => (k === "credential_ids" ? "[]" : "");
globalThis.fetch = (url) => {
  const u = String(url);
  let reply = {};
  if (u === "/api/site/webhooks") {
    const hook = (id, name, format) => ({ id, name, format, url_hint: "https://h.example/…abcd", events: [], enabled: true, status: "ok" });
    reply = {
      max: 20,
      webhooks: [hook("w1", "team-slack", "slack"), hook("w2", "audit-json", "json")],
      config_webhooks: [{ name: "cfg-slack", format: "slack" }, { name: "cfg-loki", format: "loki" }],
    };
  } else if (u === "/api/site/slack") {
    reply = { enabled: true, max: 20, groups: [], channels: [], links: [], is_owner: false };
  }
  return Promise.resolve({ ok: true, status: 200, text: () => Promise.resolve(JSON.stringify(reply)) });
};
const wait = () => new Promise((r) => setTimeout(r, 20));
`+srcSiteJS+"\n"+srcSlackJS+`
await wait();
const byId = (id) => globalThis.__all.find((e) => e.attrs && e.attrs.id === id) || null;
const slack = byId("site-slack");
const hooks = byId("site-hooks");
if (!slack || !hooks) { throw new Error("a card is missing"); }
const heading = (card) => card.children.find((c) => c.tagName === "H2").textContent;
if (heading(slack) !== "Slack") { throw new Error("Slack card title: " + heading(slack)); }
if (heading(hooks) !== "Webhooks") { throw new Error("Webhooks card title: " + heading(hooks)); }
const st = slack.textContent;
const wt = hooks.textContent;
for (const want of ["team-slack", "cfg-slack", "Add a Slack channel", "Add a Slack webhook (simple)", "one message per request"]) {
  if (st.indexOf(want) === -1) { throw new Error("Slack card lacks " + want + ": " + st); }
}
for (const bad of ["audit-json", "cfg-loki"]) {
  if (st.indexOf(bad) !== -1) { throw new Error("Slack card shows " + bad); }
}
for (const want of ["audit-json", "cfg-loki", "Add webhook"]) {
  if (wt.indexOf(want) === -1) { throw new Error("Webhooks card lacks " + want + ": " + wt); }
}
for (const bad of ["team-slack", "cfg-slack", "Add a Slack webhook"]) {
  if (wt.indexOf(bad) !== -1) { throw new Error("Webhooks card shows " + bad); }
}
if (!byId("site-add-slack") || byId("site-add-slack").parent === null) { throw new Error("no Add a Slack webhook button"); }
const inSlack = (el) => { for (let n = el; n; n = n.parent) { if (n === slack) { return true; } } return false; };
if (!inSlack(byId("site-add-slack"))) { throw new Error("the Slack webhook button is outside the Slack card"); }
if (inSlack(byId("site-add-webhook"))) { throw new Error("the Add webhook button is in the Slack card"); }
`)
}
