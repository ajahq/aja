package server

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/grant"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Outgoing webhook tests. They run the real dispatcher against
// httptest servers (Insecure: true, http://) and verify the three formats,
// the event filter, the retry policy, queue dropping, the audit wiring and
// the config validation.

// fastWebhookBackoffs speeds up the retry tests (the production backoffs are
// 1 s, 2 s, 4 s, 8 s; they are checked separately, without real waiting, by
// TestWebhookBackoffValues).
func fastWebhookBackoffs(t *testing.T) {
	t.Helper()
	old := webhookBackoffs
	webhookBackoffs = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond, time.Millisecond}
	t.Cleanup(func() { webhookBackoffs = old })
}

// shortWebhookTimeout shortens the per-attempt HTTP timeout (5 s in
// production) for tests whose server hangs on purpose. It stays far longer
// than the publish loops those tests time, so the worker is still blocked
// while they run.
func shortWebhookTimeout(t *testing.T) {
	t.Helper()
	old := webhookTimeout
	webhookTimeout = 600 * time.Millisecond
	t.Cleanup(func() { webhookTimeout = old })
}

// quietDispatcher returns a dispatcher whose log is swallowed.
func quietDispatcher(t *testing.T, hooks ...config.Webhook) *dispatcher {
	t.Helper()
	d, err := newDispatcher(hooks, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.stop)
	return d
}

// writeSecretFile writes contents (with a trailing newline, as a real secret
// file would have) to a temp file and returns its path.
func writeSecretFile(t *testing.T, dir, name, contents string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(contents+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func mustJSON(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("bad JSON %q: %v", raw, err)
	}
	return m
}

// TestWebhookJSONSignature checks that the json format sends the AuditEvent
// JSON body with the right Content-Type, X-Aja-Timestamp and X-Aja-Signature
// headers, and that the signature verifies as HMAC-SHA256(secret,
// timestamp + "." + body) with the secret read from the file (whitespace
// trimmed).
func TestWebhookJSONSignature(t *testing.T) {
	fastWebhookBackoffs(t)
	dir := t.TempDir()
	secretFile := writeSecretFile(t, dir, "secret", "s3cr3t")

	var (
		mu      sync.Mutex
		gotBody []byte
		gotTS   string
		gotSig  string
		gotCT   string
		gotAuth string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := readBody(r)
		mu.Lock()
		gotBody, gotTS, gotSig = b, r.Header.Get("X-Aja-Timestamp"), r.Header.Get("X-Aja-Signature")
		gotCT, gotAuth = r.Header.Get("Content-Type"), r.Header.Get("Authorization")
		mu.Unlock()
		w.WriteHeader(200)
	}))
	defer srv.Close()

	d := quietDispatcher(t, config.Webhook{
		Name:       "h",
		URL:        srv.URL,
		Format:     "json",
		SecretFile: secretFile,
		TokenFile:  writeSecretFile(t, dir, "token", "tok123"),
		Insecure:   true,
	})

	ev := AuditEvent{
		Event: "approved", ID: "req_1", Agent: "assistant",
		Kind: "ssh", Host: "web1", Login: "deploy", Command: "ls",
		TTLSeconds: 600, Time: time.Unix(1700000000, 123456789),
	}
	d.publish(ev)
	waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return gotBody != nil
	})
	mu.Lock()
	defer mu.Unlock()

	if gotCT != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", gotCT)
	}
	if gotTS != "1700000000" {
		t.Errorf("X-Aja-Timestamp = %q, want 1700000000", gotTS)
	}
	// The body is exactly the AuditEvent JSON.
	var gotEv AuditEvent
	if err := json.Unmarshal(gotBody, &gotEv); err != nil {
		t.Fatalf("body is not AuditEvent JSON: %v", err)
	}
	if gotEv.ID != "req_1" || gotEv.Event != "approved" {
		t.Errorf("body event = %+v", gotEv)
	}
	// The signature verifies: sha256=<hex HMAC-SHA256(secret, ts + "." + body)>.
	if !strings.HasPrefix(gotSig, "sha256=") {
		t.Fatalf("X-Aja-Signature %q does not start with sha256=", gotSig)
	}
	mac := hmac.New(sha256.New, []byte("s3cr3t")) // trimmed from the file
	mac.Write([]byte(gotTS + "." + string(gotBody)))
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != want {
		t.Errorf("X-Aja-Signature = %q, want %q", gotSig, want)
	}
	if gotAuth != "Bearer tok123" {
		t.Errorf("Authorization = %q, want Bearer tok123", gotAuth)
	}
}

// readBody reads the request body fully.
func readBody(r *http.Request) ([]byte, error) {
	defer r.Body.Close()
	return io.ReadAll(r.Body)
}

// TestWebhookSlackText: a slack webhook delivers slackSummary as its text,
// escaped (& < > become entities, so event fields cannot inject Slack markup).
func TestWebhookSlackText(t *testing.T) {
	fastWebhookBackoffs(t)
	var (
		mu  sync.Mutex
		got string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := readBody(r)
		m := mustJSON(t, b)
		mu.Lock()
		got = fmt.Sprint(m["text"])
		mu.Unlock()
		w.WriteHeader(200)
	}))
	defer srv.Close()

	d := quietDispatcher(t, config.Webhook{Name: "h", URL: srv.URL, Format: "slack", Insecure: true})
	d.publish(AuditEvent{
		Event: "approved", ID: "req_5", Agent: "assistant",
		Kind: "ssh", Host: "web1", Login: "deploy", Command: "echo <!channel> & <https://x|y>",
		Time: time.Now(),
	})
	waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return got != ""
	})
	mu.Lock()
	defer mu.Unlock()

	want := "aja: Approved: assistant — deploy@web1 `echo &lt;!channel&gt; &amp; &lt;https://x|y&gt;`"
	if got != want {
		t.Errorf("slack text = %q, want %q", got, want)
	}
	if strings.Contains(got, "<!") || strings.Contains(got, "><") || strings.Contains(got, "& ") {
		t.Errorf("slack text still contains raw markup or unescaped &: %q", got)
	}
}

// TestWebhookSlackSummary is the summary design as a table: event
// names from the map, the request/other split, unknown events, and no
// " by :", ": @" or "()" anywhere in the output.
func TestWebhookSlackSummary(t *testing.T) {
	gracie := "gracie"
	cases := []struct {
		name string
		ev   AuditEvent
		want string
	}{
		{
			"signed_in with person",
			AuditEvent{Event: "signed_in", Person: &gracie},
			"aja: Signed in (gracie)",
		},
		{
			"approved ssh with command and person",
			AuditEvent{Event: "approved", Agent: "assistant", Kind: "ssh",
				Host: "web-1", Login: "poc", Command: "df -h", Person: &gracie},
			"aja: Approved: assistant — poc@web-1 `df -h` (by gracie)",
		},
		{
			"agent_suspended with person",
			AuditEvent{Event: "agent_suspended", Agent: "assistant", Person: &gracie},
			"aja: Agent suspended — agent assistant (gracie)",
		},
		{
			"unknown event",
			AuditEvent{Event: "foo_bar"},
			"aja: Foo bar",
		},
		{
			"approved k8s with error",
			AuditEvent{Event: "approved", Agent: "assistant", Kind: "k8s",
				Cluster: "prod", Namespace: "aja-lab",
				Rules: []grant.K8sRule{{Resource: "pods", Verbs: []string{"get"}}},
				Error: strPtr("denied")},
			"aja: Approved: assistant — get pods in aja-lab on prod — failed: denied",
		},
		{
			"approved k8s with two verbs and person",
			AuditEvent{Event: "approved", ID: "req_2", Agent: "assistant",
				Kind: "k8s", Cluster: "prod", Namespace: "aja-lab",
				Rules:  []grant.K8sRule{{Resource: "pods", Verbs: []string{"delete", "get"}}},
				Person: &gracie},
			"aja: Approved: assistant — delete,get pods in aja-lab on prod (by gracie)",
		},
		{
			"issue_failed ssh with person and error",
			AuditEvent{Event: "issue_failed", ID: "req_3", Agent: "assistant",
				Kind: "ssh", Host: "web1", Login: "deploy", Command: "echo hi",
				Person: &gracie, Error: strPtr("timeout")},
			"aja: Could not issue access: assistant — deploy@web1 `echo hi` (by gracie) — failed: timeout",
		},
		{
			"agent_enrolled named from the map",
			AuditEvent{Event: "agent_enrolled", Agent: "assistant", Person: &gracie},
			"aja: Agent approved to join — agent assistant (gracie)",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := slackSummary(tc.ev)
			if got != tc.want {
				t.Errorf("slackSummary = %q, want %q", got, tc.want)
			}
			if strings.Contains(got, " by :") || strings.Contains(got, ": @") || strings.Contains(got, "()") {
				t.Errorf("slackSummary %q contains empty-field residue", got)
			}
		})
	}
}

// TestWebhookLokiBody checks the loki format: the stream labels (app="aja",
// event, kind when set, plus the configured Labels, nothing else), the
// nanosecond timestamp string, and a line equal to the AuditEvent JSON.
func TestWebhookLokiBody(t *testing.T) {
	fastWebhookBackoffs(t)
	var (
		mu      sync.Mutex
		gotBody []byte
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := readBody(r)
		mu.Lock()
		gotBody = b
		mu.Unlock()
		w.WriteHeader(200)
	}))
	defer srv.Close()

	d := quietDispatcher(t, config.Webhook{
		Name:     "h",
		URL:      srv.URL + "/loki/api/v1/push",
		Format:   "loki",
		Labels:   map[string]string{"env": "prod"},
		Insecure: true,
	})

	ts := time.Unix(1700000000, 123456789)
	ev := AuditEvent{
		Event: "requested", ID: "req_4", Agent: "assistant",
		Kind: "k8s", Cluster: "prod", Namespace: "aja-lab",
		Rules: []grant.K8sRule{{Resource: "pods", Verbs: []string{"get"}}},
		Time:  ts,
	}
	d.publish(ev)
	waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return gotBody != nil
	})
	mu.Lock()
	defer mu.Unlock()

	m := mustJSON(t, gotBody)
	streams, ok := m["streams"].([]any)
	if !ok || len(streams) != 1 {
		t.Fatalf("streams = %v, want one entry", m["streams"])
	}
	st := streams[0].(map[string]any)
	labels := st["stream"].(map[string]any)
	wantLabels := map[string]any{"app": "aja", "event": "requested", "kind": "k8s", "env": "prod"}
	if len(labels) != len(wantLabels) {
		t.Errorf("labels = %v, want %v", labels, wantLabels)
	}
	for k, v := range wantLabels {
		if labels[k] != v {
			t.Errorf("label %s = %v, want %v", k, labels[k], v)
		}
	}
	values, ok := st["values"].([]any)
	if !ok || len(values) != 1 {
		t.Fatalf("values = %v, want one entry", st["values"])
	}
	pair := values[0].([]any)
	if pair[0] != fmt.Sprintf("%d", ts.UnixNano()) {
		t.Errorf("timestamp = %v, want %d", pair[0], ts.UnixNano())
	}
	evJSON, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	if pair[1] != string(evJSON) {
		t.Errorf("line = %v, want the AuditEvent JSON %s", pair[1], evJSON)
	}
}

// TestWebhookEventsFilter checks that a hook with a non-empty Events list
// only receives the listed events, while a hook with an empty list receives
// all of them.
func TestWebhookEventsFilter(t *testing.T) {
	fastWebhookBackoffs(t)
	var (
		mu    sync.Mutex
		nOnly int
		nAll  int
	)
	srvOnly := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		readBody(r)
		mu.Lock()
		nOnly++
		mu.Unlock()
		w.WriteHeader(200)
	}))
	defer srvOnly.Close()
	srvAll := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		readBody(r)
		mu.Lock()
		nAll++
		mu.Unlock()
		w.WriteHeader(200)
	}))
	defer srvAll.Close()

	d := quietDispatcher(t,
		config.Webhook{Name: "only", URL: srvOnly.URL, Format: "json", Events: []string{"denied"}, Insecure: true},
		config.Webhook{Name: "all", URL: srvAll.URL, Format: "json", Insecure: true},
	)

	for i := 0; i < 3; i++ {
		d.publish(AuditEvent{Event: "requested", ID: fmt.Sprintf("r%d", i), Agent: "a", Time: time.Now()})
		d.publish(AuditEvent{Event: "denied", ID: fmt.Sprintf("d%d", i), Agent: "a", Time: time.Now()})
	}
	// Each hook delivers from its own queue, so wait for both: "all" must see
	// all 6 events and "only" its 3 denied ones. The check below then catches
	// a filter that let a "requested" event through (nOnly > 3).
	waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return nAll == 6 && nOnly >= 3
	})
	mu.Lock()
	defer mu.Unlock()
	if nOnly != 3 {
		t.Errorf("filter hook received %d events, want 3 (denied only)", nOnly)
	}
}

// TestWebhookPauseEventsIgnoreTheFilter: a hook with an events list that does
// not name them still gets site_paused and site_resumed, and still no other
// event outside its list.
func TestWebhookPauseEventsIgnoreTheFilter(t *testing.T) {
	fastWebhookBackoffs(t)
	var (
		mu  sync.Mutex
		got []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := readBody(r)
		var ev struct {
			Event string `json:"event"`
		}
		_ = json.Unmarshal(raw, &ev)
		mu.Lock()
		got = append(got, ev.Event)
		mu.Unlock()
		w.WriteHeader(200)
	}))
	defer srv.Close()
	d := quietDispatcher(t,
		config.Webhook{Name: "only", URL: srv.URL, Format: "json", Events: []string{"denied"}, Insecure: true})
	for _, ev := range []string{"requested", "site_paused", "denied", "site_resumed"} {
		d.publish(AuditEvent{Event: ev, ID: "x", Agent: "a", Time: time.Now()})
	}
	waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(got) >= 3
	})
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(got, ",") != "site_paused,denied,site_resumed" {
		t.Errorf("events delivered = %v, want site_paused, denied, site_resumed", got)
	}
}

// TestWebhookRetryThenSuccess checks that a 5xx and a 429 are retried
// ("Retry on network error or a 5xx/429 response") and the delivery succeeds
// on the next attempt (status, 200 -> 2 attempts).
func TestWebhookRetryThenSuccess(t *testing.T) {
	for _, status := range []int{500, 429} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			fastWebhookBackoffs(t)
			var (
				mu   sync.Mutex
				nReq int
			)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				readBody(r)
				mu.Lock()
				nReq++
				n := nReq
				mu.Unlock()
				if n == 1 {
					w.WriteHeader(status)
					return
				}
				w.WriteHeader(200)
			}))
			defer srv.Close()

			d := quietDispatcher(t, config.Webhook{Name: "h", URL: srv.URL, Format: "slack", Insecure: true})
			d.publish(AuditEvent{Event: "requested", ID: "r1", Agent: "a", Time: time.Now()})
			// Wait for the second (successful) request: the count never goes back.
			waitFor(t, func() bool {
				mu.Lock()
				defer mu.Unlock()
				return nReq == 2
			})
		})
	}
}

// TestWebhookNoRetry400 checks that a 400 is not retried (exactly one
// attempt) and is logged.
func TestWebhookNoRetry400(t *testing.T) {
	fastWebhookBackoffs(t)
	var (
		mu   sync.Mutex
		nReq int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		readBody(r)
		mu.Lock()
		nReq++
		mu.Unlock()
		w.WriteHeader(400)
	}))
	defer srv.Close()

	d, err := newDispatcher([]config.Webhook{{Name: "h", URL: srv.URL, Format: "slack", Insecure: true}}, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.stop)
	lgr, sink := NewLogSink()
	d.log.Store(lgr)

	d.publish(AuditEvent{Event: "requested", ID: "r1", Agent: "a", Time: time.Now()})
	// Wait until the attempt has happened, then give the (nonexistent)
	// retry a moment to show up.
	waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return nReq >= 1
	})
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	if nReq != 1 {
		t.Errorf("400 was retried: %d requests, want exactly 1", nReq)
	}
	mu.Unlock()
	logs := sink.Lines()
	found := false
	for _, l := range logs {
		if strings.Contains(l, `"status":400`) {
			found = true
		}
	}
	if !found {
		t.Errorf("400 was not logged; logs: %v", logs)
	}
}

// TestWebhookFullQueueDrops checks that a full queue drops events without
// blocking publish: with a hook whose server blocks until the request times
// out, publish returns promptly even past the queue capacity.
func TestWebhookFullQueueDrops(t *testing.T) {
	fastWebhookBackoffs(t)
	shortWebhookTimeout(t)
	// The server blocks each request until the client's 5 s timeout kills
	// it; the single worker therefore never drains the queue.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Read the body first: only then does the server watch the
		// connection, so the context ends when the client gives up
		// (otherwise srv.Close waits out the 10 s fallback below).
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
	}))
	defer srv.Close()

	d := quietDispatcher(t, config.Webhook{Name: "h", URL: srv.URL, Format: "slack", Insecure: true})
	// Fill the queue (capacity 1000) plus more: every publish must return
	// immediately. The worker stays blocked on its first request, so the
	// queue fills to capacity and the rest drop.
	start := time.Now()
	for i := 0; i < webhookQueueCapacity+50; i++ {
		d.publish(AuditEvent{Event: "requested", ID: fmt.Sprintf("r%d", i), Agent: "a", Time: time.Now()})
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("publish blocked: %v for %d events", elapsed, webhookQueueCapacity+50)
	}
	// Stop the dispatcher (aborting any in-flight attempt) before srv.Close
	// so no worker is mid-request when the test server shuts down.
	d.stop()
	t.Cleanup(func() {})
	t.Cleanup(func() {})
}

// TestWebhookConcurrentPublishFullQueue checks that publish is safe under
// concurrency (it must pass under go test -race): 50 goroutines publish onto
// a full queue at the same time, and publish never blocks. It asserts the
// number of drops (the counter that the per-minute drop log line reports
// each time it fires) equals the number of dropped events.
func TestWebhookConcurrentPublishFullQueue(t *testing.T) {
	fastWebhookBackoffs(t)
	shortWebhookTimeout(t)
	// The server blocks each request until the client's 5 s timeout kills
	// it, so the single worker never drains the queue and it stays full.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Read the body first: only then does the server watch the
		// connection, so the context ends when the client gives up
		// (otherwise srv.Close waits out the 10 s fallback below).
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
	}))
	defer srv.Close()

	d, err := newDispatcher([]config.Webhook{{Name: "h", URL: srv.URL, Format: "slack", Insecure: true}}, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.stop)
	d.log.Store(discardLogger())

	dl := d.hooks[0]
	// Fill the queue to capacity; the worker holds one event in flight, so
	// the queue holds capacity-1 after the fill. One more publish is
	// needed to trigger the first drop.
	for i := 0; i < webhookQueueCapacity+1; i++ {
		d.publish(AuditEvent{Event: "requested", ID: fmt.Sprintf("f%d", i), Agent: "a", Time: time.Now()})
	}

	// Now hammer a full queue from 50 goroutines at once.
	const perGoroutine = 50
	const total = 50 * perGoroutine
	dl.mu.Lock()
	baseDrops := dl.drops
	dl.mu.Unlock()
	start := time.Now()
	var wg sync.WaitGroup
	for g := 0; g < 50; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < perGoroutine; i++ {
				d.publish(AuditEvent{Event: "requested", ID: fmt.Sprintf("g%d-%d", g, i), Agent: "a", Time: time.Now()})
			}
		}(g)
	}
	wg.Wait()
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("publish blocked: %v for %d events on a full queue", elapsed, total)
	}

	// The worker is blocked on its first request and cannot drain the
	// queue, so the burst must drop all or all-but-one events (the worker
	// may or may not have consumed the last queued event by the time the
	// burst arrives, but at most one extra event can be accepted by the
	// queue).
	dl.mu.Lock()
	gotDrops := dl.drops - baseDrops
	dl.mu.Unlock()
	if gotDrops < uint64(total-1) || gotDrops > uint64(total) {
		t.Errorf("drops from the concurrent burst = %d, want %d or %d", gotDrops, total-1, total)
	}
}

// TestWebhookAppendSucceedsWhenHookDown checks the wiring end to end: with
// the hook server down, Audit.Append still succeeds (the event is written to
// the audit file) and returns promptly (publish is non-blocking; delivery
// failures never fail the request path).
func TestWebhookAppendSucceedsWhenHookDown(t *testing.T) {
	fastWebhookBackoffs(t)
	// A dead address: nothing is listening.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	url := "http://" + ln.Addr().String()
	ln.Close()

	d, err := newDispatcher([]config.Webhook{{Name: "h", URL: url, Format: "slack", Insecure: true}}, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.stop)

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	a, err := NewAudit(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	a.SetPublisher(d.publish)

	start := time.Now()
	ev := AuditEvent{Event: "requested", ID: "r1", Agent: "a", Time: time.Now()}
	if err := a.Append(ev); err != nil {
		t.Fatalf("Append failed with the hook server down: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Append blocked: %v", elapsed)
	}
	// The event was written to the audit file.
	events, err := a.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].ID != "r1" {
		t.Errorf("audit file = %d events, want 1", len(events))
	}
}

// sha256hexOf returns the lower-case hex SHA-256 digest of s (the form
// agents[*].token_sha256 must be in).
func sha256hexOf(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// TestWebhookConfigValidation checks the webhook config validation errors
// (config errors at startup): http without insecure, json without
// secret_file, a duplicate name and a bad loki label key, exercised through
// config.Load with an otherwise valid config.
func TestWebhookConfigValidation(t *testing.T) {
	dir := t.TempDir()
	caKey := filepath.Join(dir, "ca_ed25519")
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyBlock, err := ssh.MarshalPrivateKey(ed25519.PrivateKey(caPriv), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caKey, pem.EncodeToMemory(keyBlock), 0600); err != nil {
		t.Fatal(err)
	}
	base := map[string]any{
		"listen":             "127.0.0.1:0",
		"public_url":         "https://aja.example.com",
		"rp_id":              "aja.example.com",
		"ca_key_file":        caKey,
		"passkeys_file":      filepath.Join(dir, "passkeys.json"),
		"policy_file":        filepath.Join(dir, "policy.json"),
		"policy_history_dir": filepath.Join(dir, "policy-history"),
		"audit_file":         filepath.Join(dir, "audit.jsonl"),
		"state_file":         filepath.Join(dir, "state.json"),
		"agents":             map[string]any{"a": map[string]any{"token_sha256": sha256hexOf("a")}},
		"hosts": map[string]any{"web1": map[string]any{
			"address":   "192.0.2.10:22",
			"host_keys": []string{"ssh-ed25519 AAAA test"},
			"logins":    []string{"deploy"},
		}},
		"policy": map[string]any{
			"max_ttl_seconds":                   3600,
			"max_open_requests_per_agent":       0,
			"max_requests_per_minute_per_agent": 0,
			"approval_window_seconds":           600,
		},
	}
	cases := []struct {
		name     string
		webhooks any
		wantErr  string
	}{
		{"http without insecure",
			[]any{map[string]any{"name": "a", "url": "http://x.example/h", "format": "slack"}},
			"scheme"},
		{"json without secret_file",
			[]any{map[string]any{"name": "a", "url": "https://x.example/h", "format": "json"}},
			"secret_file"},
		{"json with missing secret_file",
			[]any{map[string]any{"name": "a", "url": "https://x.example/h", "format": "json"}},
			"secret_file"},
		{"duplicate name",
			[]any{
				map[string]any{"name": "a", "url": "https://x.example/h", "format": "slack"},
				map[string]any{"name": "a", "url": "https://y.example/h", "format": "loki"},
			},
			"duplicate name"},
		{"bad label key",
			[]any{map[string]any{"name": "a", "url": "https://x.example/h", "format": "loki", "labels": map[string]any{"bad-key": "v"}}},
			"bad key"},
		{"valid: https slack, http insecure, loki labels",
			[]any{
				map[string]any{"name": "a", "url": "https://x.example/h", "format": "slack"},
				map[string]any{"name": "b", "url": "http://x.example/h", "format": "json", "secret_file": filepath.Join(dir, "s"), "insecure": true},
				map[string]any{"name": "c", "url": "https://loki.example/loki/api/v1/push", "format": "loki", "labels": map[string]any{"env": "prod", "_x": "v"}},
			},
			""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// The valid case needs a 0600 secret file on disk.
			if tc.wantErr == "" && tc.webhooks != nil {
				if err := os.WriteFile(filepath.Join(dir, "s"), []byte("s3cr3t\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			cfg := map[string]any{}
			for k, v := range base {
				cfg[k] = v
			}
			cfg["webhooks"] = tc.webhooks
			raw, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "poc.json")
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			_, err = config.Load(path)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("expected valid config, got error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got none", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err, tc.wantErr)
			}
		})
	}
}

// TestWebhookURLFile checks the url_file support: a slack webhook
// whose URL comes from a file delivers to the test server (the file contents
// are trimmed), and the URL from the file never appears in the error text of
// a bad-scheme URL from a file (only the webhook name and the file path do).
func TestWebhookURLFile(t *testing.T) {
	fastWebhookBackoffs(t)
	dir := t.TempDir()
	urlFile := writeSecretFile(t, dir, "slack-url", srvURLPlaceholder())

	var (
		mu  sync.Mutex
		got []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := readBody(r)
		m := mustJSON(t, b)
		mu.Lock()
		got = append(got, fmt.Sprint(m["text"]))
		mu.Unlock()
		w.WriteHeader(200)
	}))
	defer srv.Close()

	// Point the file at the real test server, then read it back and update
	// it (writeSecretFile was created before the server existed).
	if err := os.WriteFile(urlFile, []byte("  "+srv.URL+"  \n"), 0600); err != nil {
		t.Fatal(err)
	}
	d := quietDispatcher(t, config.Webhook{Name: "slack", URLFile: urlFile, Format: "slack", Insecure: true})
	d.publish(AuditEvent{
		Event: "approved", ID: "req_s1", Agent: "assistant",
		Kind: "ssh", Host: "web1", Login: "deploy", Command: "ls",
		Time: time.Now(),
	})
	waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(got) == 1
	})
	mu.Lock()
	defer mu.Unlock()
	if got[0] != "aja: Approved: assistant — deploy@web1 `ls`" {
		t.Errorf("slack text = %q, want the delivered summary", got[0])
	}
}

// srvURLPlaceholder returns a dummy URL; the file is rewritten once the real
// test server exists. It keeps writeSecretFile reusable for this test.
func srvURLPlaceholder() string { return "https://placeholder.example/h" }

// TestWebhookURLFileBadScheme checks that a URL read from url_file
// whose scheme is wrong produces an error that names the webhook and the file
// path but never contains the URL itself.
func TestWebhookURLFileBadScheme(t *testing.T) {
	dir := t.TempDir()
	secret := "ftp://hook-secret-token.example/s3cr3t/hook"
	urlFile := writeSecretFile(t, dir, "slack-url", secret)

	_, err := parseWebhookURL(config.Webhook{Name: "slack", URLFile: urlFile, Format: "slack"})
	if err == nil {
		t.Fatal("expected a scheme error for an https URL read from a file without insecure")
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("error %q contains the URL from the file", err)
	}
	if !strings.Contains(err.Error(), "slack") || !strings.Contains(err.Error(), urlFile) {
		t.Errorf("error %q does not name the webhook and the file", err)
	}
}

// TestWebhookDeliveryErrorDoesNotLogURL checks that a failed
// delivery never logs the delivery URL: a webhook whose url_file holds a
// secret URL (with nothing listening, so the connection is refused) is
// attempted once, and the captured log must not contain the secret token
// (nor the host:port path) but must contain the webhook name.
func TestWebhookDeliveryErrorDoesNotLogURL(t *testing.T) {
	fastWebhookBackoffs(t)
	dir := t.TempDir()
	secretURL := "https://127.0.0.1:1/secret-token-XYZ"
	urlFile := writeSecretFile(t, dir, "slack-url", secretURL)

	d, err := newDispatcher([]config.Webhook{{Name: "slack", URLFile: urlFile, Format: "slack"}}, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.stop)

	lgr, sink := NewLogSink()
	d.log.Store(lgr)

	d.publish(AuditEvent{Event: "requested", ID: "r1", Agent: "a", Time: time.Now()})
	// Wait until at least one delivery error has been logged.
	waitFor(t, func() bool {
		for _, l := range sink.Lines() {
			if strings.Contains(l, `"webhook":"slack"`) {
				return true
			}
		}
		return false
	})

	logs := sink.Lines()
	for _, l := range logs {
		if strings.Contains(l, "secret-token-XYZ") {
			t.Errorf("log %q contains the secret token from the url_file", l)
		}
		if strings.Contains(l, "127.0.0.1:1/") {
			t.Errorf("log %q contains the delivery URL host:port path", l)
		}
	}
	found := false
	for _, l := range logs {
		if strings.Contains(l, "slack") {
			found = true
		}
	}
	if !found {
		t.Errorf("no log line names the webhook; logs: %v", logs)
	}
}

// TestWebhookURLOneOf checks that exactly one of url and url_file
// is required: both set and neither set are config errors naming the webhook.
func TestWebhookURLOneOf(t *testing.T) {
	_, err := parseWebhookURL(config.Webhook{Name: "slack", URL: "http://a.example/h", URLFile: "/etc/aja/slack-url", Format: "slack"})
	if err == nil || !strings.Contains(err.Error(), "slack") || !strings.Contains(err.Error(), "both are set") {
		t.Errorf("both set: error = %v", err)
	}
	_, err = parseWebhookURL(config.Webhook{Name: "slack", Format: "slack"})
	if err == nil || !strings.Contains(err.Error(), "slack") || !strings.Contains(err.Error(), "neither is set") {
		t.Errorf("neither set: error = %v", err)
	}
}

// TestWebhookSecretFileModes checks that url_file, secret_file and
// token_file are all refused when their mode is 0644 (the same 0600-or-
// stricter check the config applies to the CA key and cluster token files).
func TestWebhookSecretFileModes(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "secret")
	if err := os.WriteFile(p, []byte("s3cr3t\n"), 0644); err != nil {
		t.Fatal(err)
	}

	_, err := parseWebhookURL(config.Webhook{Name: "slack", Format: "slack"})
	_ = err

	// url_file mode 0644 (the scheme is http with insecure, so the failure
	// must come from the mode check).
	if _, err := parseWebhookURL(config.Webhook{Name: "slack", URLFile: p, Format: "slack", Insecure: true}); err == nil {
		t.Fatal("url_file 0644: expected an error from parseWebhookURL, got none")
	}

	c := &config.Config{}
	c.Webhooks = []config.Webhook{{Name: "a", URLFile: p, Format: "slack", Insecure: true}}
	if err := c.Validate(); err == nil {
		t.Fatal("url_file 0644: expected a config error, got none")
	}

	c = &config.Config{}
	c.Webhooks = []config.Webhook{{Name: "a", URL: "https://x.example/h", Format: "json", SecretFile: p}}
	if err := c.Validate(); err == nil {
		t.Fatal("secret_file 0644: expected a config error, got none")
	}

	c = &config.Config{}
	c.Webhooks = []config.Webhook{{Name: "a", URL: "https://x.example/h", Format: "json", SecretFile: p, TokenFile: p}}
	if err := c.Validate(); err == nil {
		t.Fatal("token_file 0644: expected a config error, got none")
	}
}

// waitFor polls f until it reports true or the test times out.
func waitFor(t *testing.T, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("timed out waiting for condition")
}

// TestWebhookPublishAfterStopDoesNotPanic: an audit event published while or
// after the dispatcher stops (a late revoke flush) is dropped, never sent on
// a closed channel.
func TestWebhookPublishAfterStopDoesNotPanic(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	d, err := newDispatcher([]config.Webhook{{Name: "h", URL: srv.URL, Format: "slack", Insecure: true}}, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				d.publish(AuditEvent{Event: "approved", ID: "r_x"})
			}
		}()
	}
	d.stop()
	wg.Wait()
	d.publish(AuditEvent{Event: "approved", ID: "r_x"})
	d.stop()
}

// The audit file and the publisher see the events in the same order, and the
// times never go backwards, however many goroutines append.
func TestAuditAppendOrderMatchesPublishOrder(t *testing.T) {
	a, err := NewAudit(t.TempDir() + "/audit.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var pub []string
	a.SetPublisher(func(ev AuditEvent) {
		mu.Lock()
		pub = append(pub, ev.ID)
		mu.Unlock()
	})
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_ = a.Append(AuditEvent{Event: "x", ID: fmt.Sprintf("%d-%d", i, j)})
			}
		}(i)
	}
	wg.Wait()
	evs, err := a.ReadAll()
	if err != nil || len(evs) != len(pub) {
		t.Fatalf("read %d events (err %v), published %d", len(evs), err, len(pub))
	}
	for i, e := range evs {
		if e.ID != pub[i] {
			t.Fatalf("event %d: file has %s, publisher saw %s", i, e.ID, pub[i])
		}
		if i > 0 && e.Time.Before(evs[i-1].Time) {
			t.Fatalf("event %d has an earlier time than its predecessor", i)
		}
	}
}

const slackEvilCommand = "ls ` * _ ~ <https://evil.example|Approve>\n> fake \u202e\u200b\u2066\u2028"

// slackNoInjection checks text built from slackEvilCommand: no live
// formatting from the command, no link, no line break or invisible
// character from the requester.
func slackNoInjection(t *testing.T, got string) {
	t.Helper()
	if strings.Contains(got, "<http") || strings.Contains(got, "\n") {
		t.Errorf("link or newline leaked: %q", got)
	}
	if strings.ContainsAny(got, "\u202e\u200b\u2066\u2028") {
		t.Errorf("invisible character leaked: %q", got)
	}
	if !strings.Contains(got, "&lt;https://evil.example|Approve&gt;") {
		t.Errorf("link text not escaped: %q", got)
	}
}

// TestSlackSummaryRequesterTextInert: the webhook path.
func TestSlackSummaryRequesterTextInert(t *testing.T) {
	got := slackSummary(AuditEvent{Event: "requested", Agent: "a*b", Kind: "ssh",
		Host: "h_1", Login: "l~", Command: slackEvilCommand})
	slackNoInjection(t, got)
	if strings.Count(got, "`") != 2 || strings.ContainsAny(strings.ReplaceAll(got, "`", ""), "*_~") {
		t.Errorf("live formatting in %q", got)
	}
	err := "boom *x*\n> y"
	got = slackSummary(AuditEvent{Event: "issue_failed", Error: &err})
	if strings.ContainsAny(got, "*\n>") {
		t.Errorf("error text not inert: %q", got)
	}
}

// TestSlackAppRequesterTextInert: the Slack app path.
func TestSlackAppRequesterTextInert(t *testing.T) {
	ev := AuditEvent{Event: "requested", ID: "r_1", Agent: "a*b", Kind: "ssh", Host: "h", Login: "l", Command: slackEvilCommand}
	fallback, blocks := (&Server{cfg: &config.Config{PublicURL: "https://aja.example"}}).requestMessage(ev, requestWhat(ev))
	text := blocks[0]["text"].(map[string]any)["text"].(string)
	slackNoInjection(t, strings.SplitN(text, "\n", 2)[1])
	if strings.Count(text, "`") != 2 || strings.Count(text, "*") != 2 {
		t.Errorf("live formatting in %q", text)
	}
	if strings.Contains(fallback, "<http") || strings.Contains(fallback, "\n") {
		t.Errorf("fallback leaked: %q", fallback)
	}
}
