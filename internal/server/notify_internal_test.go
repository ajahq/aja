package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// No secret in the logs, no empty webhook secret, and the startup
// Kubernetes sweep always runs.
//
// The ntfy topic is a shared secret: a failed POST must never put any part
// of the target URL (the topic) in a log line. The startup Kubernetes sweep
// is label-based and always runs, so the objects left behind by an issue
// that failed (and whose rollback failed too) are swept, while the objects
// of a request that is approved and live are kept.

// ---------------------------------------------------------------------------
// A fake transport: the ntfy POST never leaves the process.

// cleanupFakeTransport is an http.RoundTripper that always fails with a fixed
// error: the ntfy POST fails without touching the network, so the test is
// deterministic.
type cleanupFakeTransport struct{ err error }

func (f cleanupFakeTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return nil, f.err
}

// topicLogFailingTransport installs a failing transport for the duration of the
// test (the original one is put back when the test ends).
func topicLogFailingTransport(t *testing.T, err error) {
	t.Helper()
	orig := http.DefaultTransport
	http.DefaultTransport = cleanupFakeTransport{err: err}
	t.Cleanup(func() { http.DefaultTransport = orig })
}

// topicLogServer returns a server whose ntfy failure logger collects the log
// lines in the returned buffer.
func topicLogServer() (*Server, *LogSink) {
	lg, sink := NewLogSink()
	s := &Server{}
	s.log.Store(lg)
	return s, sink
}

// topicLogAssertNone fails when the log line carries any part of the target
// URL (the topic is a shared secret) and fails when it does not carry the
// cause of the failure either (the failure must stay visible).
func topicLogAssertNone(t *testing.T, out, topic, url, cause string) {
	t.Helper()
	if out == "" {
		t.Fatal("no log line for the failed ntfy post")
	}
	if strings.Contains(out, topic) {
		t.Fatalf("the log line carries the ntfy topic: %q", out)
	}
	if strings.Contains(out, url) {
		t.Fatalf("the log line carries the ntfy URL: %q", out)
	}
	if !strings.Contains(out, cause) {
		t.Fatalf("the log line does not carry the cause of the failure: %q", out)
	}
}

// TestNTFYLogsNoTopic: neither ntfy send path (the notification POST and the
// person's own test-send) logs the target URL when it fails: the error of a
// failed POST is a *url.Error whose text is the full URL, and the ntfy topic
// in that URL is a shared secret. A URL that cannot even be parsed fails the
// request creation, and that error carries the URL too: it is stripped the
// same way.
func TestNTFYLogsNoTopic(t *testing.T) {
	const topic = "s3cr3t-topic-must-not-be-logged"
	for _, tc := range []struct {
		name      string
		testSend  bool
		badURL    bool
		wantCause string
	}{
		{"post failure", false, false, "connection refused"},
		{"post bad url", false, true, "invalid control character"},
		{"test-send failure", true, false, "connection refused"},
		{"test-send bad url", true, true, "invalid control character"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			url := "https://ntfy.example/" + topic
			if tc.badURL {
				// A control character makes url.Parse fail; the error then
				// carries the whole URL.
				url += "\x7f"
			} else {
				topicLogFailingTransport(t, errors.New("dial tcp: connection refused"))
			}
			s, buf := topicLogServer()
			if tc.testSend {
				code := s.postNTFYOnce([]ntfyTarget{{URL: url}}, "aja: test notification", "", "default", "body")
				if !tc.badURL && code != 0 {
					t.Fatalf("postNTFYOnce = %d, want 0 (no response code)", code)
				}
			} else {
				s.ntfyPost([]ntfyTarget{{URL: url}}, "aja: approval needed", "", "high", "body")
			}
			topicLogAssertNone(t, buf.String(), topic, url, tc.wantCause)
		})
	}
}

// ---------------------------------------------------------------------------
// The startup Kubernetes sweep.

// cleanupFakeAPI is a fake Kubernetes API server for the startup sweep: it
// answers the label list calls with the objects it was given and records
// every delete.
type cleanupFakeAPI struct {
	mu      sync.Mutex
	items   map[string][]map[string]any // "<kind> <namespace>" -> list items
	deletes []string                    // "<kind> <namespace>/<name>"
	// hang, when set, holds every DELETE until it is closed (an API server
	// that does not answer).
	hang chan struct{}
	// hook, when set, runs for every call before it is answered.
	hook func(method, path string)
	// failDeleteOf, when set, makes the DELETE of a path it accepts answer
	// 500 (and delete nothing).
	failDeleteOf func(path string) bool
	// failList makes every list GET answer 500.
	failList bool
	// listStatus, when set, makes every list GET answer with this status and a
	// Status object that carries listMessage (as the API server does).
	listStatus  int
	listMessage string
}

// add stores one labelled object in the fake.
func (f *cleanupFakeAPI) add(kind, namespace, name, requestID string, expires int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := kind + " " + namespace
	f.items[key] = append(f.items[key], map[string]any{
		"metadata": map[string]any{
			"name":      name,
			"namespace": namespace,
			"labels": map[string]any{
				k8sLabelRequest: requestID,
				k8sLabelExpires: strconv.FormatInt(expires, 10),
			},
		},
	})
}

// deleted returns the objects the sweep deleted.
func (f *cleanupFakeAPI) deleted() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.deletes...)
}

func (f *cleanupFakeAPI) handler(w http.ResponseWriter, r *http.Request) {
	kind, namespace := cleanupKindAndNamespace(r.URL.Path)
	f.mu.Lock()
	hang := f.hang
	hook := f.hook
	f.mu.Unlock()
	if hook != nil {
		hook(r.Method, r.URL.Path)
	}
	if r.Method == http.MethodDelete && hang != nil {
		select {
		case <-hang:
		case <-r.Context().Done():
			return
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.Method {
	case http.MethodGet:
		if f.failList {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if f.listStatus != 0 {
			w.WriteHeader(f.listStatus)
			_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Status", "message": f.listMessage})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": f.items[kind+" "+namespace]})
	case http.MethodDelete:
		if f.failDeleteOf != nil && f.failDeleteOf(r.URL.Path) {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		name := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		f.deletes = append(f.deletes, kind+" "+namespace+"/"+name)
		w.WriteHeader(http.StatusOK)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

const (
	cleanupCluster    = "prod"
	cleanupIdentityNS = "aja-identities"
	cleanupTargetNS   = "aja-lab"
	cleanupOpsNS      = "aja-ops"
)

// ntfyServers starts n servers that count the POSTs they receive and hold
// each one until all n are in flight.
func ntfyServers(t *testing.T, n int, status func(i int) int) (targets []ntfyTarget, together func() bool) {
	t.Helper()
	hook, together := callBarrier(n, func(string, string) bool { return true })
	for i := 0; i < n; i++ {
		i := i
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hook(r.Method, r.URL.Path)
			if i == 0 {
				// The first target answers last, so the order of the
				// answers is not the order of the targets.
				time.Sleep(50 * time.Millisecond)
			}
			w.WriteHeader(status(i))
		}))
		t.Cleanup(srv.Close)
		targets = append(targets, ntfyTarget{URL: srv.URL + "/topic"})
	}
	return targets, together
}

func TestNTFYPostSendsToTheTargetsTogether(t *testing.T) {
	targets, together := ntfyServers(t, 3, func(int) int { return 200 })
	s, _ := topicLogServer()
	s.ntfyPost(targets, "title", "", "", "body")
	if !together() {
		t.Fatal("the targets were not posted to together")
	}
}

func TestNTFYTestSendReportsTheFirstFailingTargetInOrder(t *testing.T) {
	targets, together := ntfyServers(t, 3, func(i int) int {
		switch i {
		case 0:
			return 503
		case 1:
			return 200
		default:
			return 404
		}
	})
	s, _ := topicLogServer()
	if code := s.postNTFYOnce(targets, "title", "", "default", "body"); code != 503 {
		t.Fatalf("postNTFYOnce = %d, want 503 (the first target's)", code)
	}
	if !together() {
		t.Fatal("the targets were not posted to together")
	}
	targets, _ = ntfyServers(t, 2, func(int) int { return 204 })
	if code := s.postNTFYOnce(targets, "title", "", "default", "body"); code != 200 {
		t.Fatalf("postNTFYOnce = %d, want 200", code)
	}
}
