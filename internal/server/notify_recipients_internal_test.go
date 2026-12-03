package server

import (
	"github.com/ajahq/aja/internal/config"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// 0.3.24: ntfy goes to individual people only (no shared channel), a refused
// post is logged, and a notification nobody can receive is logged.

func recipientsServer(t *testing.T, allowed []string, prefs map[string]*notifyPref) (*Server, *LogSink) {
	t.Helper()
	lg, sink := NewLogSink()
	s := &Server{
		cfg:    &config.Config{NTFY: &config.NTFY{AllowedHosts: allowed}},
		notify: prefs,
	}
	s.log.Store(lg)
	return s, sink
}

// TestNotifyTargetsArePersonalOnly: only the personal channels of the given
// persons, on an allowed host, are targeted; with no prefs there is no
// target at all (there is no shared channel to fall back to).
func TestNotifyTargetsArePersonalOnly(t *testing.T) {
	s, _ := recipientsServer(t, []string{"ntfy.example"}, map[string]*notifyPref{
		"alice": {Server: "https://ntfy.example", Topic: "alice-t", Token: "tok"},
		"bob":   {Server: "https://other.example", Topic: "bob-t"},
		"dave":  {Server: "https://ntfy.example", Topic: "dave-t"},
	})
	got := s.ntfyTargets([]string{"alice", "bob", "carol", "alice"})
	if len(got) != 1 || got[0].URL != "https://ntfy.example/alice-t" || got[0].Person != "alice" || got[0].Token != "tok" {
		t.Fatalf("targets = %+v, want only alice's channel", got)
	}
	if got := s.ntfyTargets(nil); len(got) != 0 {
		t.Fatalf("targets of nobody = %+v, want none", got)
	}
	s2, _ := recipientsServer(t, []string{"ntfy.example"}, nil)
	if got := s2.ntfyTargets([]string{"alice", "bob"}); len(got) != 0 {
		t.Fatalf("targets with no prefs = %+v, want none", got)
	}
}

// TestNotifyRefusedPostIsLogged: a 403 and a 429 from the ntfy server are
// logged with the host, the status and the person, and never the topic or
// the token.
func TestNotifyRefusedPostIsLogged(t *testing.T) {
	var mu sync.Mutex
	status := http.StatusForbidden
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		code := status
		mu.Unlock()
		w.WriteHeader(code)
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	for _, code := range []int{http.StatusForbidden, http.StatusTooManyRequests} {
		mu.Lock()
		status = code
		mu.Unlock()
		s, sink := recipientsServer(t, nil, nil)
		s.ntfyPost([]ntfyTarget{{URL: srv.URL + "/secret-topic-Q7", Token: "secret-token-Z9", Person: "alice"}}, "t", "", "", "body")
		out := sink.String()
		if !strings.Contains(out, "ntfy: post refused") {
			t.Fatalf("status %d: no refused line in %q", code, out)
		}
		for _, want := range []string{`"host":"` + host + `"`, `"status":` + strconv.Itoa(code), `"person":"alice"`} {
			if !strings.Contains(out, want) {
				t.Errorf("status %d: log %q lacks %s", code, out, want)
			}
		}
		for _, secret := range []string{"secret-topic-Q7", "secret-token-Z9"} {
			if strings.Contains(out, secret) {
				t.Errorf("status %d: log carries %q: %q", code, secret, out)
			}
		}
	}

	// A 2xx answer logs nothing.
	mu.Lock()
	status = http.StatusOK
	mu.Unlock()
	s, sink := recipientsServer(t, nil, nil)
	s.ntfyPost([]ntfyTarget{{URL: srv.URL + "/t", Person: "alice"}}, "t", "", "", "body")
	if out := sink.String(); strings.Contains(out, "refused") {
		t.Fatalf("a 200 was logged as refused: %q", out)
	}
}

// TestNotifyNobodyToNotifyIsLogged: an event nobody has a channel for logs
// "ntfy: nobody to notify" once, with the event kind; an event with a
// recipient logs nothing.
func TestNotifyNobodyToNotifyIsLogged(t *testing.T) {
	s, sink := recipientsServer(t, []string{"ntfy.example"}, map[string]*notifyPref{
		"alice": {Server: "https://ntfy.example", Topic: "alice-t"},
	})
	if got := s.ntfyRecipients("join_request", []string{"bob"}); len(got) != 0 {
		t.Fatalf("targets = %+v", got)
	}
	out := sink.String()
	if n := strings.Count(out, "ntfy: nobody to notify"); n != 1 {
		t.Fatalf("%d 'nobody to notify' lines, want 1: %q", n, out)
	}
	if !strings.Contains(out, `"event":"join_request"`) {
		t.Fatalf("the line lacks the event kind: %q", out)
	}
	s2, sink2 := recipientsServer(t, []string{"ntfy.example"}, map[string]*notifyPref{
		"alice": {Server: "https://ntfy.example", Topic: "alice-t"},
	})
	if got := s2.ntfyRecipients("paused", []string{"alice"}); len(got) != 1 {
		t.Fatalf("targets = %+v", got)
	}
	if out := sink2.String(); strings.Contains(out, "nobody") {
		t.Fatalf("logged although there was a recipient: %q", out)
	}
}

// 0.4.3: "nobody to notify" says why, with counts and never a topic or token.
func TestNotifyNobodyToNotifyGivesReasons(t *testing.T) {
	s, sink := recipientsServer(t, []string{"ntfy.example"}, map[string]*notifyPref{
		"alice": {Server: "https://other.example", Topic: "secret-topic-Q7", Token: "secret-token-Z9"},
	})
	if got := s.ntfyRecipients("approval", []string{"alice", "bob"}); len(got) != 0 {
		t.Fatalf("targets = %+v", got)
	}
	out := sink.String()
	for _, want := range []string{`"no_channel":1`, `"host_not_allowed":1`, `"persons":2`} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %s: %q", want, out)
		}
	}
	for _, secret := range []string{"secret-topic-Q7", "secret-token-Z9"} {
		if strings.Contains(out, secret) {
			t.Errorf("log leaks %q: %q", secret, out)
		}
	}
}

// 0.4.3: startup warns about a channel on a host that is not allowed (person
// and host only), and once when no host is allowed at all.
func TestNotifyStartupWarnsOfIgnoredChannels(t *testing.T) {
	prefs := map[string]*notifyPref{
		"alice": {Server: "https://other.example", Topic: "secret-topic-Q7", Token: "secret-token-Z9"},
		"bob":   {Server: "https://ntfy.example", Topic: "bob-t"},
	}
	s, sink := recipientsServer(t, []string{"ntfy.example"}, prefs)
	s.LogNTFYStartup()
	out := sink.String()
	if strings.Count(out, "ntfy: personal channel on a server that is not allowed") != 1 ||
		!strings.Contains(out, `"person":"alice"`) || !strings.Contains(out, `"host":"other.example"`) || strings.Contains(out, "bob") {
		t.Errorf("startup log = %q, want one warning for alice on other.example", out)
	}
	for _, secret := range []string{"secret-topic-Q7", "secret-token-Z9"} {
		if strings.Contains(out, secret) {
			t.Errorf("log leaks %q", secret)
		}
	}
	s2, sink2 := recipientsServer(t, nil, prefs)
	s2.LogNTFYStartup()
	out2 := sink2.String()
	if strings.Count(out2, "ntfy.allowed_hosts") != 1 || strings.Contains(out2, "secret-") {
		t.Errorf("no-hosts startup log = %q, want one warning naming ntfy.allowed_hosts", out2)
	}
	s3, sink3 := recipientsServer(t, nil, nil)
	s3.LogNTFYStartup()
	if sink3.String() != "" {
		t.Errorf("no channels: logged %q", sink3.String())
	}
}

// 0.4.3: the person's own settings say that a saved channel is not used.
func TestNotifyNotifyResponseSaysIgnored(t *testing.T) {
	prefs := map[string]*notifyPref{
		"alice": {Server: "https://other.example", Topic: "t1"},
		"bob":   {Server: "https://ntfy.example", Topic: "t2"},
	}
	s, _ := recipientsServer(t, []string{"ntfy.example"}, prefs)
	if got := s.notifyResponse("alice").Ignored; got != "host_not_allowed" {
		t.Errorf("alice ignored = %q", got)
	}
	if got := s.notifyResponse("bob").Ignored; got != "" {
		t.Errorf("bob ignored = %q", got)
	}
	s2, _ := recipientsServer(t, nil, prefs)
	if got := s2.notifyResponse("bob").Ignored; got != "no_allowed_hosts" {
		t.Errorf("no hosts: ignored = %q", got)
	}
}
