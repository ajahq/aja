package client_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/client"
)

// fastPoll shortens the waits of Poll for the test.
func fastPoll(t *testing.T) {
	t.Helper()
	i, s, m := client.PollInterval, client.PollBackoffStart, client.PollBackoffMax
	client.PollInterval, client.PollBackoffStart, client.PollBackoffMax = 5*time.Millisecond, 5*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { client.PollInterval, client.PollBackoffStart, client.PollBackoffMax = i, s, m })
}

// dropConnection closes the connection without an answer.
func dropConnection(w http.ResponseWriter) {
	conn, _, err := w.(http.Hijacker).Hijack()
	if err == nil {
		conn.Close()
	}
}

// A connection error while polling does not end the wait: Poll tries again
// and returns the state once the server answers.
func TestPollRetriesConnectionErrors(t *testing.T) {
	fastPoll(t)
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) <= 3 {
			dropConnection(w)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "req_r", "state": "approved"})
	}))
	defer srv.Close()
	c, err := client.New(srv.URL, "tok")
	if err != nil {
		t.Fatal(err)
	}
	st, err := c.Poll(context.Background(), "req_r")
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if st.State != "approved" || n.Load() != 4 {
		t.Fatalf("state = %q after %d requests, want approved after 4", st.State, n.Load())
	}
}

// An answer of the server, even an error, ends the wait at once.
func TestPollStopsOnServerError(t *testing.T) {
	fastPoll(t)
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"denied_by_policy"}`))
	}))
	defer srv.Close()
	c, _ := client.New(srv.URL, "tok")
	_, err := c.Poll(context.Background(), "req_r")
	if err == nil || client.CodeOf(err) != "denied_by_policy" || n.Load() != 1 {
		t.Fatalf("err = %v after %d requests, want denied_by_policy after 1", err, n.Load())
	}
}

// When the overall time ends during connection errors, the error says so
// and carries the last connection error.
func TestPollGivesUpAtDeadline(t *testing.T) {
	fastPoll(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { dropConnection(w) }))
	defer srv.Close()
	c, _ := client.New(srv.URL, "tok")
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err := c.Poll(ctx, "req_r")
	if err == nil || !strings.Contains(err.Error(), "last connection error") || !strings.Contains(err.Error(), "deadline") {
		t.Fatalf("err = %v", err)
	}
}

// The error of a refusal without a message uses the "code: message" form.
func TestRequestErrorWithoutMessageUsesCodeMessageForm(t *testing.T) {
	err := &client.RequestError{StatusCode: 403, Code: "denied_by_policy"}
	if got, want := err.Error(), "denied_by_policy: forbidden (HTTP 403)"; got != want {
		t.Fatalf("error = %q, want %q", got, want)
	}
	err = &client.RequestError{StatusCode: 502, Body: "bad gateway"}
	if got, want := err.Error(), "HTTP 502: bad gateway"; got != want {
		t.Fatalf("error = %q, want %q", got, want)
	}
}

func TestTransient(t *testing.T) {
	if client.Transient(nil) || client.Transient(&client.RequestError{StatusCode: 503}) {
		t.Fatal("nil and a server answer are not transient")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { dropConnection(w) }))
	url := srv.URL
	srv.Close()
	c, _ := client.New(url, "tok")
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := c.Poll(ctx, "x")
	if err == nil || !strings.Contains(err.Error(), "connection error") {
		t.Fatalf("a refused connection is transient: err = %v", err)
	}
}

// A certificate failure does not heal with time: Poll fails at once.
func TestPollFailsFastOnCertificateError(t *testing.T) {
	fastPoll(t)
	var n atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { n.Add(1) }))
	defer srv.Close()
	c, _ := client.New(srv.URL, "tok") // the default client does not trust the test certificate
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := c.Poll(ctx, "req_r")
	if err == nil || client.Transient(err) || time.Since(start) > 2*time.Second || n.Load() != 0 {
		t.Fatalf("err = %v after %v", err, time.Since(start))
	}
}
