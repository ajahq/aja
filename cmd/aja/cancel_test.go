package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/client"
)

// `aja cancel ID` posts the agent cancel and says so; a refusal is an error
// with the server's code.
func TestCancelCommand(t *testing.T) {
	var path, auth string
	status := 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, auth = r.Method+" "+r.URL.Path, r.Header.Get("Authorization")
		w.WriteHeader(status)
		if status == 200 {
			_, _ = w.Write([]byte(`{"state":"cancelled"}`))
			return
		}
		_, _ = w.Write([]byte(`{"error":"not_pending","message":"Access that was granted ends at its valid_before."}`))
	}))
	defer srv.Close()
	t.Setenv("AJA_TOKEN", "tok")
	out := captureConsole(t)
	if err := run([]string{"cancel", "--server", srv.URL, "req_abc"}); err != nil {
		t.Fatal(err)
	}
	if path != "POST /api/agent/requests/req_abc/cancel" || auth != "Bearer tok" || !strings.Contains(out.String(), "Cancelled request req_abc") {
		t.Errorf("path %q auth %q out %q", path, auth, out)
	}
	status = 409
	err := run([]string{"cancel", "--server", srv.URL, "req_abc"})
	if err == nil || !strings.Contains(err.Error(), "not_pending") {
		t.Errorf("refused cancel: %v", err)
	}
	if err := run([]string{"cancel", "--server", srv.URL}); err == nil {
		t.Error("cancel without an id succeeded")
	}
}

// Ctrl-C while `aja request` waits asks the server to cancel the request and
// ends with an error.
func TestRequestInterruptCancelsTheRequest(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("AJA_TOKEN", "tok")
	var polls, cancels atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "POST" && r.URL.Path == "/api/requests":
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"id":"req_sig","approve_url":"https://aja.example/r/req_sig","state":"pending"}`))
		case r.Method == "GET" && r.URL.Path == "/api/requests/req_sig":
			polls.Add(1)
			_, _ = w.Write([]byte(`{"id":"req_sig","state":"pending"}`))
		case r.Method == "POST" && r.URL.Path == "/api/agent/requests/req_sig/cancel":
			cancels.Add(1)
			_, _ = w.Write([]byte(`{"state":"cancelled"}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	captureConsole(t)
	go func() {
		for polls.Load() == 0 {
			time.Sleep(5 * time.Millisecond)
		}
		_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
	}()
	err := run([]string{"request", "--server", srv.URL, "--host", "web1", "--login", "deploy", "--ttl", "5m", "--reason", "test"})
	if !errors.Is(err, client.ErrInterrupted) || cancels.Load() != 1 {
		t.Fatalf("err %v, cancels %d", err, cancels.Load())
	}
}
