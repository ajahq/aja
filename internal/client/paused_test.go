package client_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/ajahq/aja/internal/client"
)

const pausedBody = `{"error":"paused","message":"aja is paused by a person. No new requests are accepted. Do not retry until a person resumes it."}`

// A paused aja answers 409 paused. The client reports it as an answer of the
// server, not a connection failure: a create call is made once, and a wait
// that meets it ends at once with the code and the message.
func TestPausedIsTerminalAndNeverRetried(t *testing.T) {
	fastPoll(t)
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(pausedBody))
	}))
	defer srv.Close()
	c, err := client.New(srv.URL, "tok")
	if err != nil {
		t.Fatal(err)
	}

	_, err = c.CreateRequest(context.Background(), "web1", "deploy", "ssh-ed25519 AAAA", 600, "", "x")
	if err == nil || !client.Paused(err) || client.CodeOf(err) != "paused" {
		t.Fatalf("CreateRequest error = %v, want paused", err)
	}
	if client.Transient(err) {
		t.Fatal("paused counts as transient: a wait would retry it")
	}
	if got := client.MessageOf(err); got != client.PausedMessage {
		t.Fatalf("message = %q", got)
	}
	if n.Load() != 1 {
		t.Fatalf("%d calls for one create, want 1", n.Load())
	}

	n.Store(0)
	_, err = c.Poll(context.Background(), "req_x")
	if !client.Paused(err) {
		t.Fatalf("Poll error = %v, want paused", err)
	}
	if n.Load() != 1 {
		t.Fatalf("Poll made %d calls after a paused answer, want 1", n.Load())
	}
	if client.Paused(nil) || client.Paused(context.Canceled) {
		t.Fatal("Paused is true for an error that is not the refusal")
	}
}
