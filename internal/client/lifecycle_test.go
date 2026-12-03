package client_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/client"
)

// Only the five end states are terminal; any other state keeps the poll
// going.
func TestTerminal(t *testing.T) {
	for _, s := range []string{"approved", "denied", "expired", "failed", "cancelled"} {
		if !client.Terminal(s) {
			t.Errorf("%s is not terminal", s)
		}
	}
	for _, s := range []string{"pending", "issuing", "", "quarantined"} {
		if client.Terminal(s) {
			t.Errorf("%q is terminal", s)
		}
	}
	if client.EndedWithoutAccess("approved") || !client.EndedWithoutAccess("denied") || client.EndedWithoutAccess("quarantined") {
		t.Error("EndedWithoutAccess")
	}
}

// A state the client does not know is not the end of the request: Poll goes
// on and reports the state when the wait ends.
func TestPollUnknownStateKeepsPolling(t *testing.T) {
	fastPoll(t)
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state := "quarantined"
		if n.Add(1) > 3 {
			state = "approved"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "req_u", "state": state})
	}))
	defer srv.Close()
	c, _ := client.New(srv.URL, "tok")
	st, err := c.Poll(context.Background(), "req_u")
	if err != nil || st.State != "approved" || n.Load() != 4 {
		t.Fatalf("state %v err %v after %d polls", st, err, n.Load())
	}

	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "req_u", "state": "quarantined"})
	}))
	defer srv2.Close()
	c, _ = client.New(srv2.URL, "tok")
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err = c.Poll(ctx, "req_u")
	var we *client.WaitError
	if !errors.As(err, &we) || we.LastState != "quarantined" || we.Unreachable() || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %#v", err)
	}
}

// The end of a wait tells "still pending" from "server unreachable".
func TestPollTypedOutcome(t *testing.T) {
	fastPoll(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "req_p", "state": "pending"})
	}))
	c, _ := client.New(srv.URL, "tok")
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	_, err := c.Poll(ctx, "req_p")
	cancel()
	var we *client.WaitError
	if !errors.As(err, &we) || we.Unreachable() || we.LastState != "pending" {
		t.Fatalf("pending: err = %#v", err)
	}

	srv.Close() // now nothing answers
	ctx, cancel = context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err = c.Poll(ctx, "req_p")
	if !errors.As(err, &we) || !we.Unreachable() || we.LastErr == nil {
		t.Fatalf("unreachable: err = %#v", err)
	}
}

// The write is atomic: the file appears whole, with the mode asked for, and
// no temp file stays.
func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	if err := client.WriteFileAtomic(p, []byte("one"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := client.WriteFileAtomic(p, []byte("two"), 0600); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	fi, _ := os.Stat(p)
	ents, _ := os.ReadDir(dir)
	if string(b) != "two" || fi.Mode().Perm() != 0600 || len(ents) != 1 {
		t.Fatalf("content %q mode %v entries %d", b, fi.Mode().Perm(), len(ents))
	}
}
