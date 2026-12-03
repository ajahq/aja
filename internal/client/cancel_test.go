package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// Cancel posts to the agent cancel path with the token and returns the state;
// a refusal is a RequestError with the server's code.
func TestCancelCallsTheServer(t *testing.T) {
	var path, auth, method string
	status := 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, auth, method = r.URL.Path, r.Header.Get("Authorization"), r.Method
		w.WriteHeader(status)
		if status == 200 {
			_, _ = w.Write([]byte(`{"state":"cancelled"}`))
		} else {
			_, _ = w.Write([]byte(`{"error":"not_pending","message":"already approved"}`))
		}
	}))
	defer srv.Close()
	c, _ := New(srv.URL, "tok")
	st, err := c.Cancel(context.Background(), "req_1")
	if err != nil || st != "cancelled" || method != "POST" || path != "/api/agent/requests/req_1/cancel" || auth != "Bearer tok" {
		t.Fatalf("state %q err %v, %s %s auth %q", st, err, method, path, auth)
	}
	status = 409
	_, err = c.Cancel(context.Background(), "req_1")
	var re *RequestError
	if !errors.As(err, &re) || re.Code != "not_pending" || re.StatusCode != 409 {
		t.Fatalf("err = %v", err)
	}
}

// When the interrupt ends the wait, the request is cancelled once and the
// wait returns ErrInterrupted. Without an interrupt (done, timeout) nothing
// is cancelled.
func TestWaitCancellingOnInterrupt(t *testing.T) {
	var cancelled atomic.Int64
	var gotID atomic.Value
	cancel := func(ctx context.Context, id string) (string, error) {
		cancelled.Add(1)
		gotID.Store(id)
		return "cancelled", nil
	}
	block := func(ctx context.Context) (*Status, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}

	parent := context.Background()
	sigCtx, interrupt := context.WithCancel(parent)
	go func() { time.Sleep(20 * time.Millisecond); interrupt() }()
	st, err := waitCancelling(parent, sigCtx, "req_9", cancel, block)
	if !errors.Is(err, ErrInterrupted) || st != nil || cancelled.Load() != 1 || gotID.Load() != "req_9" {
		t.Fatalf("interrupt: st %v err %v cancelled %d", st, err, cancelled.Load())
	}

	// A failing cancel is best effort: the wait still ends interrupted.
	failing := func(ctx context.Context, id string) (string, error) { return "", errors.New("down") }
	sigCtx2, interrupt2 := context.WithCancel(parent)
	interrupt2()
	if _, err := waitCancelling(parent, sigCtx2, "req_9", failing, block); !errors.Is(err, ErrInterrupted) {
		t.Fatalf("failing cancel: %v", err)
	}

	// The timeout of the parent is not an interrupt.
	cancelled.Store(0)
	tctx, tcancel := context.WithTimeout(parent, 20*time.Millisecond)
	defer tcancel()
	if _, err := waitCancelling(tctx, tctx, "req_9", cancel, block); errors.Is(err, ErrInterrupted) || cancelled.Load() != 0 {
		t.Fatalf("timeout: err %v cancelled %d", err, cancelled.Load())
	}

	// A wait that finishes keeps its result.
	done := func(ctx context.Context) (*Status, error) { return &Status{State: "approved"}, nil }
	if st, err := waitCancelling(parent, parent, "req_9", cancel, done); err != nil || st.State != "approved" || cancelled.Load() != 0 {
		t.Fatalf("finished wait: %v %v", st, err)
	}
}
