package client

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// A 3xx must never be followed: the second server (another port on the same
// host, which Go's default would send the bearer token to) sees nothing.
func TestNewHTTPClientDoesNotFollowRedirects(t *testing.T) {
	var hits atomic.Int32
	var auth atomic.Value
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		auth.Store(r.Header.Get("Authorization"))
	}))
	defer evil.Close()
	pinned := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+"/steal", http.StatusFound)
	}))
	defer pinned.Close()

	c, err := New(pinned.URL, "SECRET")
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.raw(t.Context(), "GET", "/api/x", nil)
	if err == nil {
		t.Fatal("a redirect was not an error")
	}
	if CodeOf(err) != "redirect_refused" {
		t.Errorf("err = %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("the redirect target got %d request(s), Authorization %v", hits.Load(), auth.Load())
	}
	// Do with a client from the shared constructor, and the constructor itself.
	if err := Do(NewHTTPClient(time.Second), "SECRET", pinned.URL, "GET", "/api/x", t.Context(), nil, nil); err == nil || hits.Load() != 0 {
		t.Errorf("Do followed: err %v hits %d", err, hits.Load())
	}
	// A caller-supplied client without the guard is wrapped by the join path.
	if hc := noRedirects(&http.Client{}); hc.CheckRedirect == nil {
		t.Error("noRedirects left a client that follows redirects")
	}
}

func TestPoolCallDoesNotFollowRedirects(t *testing.T) {
	var hits atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer evil.Close()
	pinned := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL, http.StatusTemporaryRedirect)
	}))
	defer pinned.Close()
	var out map[string]any
	// An unguarded client passed in, as PoolJoin does, gets the guard.
	if err := poolCall(t.Context(), noRedirects(&http.Client{}), "POST", pinned.URL, []byte("{}"), &out); err == nil || hits.Load() != 0 {
		t.Errorf("err %v hits %d", err, hits.Load())
	}
}
