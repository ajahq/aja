package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/ajahq/aja/operator/internal/kube"
)

// Regression tests: /healthz must fail
// when the loop has not reconciled for 3 intervals, and the health server
// must have timeouts.

// fakeClock is a settable clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func healthzStatus(t *testing.T, h *health) int {
	t.Helper()
	srv := httptest.NewServer(healthServer("", h).Handler)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestRegression_HealthzStaleAfterThreeIntervals(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1700000000, 0)}
	h := newHealth(10*time.Second, clock.now)
	if got := healthzStatus(t, h); got != http.StatusOK {
		t.Fatalf("fresh: %d", got)
	}
	clock.advance(30 * time.Second)
	if got := healthzStatus(t, h); got != http.StatusOK {
		t.Fatalf("at exactly 3 intervals: %d", got)
	}
	clock.advance(time.Second)
	if got := healthzStatus(t, h); got != http.StatusServiceUnavailable {
		t.Fatalf("past 3 intervals: %d, want 503", got)
	}
	h.ok()
	if got := healthzStatus(t, h); got != http.StatusOK {
		t.Fatalf("after a reconcile: %d", got)
	}
}

func TestRegression_HealthServerTimeouts(t *testing.T) {
	srv := healthServer(":0", newHealth(time.Second, time.Now))
	if srv.ReadHeaderTimeout <= 0 || srv.ReadTimeout <= 0 || srv.IdleTimeout <= 0 || srv.WriteTimeout <= 0 {
		t.Fatalf("timeouts: header=%v read=%v write=%v idle=%v", srv.ReadHeaderTimeout, srv.ReadTimeout, srv.WriteTimeout, srv.IdleTimeout)
	}
}

// listFailCluster is a fakeCluster whose list fails until fixed.
type listFailCluster struct {
	fakeCluster
	mu   sync.Mutex
	fail bool
}

func (f *listFailCluster) ListAccessGrants(ctx context.Context) ([]kube.AccessGrant, error) {
	f.mu.Lock()
	fail := f.fail
	f.mu.Unlock()
	if fail {
		return nil, errors.New("boom: list failed")
	}
	return f.fakeCluster.ListAccessGrants(ctx)
}

// The loop marks progress only when the list succeeds: a loop that cannot
// list goes stale; once the list works again it recovers.
func TestRegression_RunLoopProgressRequiresList(t *testing.T) {
	path := goodTrustPath(t)
	var g goodCfg
	if _, err := g.reload(path); err != nil {
		t.Fatal(err)
	}
	clock := &fakeClock{t: time.Unix(1700000000, 0)}
	const interval = 20 * time.Millisecond
	h := newHealth(interval, clock.now)
	cluster := &listFailCluster{fail: true}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runLoop(ctx, &g, path, interval, cluster, clock.now, h)
		close(done)
	}()
	defer func() { cancel(); <-done }()

	// Several failing ticks, then the clock moves past 3 intervals: stale.
	time.Sleep(5 * interval)
	clock.advance(4 * interval)
	time.Sleep(3 * interval)
	if !h.stale() {
		t.Fatal("health is fresh although no list succeeded")
	}

	// The list works again: the next tick marks progress.
	cluster.mu.Lock()
	cluster.fail = false
	cluster.mu.Unlock()
	deadline := time.Now().Add(3 * time.Second)
	for h.stale() {
		if time.Now().After(deadline) {
			t.Fatal("health did not recover after the list succeeded")
		}
		time.Sleep(interval)
	}
}
