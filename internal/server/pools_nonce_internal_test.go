package server

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// fill issues n nonces, each from an address of its own network.
func fillNonces(t testing.TB, rt *poolRuntime, n int, now time.Time) {
	t.Helper()
	for i := 0; i < n; i++ {
		// A /24 of its own for every address.
		ip := fmt.Sprintf("%d.%d.%d.1", 11+(i>>16), (i>>8)&255, i&255)
		if _, err := rt.issue("ci", ip, now); err != nil {
			t.Fatalf("issue %d: %v", i, err)
		}
	}
}

// meanIssue is the mean time of k more challenges from fresh addresses.
func meanIssue(t testing.TB, rt *poolRuntime, k int, now time.Time) time.Duration {
	t.Helper()
	start := time.Now()
	for i := 0; i < k; i++ {
		ip := fmt.Sprintf("200.%d.%d.1", (i>>8)&255, i&255)
		if _, err := rt.issue("ci", ip, now); err != nil {
			t.Fatalf("issue: %v", err)
		}
	}
	return time.Since(start) / time.Duration(k)
}

// issue does not scan the nonces: a challenge costs about the same with 60000
// unspent nonces as with 100, so a flood cannot hold the nonce lock for long.
func TestPoolIssueDoesNotScaleWithTheMap(t *testing.T) {
	now := time.Now()
	small := newPoolRuntime()
	fillNonces(t, small, 100, now)
	large := newPoolRuntime()
	fillNonces(t, large, 60000, now)
	// Both measured after the fills, with the same number of calls; the best
	// of a few runs keeps a busy machine from deciding the result.
	best := func(rt *poolRuntime) time.Duration {
		b := time.Duration(1 << 62)
		for r := 0; r < 5; r++ {
			// Fresh runtime state per run is not needed: the addresses repeat
			// and hit their caps, which is the work of the common path too.
			if d := meanIssue(t, rt, 1000, now); d < b {
				b = d
			}
		}
		return b
	}
	s, l := best(small), best(large)
	// Relative only: an absolute limit fails on a loaded or race-instrumented
	// runner without saying anything about how issue scales.
	if l > 20*s+20*time.Microsecond {
		t.Errorf("issue with 60000 nonces takes %v, with 100 takes %v: it scales with the map", l, s)
	}
}

// The counts and queues stay consistent: spending and expiry release the room
// they held.
func TestPoolNonceCountsFollowSpendAndExpiry(t *testing.T) {
	rt := newPoolRuntime()
	now := time.Now()
	n1, _ := rt.issue("ci", "192.0.2.1", now)
	for i := 0; i < 4; i++ {
		if _, err := rt.issue("ci", "192.0.2.1", now); err != nil {
			t.Fatal(err)
		}
	}
	if !rt.spend(n1, "ci", now) {
		t.Fatal("spend of a live nonce failed")
	}
	// Room again: a sixth does not evict anyone.
	n6, _ := rt.issue("ci", "192.0.2.1", now)
	rt.mu.Lock()
	live := len(rt.nonces)
	rt.mu.Unlock()
	if live != 5 {
		t.Errorf("%d live nonces after a spend and a new one, want 5", live)
	}
	// All of them expire; a call sweeps, and the counts are empty.
	later := now.Add(3 * time.Minute)
	for i := 0; i < 3; i++ {
		_, _ = rt.issue("ci", "198.51.100.9", later)
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if _, ok := rt.nonces[n6]; ok {
		t.Error("an expired nonce is still held")
	}
	if rt.ipCount["192.0.2.1"] != 0 || rt.netCount["192.0.2.0/24"] != 0 {
		t.Errorf("counts after expiry: %v %v", rt.ipCount, rt.netCount)
	}
	if _, ok := rt.byAddr["192.0.2.1"]; ok {
		t.Error("an address with no live nonce still has a queue")
	}
	if _, ok := rt.byNet["192.0.2.0/24"]; ok {
		t.Error("a network with no live nonce still has a queue")
	}
	if len(rt.byAddr) > len(rt.ipCount) || len(rt.byNet) > len(rt.netCount) {
		t.Errorf("queues outlive their counts: %d/%d addresses, %d/%d networks",
			len(rt.byAddr), len(rt.ipCount), len(rt.byNet), len(rt.netCount))
	}
}

// Many addresses that each ask once and spend: nothing is kept for them.
func TestPoolNonceQueuesDoNotGrowWithAddresses(t *testing.T) {
	rt := newPoolRuntime()
	now := time.Now()
	for i := 0; i < 2000; i++ {
		addr := fmt.Sprintf("10.%d.%d.%d", i/65536, (i/256)%256, i%256)
		id, err := rt.issue("ci", addr, now)
		if err != nil {
			t.Fatal(err)
		}
		if !rt.spend(id, "ci", now) {
			t.Fatal("spend of a live nonce failed")
		}
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if len(rt.byAddr) != 0 || len(rt.byNet) != 0 {
		t.Errorf("%d address and %d network queues kept after every nonce was spent", len(rt.byAddr), len(rt.byNet))
	}
}

// The audit log's pool lookup does not wait for the nonce lock: while a join
// holds rt.mu, an append (which holds the audit lock, often under Server.mu)
// still goes through.
func TestPoolAuditAppendIsNotBlockedByTheNonceLock(t *testing.T) {
	rt := newPoolRuntime()
	rt.setInst("key:abc", "ci")
	a, err := NewAudit(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	a.SetPoolLookup(rt.lookup)
	rt.mu.Lock()
	done := make(chan error, 1)
	go func() { done <- a.Append(AuditEvent{Event: "agent_removed", Agent: "ci-aaaaaa", AgentInst: "key:abc"}) }()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(3 * time.Second):
		t.Error("an audit append waited for the nonce lock")
	}
	rt.mu.Unlock()
	evs, _ := a.ReadAll()
	if len(evs) != 1 || evs[0].Pool != "ci" {
		t.Errorf("the event was not stamped with the pool: %+v", evs)
	}
}
