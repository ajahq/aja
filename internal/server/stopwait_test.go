package server_test

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// stopWaitSnapshot lists every file under dir with its size and mtime.
func stopWaitSnapshot(t *testing.T, dir string) string {
	t.Helper()
	var lines []string
	err := filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil // a file renamed away mid-walk
		}
		lines = append(lines, fmt.Sprintf("%s %d %d", p, info.Size(), info.ModTime().UnixNano()))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

// TestStopWaitNoWritesAfterStop: once Stop returns no background loop is
// still writing state; Stop twice is fine; Start* after Stop is a no-op.
func TestStopWaitNoWritesAfterStop(t *testing.T) {
	dir := t.TempDir()
	e := setupInactiveServer(t, dir, nil)
	base := time.Now().Truncate(time.Second).Add(-91 * inactiveDay)
	e.srv.SetNow(func() time.Time { return base })
	e.enrollAgent(t, "helper", "helper-9")
	if code, out := e.agentCall(t, "GET", "/api/agent/pending", "helper-9"); code != 200 {
		t.Fatalf("agent call: %d %v", code, out)
	}
	e.srv.SetNow(func() time.Time { return base.Add(91 * inactiveDay) })

	e.srv.SetStandingSweeperInterval(time.Millisecond)
	e.srv.SetK8sCleanupInterval(time.Millisecond)
	e.srv.StartStandingSweeper()
	e.srv.StartK8sCleanup()
	time.Sleep(50 * time.Millisecond)

	e.srv.Stop()
	after := stopWaitSnapshot(t, dir)
	time.Sleep(100 * time.Millisecond)
	if later := stopWaitSnapshot(t, dir); later != after {
		t.Errorf("state changed after Stop returned:\n%s\n---\n%s", after, later)
	}

	e.srv.Stop() // idempotent
	e.srv.StartStandingSweeper()
	e.srv.StartK8sCleanup()
	e.srv.Stop()
}

// TestStopWaitNothingStarted: Stop with no loops started returns at once.
func TestStopWaitNothingStarted(t *testing.T) {
	t.Parallel()
	e := setupInactiveServer(t, "", nil)
	e.srv.Stop()
	e.srv.Stop()
}
