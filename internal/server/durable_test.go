package server_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/server"
)

// TestStateLockHelperProcess is the other process of the lock tests: it takes
// the lock on AJA_LOCK_DIR, says so, and holds it until stdin closes.
func TestStateLockHelperProcess(t *testing.T) {
	dir := os.Getenv("AJA_LOCK_DIR")
	if dir == "" {
		t.Skip("helper process only")
	}
	release, err := server.AcquireStateLockForTest(dir, time.Second, func(string, ...any) {})
	if err != nil {
		fmt.Println("error", err)
		os.Exit(1)
	}
	fmt.Println("locked")
	buf := make([]byte, 1)
	os.Stdin.Read(buf)
	release()
	os.Exit(0)
}

func TestStateLockSecondInstanceWaits(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestStateLockHelperProcess$")
	cmd.Env = append(os.Environ(), "AJA_LOCK_DIR="+dir)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { stdin.Close(); cmd.Wait() }()
	line := make([]byte, 64)
	n, _ := stdout.Read(line)
	if !strings.HasPrefix(string(line[:n]), "locked") {
		t.Fatalf("helper said %q", line[:n])
	}

	var mu sync.Mutex
	var logs []string
	logf := func(msg string, args ...any) {
		mu.Lock()
		logs = append(logs, msg)
		mu.Unlock()
	}
	got := make(chan func(), 1)
	go func() {
		release, err := server.AcquireStateLockForTest(dir, 50*time.Millisecond, logf)
		if err != nil {
			t.Errorf("acquire: %v", err)
			close(got)
			return
		}
		got <- release
	}()
	select {
	case <-got:
		t.Fatal("the second instance took the lock while the first held it")
	case <-time.After(400 * time.Millisecond):
	}
	mu.Lock()
	msg := strings.Join(logs, "\n")
	mu.Unlock()
	if !strings.Contains(msg, "another aja instance holds the state lock") || !strings.Contains(msg, fmt.Sprintf("pid %d", cmd.Process.Pid)) || !strings.Contains(msg, "waiting") {
		t.Errorf("the wait line does not name the holder: %q", msg)
	}
	// The first instance stops: the second takes the lock.
	stdin.Close()
	select {
	case release := <-got:
		if release == nil {
			t.Fatal("no release")
		}
		release()
	case <-time.After(10 * time.Second):
		t.Fatal("the second instance never took the lock")
	}
	if _, err := os.Stat(filepath.Join(dir, ".lock")); err != nil {
		t.Errorf("the lock file is not kept: %v", err)
	}
}

var syncedDirs sync.Map

func init() {
	server.SetSyncDirHookForTest(func(dir string) { syncedDirs.Store(dir, true) })
}

func TestAtomicWritersFsyncTheDirectory(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := server.WriteFileAtomicForTest(filepath.Join(dir, "a.json"), map[string]int{"a": 1}); err != nil {
		t.Fatal(err)
	}
	if _, ok := syncedDirs.Load(dir); !ok {
		t.Error("writeFileAtomic did not fsync the directory")
	}
	dir2 := t.TempDir()
	if err := server.WriteBytesAtomicForTest(filepath.Join(dir2, "policy.hcl"), []byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, ok := syncedDirs.Load(dir2); !ok {
		t.Error("the policy writer did not fsync the directory")
	}
}

func TestReadyzProbeSlowAndCached(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	if err := os.Mkdir(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	env := setupServerInDir(t, dir, func(cfg map[string]any) {
		cfg["state_file"] = filepath.Join(stateDir, "state.json")
	})
	h := env.srv.Routes()
	now := time.Now()
	env.srv.SetNow(func() time.Time { return now })

	// A probe that takes longer than the limit: not ready.
	env.srv.SetReadyProbeForTest(50*time.Millisecond, func() { time.Sleep(500 * time.Millisecond) })
	rec := opsGet(h, "/readyz", "", "")
	if rec.Code != 503 || !strings.Contains(rec.Body.String(), "state_dir_not_writable") {
		t.Fatalf("slow probe: %d %s", rec.Code, rec.Body)
	}
	// /healthz is liveness only.
	if rec := opsGet(h, "/healthz", "", ""); rec.Code != 200 {
		t.Errorf("healthz: %d", rec.Code)
	}

	// The abandoned probe returns after 500 ms; only then may another start.
	time.Sleep(700 * time.Millisecond)
	// A good probe, counted: the answer is reused for ten seconds.
	var calls atomic.Int32
	now = now.Add(11 * time.Second)
	env.srv.SetReadyProbeForTest(2*time.Second, func() { calls.Add(1) })
	for i := 0; i < 5; i++ {
		if rec := opsGet(h, "/readyz", "", ""); rec.Code != 200 {
			t.Fatalf("good probe %d: %d %s", i, rec.Code, rec.Body)
		}
		now = now.Add(time.Second)
	}
	if c := calls.Load(); c != 1 {
		t.Errorf("probe ran %d times in 5 seconds, want 1", c)
	}
	now = now.Add(10 * time.Second)
	// The probe of the first answer may still be ending on a slow machine, and
	// no second probe starts until it has ended: ask again for a few seconds.
	for i := 0; i < 60 && calls.Load() < 2; i++ {
		opsGet(h, "/readyz", "", "")
		time.Sleep(50 * time.Millisecond)
	}
	if c := calls.Load(); c != 2 {
		t.Errorf("probe ran %d times after the cache expired, want 2", c)
	}
	// No probe file is left behind.
	entries, _ := os.ReadDir(stateDir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".aja-ready-") {
			t.Errorf("probe file left: %s", e.Name())
		}
	}
}

func TestStateWriteFailureIsFatal(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	if err := os.Mkdir(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	env := setupServerInDir(t, dir, func(cfg map[string]any) {
		cfg["state_file"] = filepath.Join(stateDir, "state.json")
	})
	var code atomic.Int32
	env.srv.SetExitFuncForTest(func(c int) { code.Store(int32(c)) })
	env.srv.MustWriteStateForTest()
	if code.Load() != 0 {
		t.Fatal("a good write stopped the process")
	}
	env.srv.MustWritePasskeysForTest()
	if code.Load() != 0 {
		t.Fatal("a good passkeys write stopped the process")
	}
	if err := os.RemoveAll(stateDir); err != nil {
		t.Fatal(err)
	}
	env.srv.MustWriteStateForTest()
	if code.Load() != 1 {
		t.Errorf("a failed state write did not stop the process (exit %d)", code.Load())
	}
	code.Store(0)
	// The passkeys file is in dir, which still exists: remove it too.
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	env.srv.MustWritePasskeysForTest()
	if code.Load() != 1 {
		t.Errorf("a failed passkeys write did not stop the process (exit %d)", code.Load())
	}
}

// outboxFile reads the outbox of the state dir.
func outboxFile(t *testing.T, dir string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "outbox.jsonl"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(raw)
}

// A webhook delivery queued before a crash is sent after the restart, with
// its delivery id, and is marked done; the file never holds the URL or the
// secret.
func TestOutboxWebhookSurvivesRestart(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	secretPath := filepath.Join(dir, "hook.secret")
	if err := os.WriteFile(secretPath, []byte("SUPERSECRETVALUE\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var ids []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		ids = append(ids, r.Header.Get("X-Aja-Event-Id"))
		mu.Unlock()
		w.WriteHeader(200)
	}))
	defer srv.Close()
	// The file a crashed run left: queued, never marked done.
	line := fmt.Sprintf(`{"op":"add","entry":{"id":"ev1:cfg:h1","kind":"webhook","at":%d,"hook":"cfg:h1","event_id":"ev1","event":{"time":"2026-11-09T10:00:00Z","event":"requested","id":"r1","agent":"assistant"}}}`+"\n", time.Now().Unix())
	// And one that is older than 24 hours: dropped, not sent.
	old := fmt.Sprintf(`{"op":"add","entry":{"id":"ev0:cfg:h1","kind":"webhook","at":%d,"hook":"cfg:h1","event_id":"ev0","event":{"time":"2026-11-07T10:00:00Z","event":"requested","id":"r0","agent":"assistant"}}}`+"\n", time.Now().Add(-25*time.Hour).Unix())
	if err := os.WriteFile(filepath.Join(dir, "outbox.jsonl"), []byte(old+line), 0600); err != nil {
		t.Fatal(err)
	}
	env := setupServerInDir(t, dir, func(cfg map[string]any) {
		cfg["webhooks"] = []map[string]any{{"name": "h1", "url": srv.URL, "format": "json", "insecure": true, "secret_file": secretPath}}
	})
	defer env.srv.Stop()
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := 0
		for _, id := range ids {
			if id == "ev1" {
				n++
			}
		}
		mu.Unlock()
		if n >= 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	var got []string
	for _, id := range ids { // start-up events (key pins) are delivered too
		if id == "ev1" || id == "ev0" {
			got = append(got, id)
		}
	}
	mu.Unlock()
	if len(got) != 1 || got[0] != "ev1" {
		t.Fatalf("deliveries after the restart = %v, want [ev1]", got)
	}
	// It is marked done, and nothing secret was ever in the file.
	for time.Now().Before(deadline) && !strings.Contains(outboxFile(t, dir), `"op":"done"`) {
		time.Sleep(20 * time.Millisecond)
	}
	f := outboxFile(t, dir)
	if !strings.Contains(f, `"op":"done"`) {
		t.Errorf("the delivery was not marked done: %s", f)
	}
	for _, bad := range []string{"SUPERSECRETVALUE", srv.URL} {
		if strings.Contains(f, bad) {
			t.Errorf("the outbox holds %q", bad)
		}
	}
}

// A push that did not get through is kept (the person, not the topic or the
// token), and sent after the restart.
func TestOutboxNtfySurvivesRestart(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	var fail atomic.Bool
	fail.Store(true)
	var mu sync.Mutex
	var paths, auths, bodies []string
	ntfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			w.WriteHeader(503)
			return
		}
		b := new(bytes.Buffer)
		b.ReadFrom(r.Body)
		mu.Lock()
		paths = append(paths, r.URL.Path)
		auths = append(auths, r.Header.Get("Authorization"))
		bodies = append(bodies, b.String())
		mu.Unlock()
		w.WriteHeader(200)
	}))
	defer ntfy.Close()
	host := ntfyHostOf(t, ntfy.URL)
	mutate := func(cfg map[string]any) { cfg["ntfy"] = map[string]any{"allowed_hosts": []string{host}} }

	a := setupServerInDir(t, dir, mutate)
	if err := a.srv.PersistNotifyPrefForTest("gracie", ntfy.URL, "topicSECRET", "tokenSECRET"); err != nil {
		t.Fatal(err)
	}
	a.srv.SetNTFYAllowedHostsForTest([]string{host})
	a.srv.NtfyPostForTest("gracie", "aja: approval needed", "assistant wants to deploy")
	f := outboxFile(t, dir)
	if !strings.Contains(f, `"kind":"ntfy"`) || !strings.Contains(f, `"person":"gracie"`) || strings.Contains(f, `"op":"done"`) {
		t.Fatalf("the failed push is not pending in the file: %s", f)
	}
	for _, bad := range []string{"topicSECRET", "tokenSECRET", ntfy.URL} {
		if strings.Contains(f, bad) {
			t.Errorf("the outbox holds %q", bad)
		}
	}
	// The process ends here (no further attempt), and the ntfy server
	// recovers.
	a.srv.Stop()
	fail.Store(false)

	b := setupServerInDir(t, dir, mutate)
	defer b.srv.Stop()
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := len(paths)
		mu.Unlock()
		if n >= 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(paths) != 1 || paths[0] != "/topicSECRET" || auths[0] != "Bearer tokenSECRET" || bodies[0] != "assistant wants to deploy" {
		t.Fatalf("after the restart: paths %v auths %v bodies %v", paths, auths, bodies)
	}
}

// countingWriter records whether the handler answered.
type countingWriter struct {
	h      http.Header
	writes atomic.Int32
}

func (w *countingWriter) Header() http.Header         { return w.h }
func (w *countingWriter) Write(b []byte) (int, error) { w.writes.Add(1); return len(b), nil }
func (w *countingWriter) WriteHeader(int)             { w.writes.Add(1) }

// A failed audit append stops the process before the operation is answered:
// the exit func ends the handler goroutine (as the process ending would), and
// the caller got no response.
func TestAuditAppendFailureIsFatalAndUnanswered(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	auditDir := filepath.Join(dir, "auditdir")
	if err := os.Mkdir(auditDir, 0700); err != nil {
		t.Fatal(err)
	}
	env := setupServerInDir(t, dir, func(cfg map[string]any) {
		cfg["audit_file"] = filepath.Join(auditDir, "audit.jsonl")
	})
	var code atomic.Int32
	env.srv.SetExitFuncForTest(func(c int) {
		code.Store(int32(c))
		runtime.Goexit() // the process is gone: nothing after this runs
	})
	h := env.srv.Routes()
	// A good append does not stop anything, and is synced to the file.
	if c, out := createRequest(t, env, h, nil); c != 200 && c != 201 {
		t.Fatalf("first request: %d %v", c, out)
	}
	if code.Load() != 0 {
		t.Fatal("a good audit append stopped the process")
	}
	if err := os.RemoveAll(auditDir); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"host": "web1", "login": "deploy", "public_key": env.agentPub, "ttl_seconds": 600, "command": "echo two", "reason": "testing"})
	req := httptest.NewRequest("POST", "/api/requests", strings.NewReader(string(raw)))
	req.Header.Set("Authorization", "Bearer "+env.token)
	w := &countingWriter{h: http.Header{}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeHTTP(w, req)
	}()
	<-done
	if code.Load() != 1 {
		t.Errorf("a failed audit append did not stop the process (exit %d)", code.Load())
	}
	if w.writes.Load() != 0 {
		t.Errorf("the operation was answered although its audit record was not written")
	}
}

// Fencing, two processes: A holds the lock and loses it (a lease lost on NFS:
// the process lives on), B takes it and writes its own token. A's next fence
// check fails.
func TestFenceDetectsATakeover(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	check, drop, err := server.AcquireFencedLockForTest(dir, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	if err := check(); err != nil {
		t.Fatalf("the fence failed for the holder: %v", err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestStateLockHelperProcess$")
	cmd.Env = append(os.Environ(), "AJA_LOCK_DIR="+dir)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { stdin.Close(); cmd.Wait() }()
	said := make(chan string, 1)
	go func() {
		line := make([]byte, 64)
		n, _ := stdout.Read(line)
		said <- string(line[:n])
	}()
	select {
	case got := <-said:
		t.Fatalf("the second process started while the first held the lock: %q", got)
	case <-time.After(300 * time.Millisecond):
	}
	drop() // the lock is lost
	select {
	case got := <-said:
		if !strings.HasPrefix(got, "locked") {
			t.Fatalf("helper said %q", got)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the second process never took the lock")
	}
	err = check()
	if err == nil || !strings.Contains(err.Error(), "took over") {
		t.Errorf("the fence check after a takeover = %v, want a takeover error", err)
	}
}

// A server whose lock file shows another token stops before it writes.
func TestFenceStopsTheServerBeforeAWrite(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := setupServerInDir(t, dir, nil)
	var code atomic.Int32
	env.srv.SetExitFuncForTest(func(c int) { code.Store(int32(c)) })
	env.srv.MustWriteStateForTest()
	if code.Load() != 0 {
		t.Fatal("a write with our own token stopped the process")
	}
	if err := os.WriteFile(filepath.Join(dir, ".lock-token"), []byte("00000000000000000000000000000000\n"), 0600); err != nil {
		t.Fatal(err)
	}
	env.srv.MustWriteStateForTest()
	if code.Load() != 1 {
		t.Errorf("a write after a takeover did not stop the process (exit %d)", code.Load())
	}
}

// A stop request ends the wait for the lock at once, and says so.
func TestStateLockWaitEndsOnStop(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestStateLockHelperProcess$")
	cmd.Env = append(os.Environ(), "AJA_LOCK_DIR="+dir)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { stdin.Close(); cmd.Wait() }()
	line := make([]byte, 64)
	if n, _ := stdout.Read(line); !strings.HasPrefix(string(line[:n]), "locked") {
		t.Fatalf("helper said %q", line[:n])
	}
	stop := make(chan struct{})
	res := make(chan error, 1)
	go func() { res <- server.AcquireStateLockStopForTest(dir, time.Minute, stop) }()
	time.Sleep(200 * time.Millisecond)
	close(stop)
	select {
	case err := <-res:
		if !errors.Is(err, server.ErrStoppedWaitingForLock) {
			t.Errorf("the wait ended with %v, want ErrStoppedWaitingForLock", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the wait for the lock did not end on the stop request")
	}
}

// One probe in flight at a time: a hung probe makes the next /readyz fail at
// once and starts no second one. Leftover probe files go at start.
func TestReadyzProbeIsSingleFlight(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	if err := os.Mkdir(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(stateDir, ".aja-ready-12345")
	if err := os.WriteFile(stale, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	env := setupServerInDir(t, dir, func(cfg map[string]any) {
		cfg["state_file"] = filepath.Join(stateDir, "state.json")
	})
	if _, err := os.Stat(stale); err == nil {
		t.Error("a leftover probe file was not removed at start")
	}
	h := env.srv.Routes()
	now := time.Now()
	env.srv.SetNow(func() time.Time { return now })
	var calls atomic.Int32
	release := make(chan struct{})
	env.srv.SetReadyProbeForTest(50*time.Millisecond, func() {
		calls.Add(1)
		<-release
	})
	if rec := opsGet(h, "/readyz", "", ""); rec.Code != 503 {
		t.Fatalf("hung probe: %d, want 503", rec.Code)
	}
	for i := 0; i < 3; i++ {
		now = now.Add(11 * time.Second)
		if rec := opsGet(h, "/readyz", "", ""); rec.Code != 503 || !strings.Contains(rec.Body.String(), "state_dir_not_writable") {
			t.Fatalf("probe still in flight: %d %s", rec.Code, rec.Body)
		}
	}
	if c := calls.Load(); c != 1 {
		t.Errorf("%d probes started while the first was in flight, want 1", c)
	}
	close(release)
	// The probe goroutine returns; the next probe works again.
	deadline := time.Now().Add(5 * time.Second)
	for {
		now = now.Add(11 * time.Second)
		env.srv.SetReadyProbeForTest(2*time.Second, nil)
		if rec := opsGet(h, "/readyz", "", ""); rec.Code == 200 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("readyz never recovered after the hung probe returned")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A pause whose state write failed is still in force after a restart: the
// audit log says so. A resume that was saved is not undone.
func TestPauseSurvivesARestartWhenTheStateWriteFailed(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	a := setupServerInDir(t, dir, nil)
	h := a.srv.Routes()
	reg := registerSoftPasskey(t, a, h, "cred-pause-rest-")
	c := &pauseCtl{t, h, signinSoftPasskey(t, a, h, reg), reg}
	state := a.srv.StateFile()
	// The enrolled agents live in the state file: the test puts it back
	// (without the pause) after the failed write.
	savedState, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(state); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	code, out := c.pause("disk trouble")
	if code != 200 || out["persisted"] != false {
		t.Fatalf("pause = %d %v, want 200 persisted false", code, out)
	}
	a.srv.Stop()
	if err := os.RemoveAll(state); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(state, savedState, 0600); err != nil {
		t.Fatal(err)
	}

	b := setupServerInDir(t, dir, nil)
	defer b.srv.Stop()
	if code, out := createRequest(t, b, b.srv.Routes(), nil); code != 409 || out["error"] != "paused" {
		t.Fatalf("a request after the restart = %d %v, want 409 paused", code, out)
	}
	// The pause is now in the state file too: a third start is paused as well.
	b.srv.Stop()
	cc := setupServerInDir(t, dir, nil)
	defer cc.srv.Stop()
	if code, out := createRequest(t, cc, cc.srv.Routes(), nil); code != 409 || out["error"] != "paused" {
		t.Fatalf("a request after the second restart = %d %v, want 409 paused", code, out)
	}
	// Resume (saved), restart: not paused again.
	h2 := cc.srv.Routes()
	c2 := &pauseCtl{t, h2, signinSoftPasskey(t, cc, h2, reg), reg}
	if code, out := c2.resume(); code != 200 {
		t.Fatalf("resume = %d %v", code, out)
	}
	cc.srv.Stop()
	d := setupServerInDir(t, dir, nil)
	defer d.srv.Stop()
	if code, out := createRequest(t, d, d.srv.Routes(), nil); code != 201 {
		t.Fatalf("a request after a saved resume = %d %v, want 201", code, out)
	}
}

// H-1: a state write that fails after the certificate was made stops the
// process while s.mu is held. The approver gets no answer and the agent
// cannot fetch the certificate.
func TestApproveStateWriteFailureStopsBeforeTheCertificateIsVisible(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := setupServerInDir(t, dir, nil)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-h1-approve-")
	code, out := createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	grantBytes, _ := getGrant(t, env, h, id)
	assertion, err := json.Marshal(buildAssertion(t, reg, "cred-h1-approve-", grantBytes))
	if err != nil {
		t.Fatal(err)
	}

	var exitCode atomic.Int32
	dead := make(chan struct{})
	t.Cleanup(func() { close(dead) }) // runs before the server's Stop, which may wait for a worker that needs s.mu
	env.srv.SetExitFuncForTest(func(c int) {
		exitCode.Store(int32(c))
		<-dead // the process is dying: s.mu stays held until the test ends
		runtime.Goexit()
	})
	// The first state write of the approval (the decision) works; then the
	// state file path becomes a directory, so the write that stores the
	// certificate fails.
	state := env.srv.StateFile()
	var writes atomic.Int32
	env.srv.SetStateWriteObserverForTest(func() {
		if writes.Add(1) == 1 {
			os.Remove(state)
			os.Mkdir(state, 0700)
		}
	})
	req := httptest.NewRequest("POST", "/api/requests/"+id+"/approve", strings.NewReader(string(assertion)))
	w := &countingWriter{h: http.Header{}}
	go h.ServeHTTP(w, req)
	for i := 0; i < 500 && exitCode.Load() == 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if exitCode.Load() != 1 {
		t.Fatalf("the failed write did not stop the process (exit %d)", exitCode.Load())
	}
	if w.writes.Load() != 0 {
		t.Error("the approver was answered although the approval was not stored")
	}
	// The agent's poll cannot get the certificate: it waits on s.mu, which
	// the stopped process still holds (a real process is gone).
	poll := httptest.NewRequest("GET", "/api/requests/"+id, nil)
	poll.Header.Set("Authorization", "Bearer "+env.token)
	rec := httptest.NewRecorder()
	got := make(chan struct{})
	go func() {
		defer close(got)
		h.ServeHTTP(rec, poll)
	}()
	select {
	case <-got:
		t.Errorf("the agent could poll after the failed write: %s", rec.Body)
	case <-time.After(500 * time.Millisecond):
	}
}
