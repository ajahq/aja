// Durable file helpers (0.4.0): the directory fsync after a rename, the
// single-instance lock on the state directory and the bounded write probe of
// /readyz.
package server

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// syncDirHook, when set (tests), is told every directory that was fsynced.
var syncDirHook atomic.Pointer[func(dir string)]

// syncDir fsyncs the directory dir, so a rename into it survives a crash or
// a power cut: without it the new name may be lost although the file data
// was synced.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if h := syncDirHook.Load(); h != nil {
		(*h)(dir)
	}
	return nil
}

// lockRetry is how long a second instance waits between tries for the state
// lock.
const lockRetry = 5 * time.Second

// stateLock is the lock a running instance holds on <state dir>/.lock. It is
// an fcntl (POSIX) write lock, which works on NFSv4 and on EFS and is
// released by the kernel when the process ends, or by the NFS server when
// the lease of a dead node expires. The file is kept for ever: its content
// (host, pid, start time) is for a human reading it, never for the lock.
type stateLock struct {
	f *os.File
	// fencePath is the file with the fencing token this instance wrote when it
	// took the lock. Before every write of the state the file is read again:
	// another token means another instance took the lock over (for example
	// after a lease loss on NFS) and this one must stop. The token is in a
	// file of its own, not in .lock: closing any descriptor of a file drops
	// the fcntl locks the process holds on it, so .lock is never opened again.
	fencePath string
	token     string
}

// ErrStoppedWaitingForLock is returned when the wait for the state lock was
// ended by a stop request (SIGTERM, SIGINT).
var ErrStoppedWaitingForLock = errors.New("stopped while waiting for the state lock")

// lockFileName is the name of the lock file in the state directory.
const lockFileName = ".lock"

// fenceFileName is the name of the file with the fencing token.
const fenceFileName = ".lock-token"

// tryLock takes the write lock without waiting. held is true when another
// process holds it.
func tryLock(f *os.File) (held bool, err error) {
	fl := syscall.Flock_t{Type: syscall.F_WRLCK, Whence: 0, Start: 0, Len: 0}
	for {
		err = syscall.FcntlFlock(f.Fd(), syscall.F_SETLK, &fl)
		if err == syscall.EINTR {
			continue
		}
		break
	}
	if err == nil {
		return false, nil
	}
	if err == syscall.EAGAIN || err == syscall.EACCES {
		return true, nil
	}
	return false, err
}

// acquireStateLock takes the single-instance lock on dir, creating it when
// needed. While another instance holds it, it logs who and retries every
// lockRetry (it does not exit, so a failed node heals when its lease ends).
// stop, when closed, ends the wait with an error.
func acquireStateLock(dir string, logf func(msg string, args ...any), stop <-chan struct{}, retry time.Duration) (*stateLock, error) {
	path := filepath.Join(dir, lockFileName)
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return nil, fmt.Errorf("state lock: %w", err)
	}
	for {
		held, err := tryLock(f)
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("state lock: %w", err)
		}
		if !held {
			break
		}
		// Read the file fresh each time: a long-open descriptor may show a
		// cached copy on NFS.
		info, _ := os.ReadFile(path)
		if len(info) > 512 {
			info = info[:512]
		}
		logf("another aja instance holds the state lock ("+lockInfoText(string(info))+"); waiting", "lock", path)
		select {
		case <-stop:
			f.Close()
			return nil, ErrStoppedWaitingForLock
		case <-time.After(retry):
		}
	}
	// The fencing token is random and fresh at each acquire. The write must
	// work: another token in the file would stop this instance at its first
	// state write.
	token := randomHex(16)
	host, _ := os.Hostname()
	// The text of .lock is for people who read it; a failure to write it
	// does not matter.
	text := fmt.Sprintf("host %s pid %d since %s\n", host, os.Getpid(), time.Now().UTC().Format(time.RFC3339))
	if err := f.Truncate(0); err == nil {
		_, _ = f.WriteAt([]byte(text), 0)
		_ = f.Sync()
	}
	fencePath := filepath.Join(dir, fenceFileName)
	if err := writeBytesAtomic(fencePath, []byte(token+"\n")); err != nil {
		f.Close()
		return nil, fmt.Errorf("state lock: %w", err)
	}
	return &stateLock{f: f, fencePath: fencePath, token: token}, nil
}

// check reads the token file again (a fresh open, so NFS revalidates it) and
// compares its token with ours. A different token, a missing token or a read
// error is an error: this instance may no longer write the state.
func (l *stateLock) check() error {
	if l == nil {
		return nil
	}
	raw, err := os.ReadFile(l.fencePath)
	if err != nil {
		return fmt.Errorf("cannot read the state lock token: %w", err)
	}
	if strings.TrimSpace(string(raw)) != l.token {
		return errors.New("another instance took over the state")
	}
	return nil
}

// lockInfoText turns the content of the lock file into the words of the log
// line; an empty or odd file reads as unknown.
func lockInfoText(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			s = s[:i]
			break
		}
	}
	if s == "" {
		return "host unknown pid unknown since unknown"
	}
	// Only printable ASCII: the file is not trusted to be ours.
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x20 && s[i] < 0x7f {
			out = append(out, s[i])
		}
	}
	return string(out)
}

// release drops the lock (it is also dropped when the process ends).
func (l *stateLock) release() {
	if l == nil || l.f == nil {
		return
	}
	l.f.Close() // closing any fd of the file drops the process's fcntl locks
	l.f = nil
}

// probeStateDir does a small write, rename and remove in dir, to prove the
// state directory is writable now. It returns an error when that fails or
// takes longer than limit (a hung NFS mount blocks in the kernel, so the
// work runs in a goroutine that is abandoned on timeout).
//
// Only one probe runs at a time: a probe still in flight (it is past its
// bound, so the directory is hung) makes the next one fail at once instead of
// pinning one more thread in a blocked system call.
func probeStateDir(dir string, limit time.Duration, hook func(), busy *atomic.Bool) error {
	if !busy.CompareAndSwap(false, true) {
		return errors.New("the previous probe has not returned")
	}
	res := make(chan error, 1)
	go func() {
		defer busy.Store(false)
		if hook != nil {
			hook()
		}
		f, err := os.CreateTemp(dir, ".aja-ready-*")
		if err != nil {
			res <- err
			return
		}
		a := f.Name()
		_, err = f.WriteString("x")
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(a)
			res <- err
			return
		}
		b := a + ".r"
		if err := os.Rename(a, b); err != nil {
			os.Remove(a)
			res <- err
			return
		}
		res <- os.Remove(b)
	}()
	select {
	case err := <-res:
		return err
	case <-time.After(limit):
		return fmt.Errorf("probe took longer than %s", limit)
	}
}

// removeStaleProbes removes the probe files that a probe left behind when it
// was abandoned or the process ended.
func removeStaleProbes(dir string) {
	for _, pat := range []string{".aja-ready-*"} {
		names, _ := filepath.Glob(filepath.Join(dir, pat))
		for _, n := range names {
			os.Remove(n)
		}
	}
}
