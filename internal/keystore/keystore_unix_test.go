//go:build unix

package keystore

import (
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A FIFO as the CA key path is refused, and the open does not wait for a writer.
func TestReadCAKeyRefusesAFifo(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ca")
	if err := syscall.Mkfifo(p, 0600); err != nil {
		t.Skip("no fifo here:", err)
	}
	done := make(chan error, 1)
	go func() { _, err := ReadCAKey("ssh_ca_key", p); done <- err }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("fifo: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadCAKey blocked on a fifo")
	}
}
