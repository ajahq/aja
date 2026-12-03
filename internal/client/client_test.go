package client_test

import (
	"strings"
	"testing"

	"github.com/ajahq/aja/internal/client"
)

// TestSSHCommandUsesAddress: the printed ssh command must use the host part
// of the configured address (what actually resolves), not the host's
// configured name, and the port from the address.
func TestSSHCommandUsesAddress(t *testing.T) {
	status := func(address, principal string) *client.Status {
		addr := address
		princ := principal
		cert := "ssh-ed25519-cert-v01@openssh.com x"
		kh := []string{"[127.0.0.1]:2222 ssh-ed25519 x"}
		return &client.Status{
			ID:          "req_x",
			State:       "approved",
			Certificate: &cert,
			KnownHosts:  &kh,
			Address:     &addr,
			Principal:   &princ,
		}
	}

	t.Run("ipv4", func(t *testing.T) {
		cmd, err := client.SSHCommand("/tmp/key", status("127.0.0.1:2222", "gracie@poc"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(cmd, "-p 2222 gracie@127.0.0.1") {
			t.Fatalf("command = %q, want suffix %q", cmd, "-p 2222 gracie@127.0.0.1")
		}
	})

	t.Run("default port", func(t *testing.T) {
		cmd, err := client.SSHCommand("/tmp/key", status("web1.example:22", "deploy@web1.example"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(cmd, "-p 22 deploy@web1.example") {
			t.Fatalf("command = %q, want suffix %q", cmd, "-p 22 deploy@web1.example")
		}
	})

	t.Run("ipv6 bare host", func(t *testing.T) {
		cmd, err := client.SSHCommand("/tmp/key", status("[2001:db8::1]:2222", "gracie@poc"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(cmd, "-p 2222 gracie@2001:db8::1") {
			t.Fatalf("command = %q, want suffix %q", cmd, "-p 2222 gracie@2001:db8::1")
		}
	})
}
