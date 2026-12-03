package server

import (
	"github.com/ajahq/aja/internal/passkey"
	"testing"
)

func TestUniquePasskeyNameSuffixes(t *testing.T) {
	s := &Server{}
	s.passkeys = passkey.PasskeyFile{
		{Person: "carol", Name: "Passkey 2026-11-01"},
		{Person: "carol", Name: "Passkey 2026-11-01 (2)"},
		{Person: "dave", Name: "Passkey 2026-11-01 (3)"},
	}
	if got := s.uniquePasskeyNameLocked("carol", "Passkey 2026-11-01"); got != "Passkey 2026-11-01 (3)" {
		t.Fatalf("carol = %q", got)
	}
	if got := s.uniquePasskeyNameLocked("erin", "Passkey 2026-11-01"); got != "Passkey 2026-11-01" {
		t.Fatalf("erin = %q", got)
	}
	if got := s.uniquePasskeyNameLocked("CAROL", "Passkey 2026-11-02"); got != "Passkey 2026-11-02" {
		t.Fatalf("other date = %q", got)
	}
}
