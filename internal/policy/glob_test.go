package policy

import (
	"testing"
)

func TestMatchCommand(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		s       string
		want    bool
	}{
		// Exact match.
		{"exact", "sudo systemctl restart nginx", "sudo systemctl restart nginx", true},
		{"exact no match", "sudo systemctl restart nginx", "sudo systemctl restart apache", false},

		// * matches one or more from [A-Za-z0-9._@:/=+,-].
		{"star at end", "sudo systemctl restart *", "sudo systemctl restart nginx", true},
		{"star at end multi", "sudo systemctl restart *", "sudo systemctl restart nginx-extra.v2", true},
		{"star in middle", "*restart*", "foo.restart.x", true},
		{"star matches dot", "file*.txt", "file.backup.txt", true},
		{"star matches colon", "path:to:*", "path:to:file", true},

		// * must NOT match across space.
		{"no space match", "sudo *", "sudo systemctl restart", false},
		{"no space in middle", "a * b", "a x y b", false},
		{"space literal", "a b", "a b", true},
		{"space literal no match", "a b", "a  b", false},

		// * must NOT match across shell metacharacters.
		{"no semicolon", "cmd *", "cmd foo; rm -rf /", false},
		{"no pipe", "cmd *", "cmd foo | bar", false},
		{"no ampersand", "cmd *", "cmd foo & bar", false},
		{"no dollar", "cmd *", "cmd $foo", false},
		{"no backtick", "cmd *", "cmd `foo`", false},
		{"no quote", "cmd *", "cmd \"foo\"", false},
		{"no newline", "cmd *", "cmd foo\nbar", false},

		// * must NOT match empty (one or more).
		{"star needs at least one", "cmd*", "cmd", false},

		// Case-sensitive.
		{"case sensitive", "CMD *", "cmd foo", false},

		// Empty pattern.
		{"empty pattern", "", "", true},
		{"empty pattern no match", "", "a", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := MatchCommand(tt.pattern, tt.s)
			if got != tt.want {
				t.Errorf("MatchCommand(%q, %q) = %v, want %v", tt.pattern, tt.s, got, tt.want)
			}
		})
	}
}

func TestMatchName(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		s       string
		want    bool
	}{
		// Exact match.
		{"exact", "my-pod", "my-pod", true},
		{"exact no match", "my-pod", "my-pod-2", false},

		// * matches zero or more from [a-z0-9.-].
		{"star at end", "my-*", "my-pod", true},
		{"star zero", "my-*", "my-", true},
		{"star in middle", "my-*-x", "my-pod-x", true},
		{"star matches dot", "file.*", "file.txt", true},
		{"star matches dash", "a*-b", "a-b", true},
		{"star matches digits", "pod-*", "pod-123", true},

		// * must NOT match uppercase.
		{"no uppercase", "my-*", "my-Pod", false},

		// * must NOT match space.
		{"no space", "my-*", "my pod", false},

		// Case-sensitive.
		{"case sensitive", "MY-*", "my-pod", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := MatchName(tt.pattern, tt.s)
			if got != tt.want {
				t.Errorf("MatchName(%q, %q) = %v, want %v", tt.pattern, tt.s, got, tt.want)
			}
		})
	}
}
