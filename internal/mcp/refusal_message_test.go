package mcp

import (
	"strings"
	"testing"

	"github.com/ajahq/aja/internal/client"
)

// TestErrorResult: the error result carries the server's code and message
// (the code alone without a message), strips terminal escapes from the
// message, and a pause says what to do even when it came without a message.
func TestErrorResult(t *testing.T) {
	for _, tc := range []struct {
		name  string
		err   *client.RequestError
		check func(got string) bool
	}{
		{"code and message", &client.RequestError{StatusCode: 403, Code: "reason_format", Message: "The reason must match ^[A-Z]+-[0-9]+: include the Jira ticket, e.g. OPS-123"},
			func(got string) bool {
				return strings.HasPrefix(got, "reason_format: ") && strings.Contains(got, "OPS-123")
			}},
		{"code alone without a message", &client.RequestError{StatusCode: 403, Code: "denied"},
			func(got string) bool { return got == "denied" }},
		{"escapes stripped", &client.RequestError{StatusCode: 403, Code: "reason_format", Message: "use \u001b[31mTICKET\u001b[0m"},
			func(got string) bool { return !strings.ContainsRune(got, 0x1b) && strings.Contains(got, "TICKET") }},
		{"paused", &client.RequestError{StatusCode: 409, Code: "paused", Message: client.PausedMessage},
			func(got string) bool { return got == "paused: "+client.PausedMessage }},
		{"paused without a message still says what to do", &client.RequestError{StatusCode: 409, Code: "paused"},
			func(got string) bool { return strings.Contains(got, "Do not retry") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := errorResult(tc.err)
			if got := r.Content[0]["text"]; !r.IsError || !tc.check(got) {
				t.Fatalf("result = %q", got)
			}
		})
	}
}
