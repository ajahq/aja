package mcp_test

import (
	"context"
	"strings"
	"testing"

	"github.com/ajahq/aja/internal/client"
)

// cancelCli is a client that can also cancel.
type cancelCli struct {
	fakeWaitCli
	got string
	err error
}

func (c *cancelCli) Cancel(ctx context.Context, id string) (string, error) {
	c.got = id
	return "cancelled", c.err
}

// aja_cancel_request cancels the request and says so; the server's refusal
// comes back with its code and words.
func TestMCPCancelRequest(t *testing.T) {
	cli := &cancelCli{}
	s := newMCPSession(t, cli, nil)
	text := s.callToolText("aja_cancel_request", map[string]any{"id": "req_7"})
	if cli.got != "req_7" || !strings.Contains(text, "cancelled") {
		t.Errorf("got %q, text %q", cli.got, text)
	}

	cli.err = &client.RequestError{StatusCode: 409, Code: "not_pending", Message: "Access already granted ends at its valid_before."}
	res := s.callTool("aja_cancel_request", map[string]any{"id": "req_7"})
	text = resultText(t, res)
	if res["isError"] != true || !strings.Contains(text, "not_pending") || !strings.Contains(text, "valid_before") {
		t.Errorf("refusal: %v / %q", res, text)
	}

	if text := s.callToolText("aja_cancel_request", map[string]any{}); text != "bad_arguments" {
		t.Errorf("no id: %q", text)
	}
}

// A client without Cancel does not get the tool.
func TestMCPCancelNotOfferedWithoutSupport(t *testing.T) {
	if newMCPSession(t, &fakeWaitCli{}, nil).offers("aja_cancel_request") {
		t.Error("offered without support")
	}
}
