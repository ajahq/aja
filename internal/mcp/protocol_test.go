// The protocol the agents see: the handshake's capabilities and the answers
// to the calls of the tools this server does not offer.

package mcp

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestInitializeCapabilities: the handshake advertises the capabilities of
// only tools: {"tools":{}} — no logging capability, and no tools/list_changed
// (the server never sends that notification when it started with a token).
func TestInitializeCapabilities(t *testing.T) {
	cs := newTestSession(t, &fakeMCPCli{}, &fakeK8sCli{}, fuzzApprover(t))
	init := cs.InitializeResult()
	if init == nil {
		t.Fatal("no initialize result")
	}
	b, err := json.Marshal(init.Capabilities)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"tools":{}}` {
		t.Fatalf("capabilities = %s, want {\"tools\":{}}", b)
	}
}

// TestK8sToolsWithoutK8sClient: without a K8s client the K8s tools are not
// listed, and a call to them answers with the tool result "internal_error"
// (isError: true): the error code only, never the reason.
func TestK8sToolsWithoutK8sClient(t *testing.T) {
	cs := newTestSession(t, &fakeMCPCli{}, nil, nil)
	for _, tool := range listTools(t, cs) {
		if tool.Name == "aja_k8s_request" || tool.Name == "aja_k8s_wait" {
			t.Fatalf("K8s tool %q listed without a K8s client", tool.Name)
		}
	}
	for _, name := range []string{"aja_k8s_request", "aja_k8s_wait"} {
		res, err := callTool(t, cs, name, map[string]any{})
		if err != nil {
			t.Fatalf("calling %q without a K8s client: %v", name, err)
		}
		if !res.IsError {
			t.Fatalf("calling %q without a K8s client: want an error result, got %v", name, res)
		}
		if got := callResultText(res); got != "internal_error" {
			t.Fatalf("calling %q without a K8s client: result text = %q, want internal_error", name, got)
		}
	}
}

// TestUnknownTool: a call to a tool that does not exist answers with the
// JSON-RPC error -32602 "unknown tool".
func TestUnknownTool(t *testing.T) {
	cs := newTestSession(t, &fakeMCPCli{}, &fakeK8sCli{}, fuzzApprover(t))
	_, err := callTool(t, cs, "no_such_tool", map[string]any{})
	if err == nil {
		t.Fatal("calling an unknown tool: want an error, got none")
	}
	var werr *jsonrpc.Error
	if !errors.As(err, &werr) {
		t.Fatalf("calling an unknown tool: error = %v, want a JSON-RPC error", err)
	}
	if werr.Code != jsonrpc.CodeInvalidParams {
		t.Fatalf("calling an unknown tool: code = %d, want %d", werr.Code, jsonrpc.CodeInvalidParams)
	}
	if werr.Message != "unknown tool" {
		t.Fatalf("calling an unknown tool: message = %q, want %q", werr.Message, "unknown tool")
	}
}

// callResultText returns the text of a tool result.
func callResultText(res *mcpsdk.CallToolResult) string {
	var b []byte
	for _, c := range res.Content {
		if tc, ok := c.(*mcpsdk.TextContent); ok {
			b = append(b, tc.Text...)
		}
	}
	return string(b)
}
