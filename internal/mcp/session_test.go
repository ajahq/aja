// The MCP session helper the tests share: it starts aja's MCP server and
// connects an MCP client to it over the SDK's in-memory transport
// (mcp.NewInMemoryTransports), so the tests drive the server the way an
// agent does.

package mcp_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/ajahq/aja/internal/mcp"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// mcpSession is an MCP client session connected to aja's MCP server.
type mcpSession struct {
	t  *testing.T
	cs *mcpsdk.ClientSession
}

// newMCPSession starts the MCP server (with the SSH tools, and the K8s tools
// when k8s is not nil) and connects an MCP client to it over the SDK's
// in-memory transport.
func newMCPSession(t *testing.T, cli mcp.Client, k8s mcp.K8sClient) *mcpSession {
	t.Helper()
	return sessionFor(t, mcp.NewServerWithPool(cli, k8s, nil, nil, nil))
}

// sessionFor connects an MCP client to srv.
func sessionFor(t *testing.T, srv *mcpsdk.Server) *mcpSession {
	t.Helper()
	return &mcpSession{t: t, cs: mcp.ConnectTestServer(t, srv)}
}

// offers reports whether the server offers the tool.
func (s *mcpSession) offers(name string) bool {
	s.t.Helper()
	for _, tool := range s.listTools() {
		if tool.Name == name {
			return true
		}
	}
	return false
}

// initialize returns the result of the handshake the client made when it
// connected.
func (s *mcpSession) initialize() *mcpsdk.InitializeResult {
	s.t.Helper()
	return s.cs.InitializeResult()
}

// listTools returns the tools the server offers.
func (s *mcpSession) listTools() []*mcpsdk.Tool {
	s.t.Helper()
	res, err := s.cs.ListTools(context.Background(), nil)
	if err != nil {
		s.t.Fatalf("tools/list: %v", err)
	}
	return res.Tools
}

// callTool calls a tool and returns its result as the JSON object the agent
// sees.
func (s *mcpSession) callTool(name string, args map[string]any) map[string]any {
	s.t.Helper()
	res, err := s.cs.CallTool(context.Background(), &mcpsdk.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		s.t.Fatalf("tools/call %s: %v", name, err)
	}
	b, err := json.Marshal(res)
	if err != nil {
		s.t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		s.t.Fatal(err)
	}
	return out
}

// callToolText calls a tool and returns the text of its result.
func (s *mcpSession) callToolText(name string, args map[string]any) string {
	s.t.Helper()
	return resultText(s.t, s.callTool(name, args))
}

// ping pings the server.
func (s *mcpSession) ping() {
	s.t.Helper()
	if err := s.cs.Ping(context.Background(), nil); err != nil {
		s.t.Fatalf("ping: %v", err)
	}
}
