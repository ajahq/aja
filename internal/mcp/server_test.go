// The test helper the tests in this package share: it starts aja's MCP
// server and connects an MCP client to it over the SDK's in-memory
// transport (mcp.NewInMemoryTransports), so the tests drive the server the
// way an agent does.

package mcp

import (
	"context"
	"testing"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// newTestSession starts the MCP server with the given tools and connects an
// MCP client to it over the SDK's in-memory transport.
func newTestSession(t *testing.T, cli Client, k8s K8sClient, app *Approver) *mcpsdk.ClientSession {
	t.Helper()
	return ConnectTestServer(t, NewServerWithPool(cli, k8s, nil, app, nil))
}

// ConnectTestServer connects an MCP client to srv over the in-memory transport.
func ConnectTestServer(t *testing.T, srv *mcpsdk.Server) *mcpsdk.ClientSession {
	t.Helper()
	ctx := context.Background()
	serverTransport, clientTransport := mcpsdk.NewInMemoryTransports()
	ss, err := srv.Connect(ctx, serverTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	c := mcpsdk.NewClient(&mcpsdk.Implementation{Name: "aja-poc-test", Version: "0.0.1"}, nil)
	cs, err := c.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

// listTools returns the tools the server offers.
func listTools(t *testing.T, cs *mcpsdk.ClientSession) []*mcpsdk.Tool {
	t.Helper()
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return res.Tools
}

// callTool calls a tool and returns the result and the protocol error (one
// of them is always set).
func callTool(t *testing.T, cs *mcpsdk.ClientSession, name string, args map[string]any) (*mcpsdk.CallToolResult, error) {
	t.Helper()
	return cs.CallTool(context.Background(), &mcpsdk.CallToolParams{Name: name, Arguments: args})
}
