// The stdio entry point of the MCP server: `aja-poc mcp` runs the server
// over the process's standard streams.

package mcp_test

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/mcp"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestServeStdioSpeaksMCP: the stdio server answers an MCP client over the
// process's standard streams, and stops when the input ends.
func TestServeStdioSpeaksMCP(t *testing.T) {
	// Two pipes: the client writes what the server reads (the process's
	// standard input) and reads what the server writes (the process's
	// standard output). os.Pipe returns the read end first: the server
	// reads from serverIn (the read end) and the client writes to toServer
	// (the write end).
	serverIn, toServer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	// The server writes to serverOut (the write end) and the client reads
	// from fromServer (the read end).
	fromServer, serverOut, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldIn, oldOut := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = serverIn, serverOut
	t.Cleanup(func() {
		os.Stdin, os.Stdout = oldIn, oldOut
		serverIn.Close()
		serverOut.Close()
	})

	errCh := make(chan error, 1)
	go func() { errCh <- mcp.ServeWithPool(nil, nil, nil, nil, nil) }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// The client talks to the server over the pipes.
	transport := &mcpsdk.IOTransport{Reader: fromServer, Writer: toServer}
	c := mcpsdk.NewClient(&mcpsdk.Implementation{Name: "aja-poc-test", Version: "0.0.1"}, nil)
	cs, err := c.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })

	init := cs.InitializeResult()
	if init == nil || init.ProtocolVersion != "2025-06-18" {
		t.Fatalf("initialize result = %+v", init)
	}
	if init.ServerInfo == nil || init.ServerInfo.Name != "aja" || init.ServerInfo.Version != "0.0.1" {
		t.Fatalf("serverInfo = %+v", init.ServerInfo)
	}
	b, err := json.Marshal(init.Capabilities)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"tools":{}}` {
		t.Fatalf("capabilities = %s, want {\"tools\":{}}", b)
	}
	if _, err := cs.ListTools(ctx, nil); err != nil {
		t.Fatalf("tools/list: %v", err)
	}

	// The client's input ends: the server stops.
	toServer.Close()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("the stdio server: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the stdio server did not stop")
	}
}

// TestServeStdioEndsAtEOF: the stdio server returns when its input ends.
func TestServeStdioEndsAtEOF(t *testing.T) {
	// The server reads the MCP stream from the process's standard input.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdin
	os.Stdin = r
	t.Cleanup(func() {
		os.Stdin = old
		r.Close()
	})
	// The write end is closed, so the server's input ends at once.
	w.Close()

	if err := mcp.ServeWithPool(nil, nil, nil, nil, nil); err != nil {
		t.Fatalf("Serve: %v", err)
	}
}
