package mcp

// The tool aja_join_pool (0.3.21): an agent joins an agent pool with a fleet
// key FILE. The tool's only secret-bearing input is the path of the file; the
// key is read by the same code as `aja join --fleet-key` (client.PoolJoin) and
// never passes through a tool argument or a tool result. The result names the
// agent, the pool, the labels and the token file, never the token.

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/ajahq/aja/internal/client"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// PoolJoiner configures aja_join_pool.
type PoolJoiner struct {
	// Tokenless is set when the server started without an agent token: it
	// then offers only aja_join_pool and aja_help until a join succeeds.
	Tokenless bool
	// Server is the aja URL the MCP server was started for. It is pinned: the
	// join goes there only, and a key file for another origin is refused. A
	// key file never chooses the server. Required.
	Server string
	// Join joins the pool; tests substitute it. Nil means client.PoolJoin.
	Join func(ctx context.Context, o client.PoolJoinOptions) (*client.PoolJoinResult, error)
	// Adopt makes the server's clients use the new agent's server and token
	// for every later call. Called after a successful join.
	Adopt func(res *client.PoolJoinResult) error

	mu   sync.Mutex
	done bool
}

// CredentialSetter is a client whose server and token can change.
type CredentialSetter interface {
	SetCredentials(serverURL, token string) error
}

// AdoptTokenFile makes the clients use the server and the token of a join.
// The token is read back from the file the join wrote (first line), so it
// passes through no tool argument or result.
func AdoptTokenFile(res *client.PoolJoinResult, clients ...CredentialSetter) error {
	raw, err := os.ReadFile(res.TokenFile)
	if err != nil {
		return err
	}
	first, _, _ := strings.Cut(string(raw), "\n")
	tok := strings.TrimSpace(first)
	if tok == "" {
		return errors.New("the token file is empty")
	}
	for _, c := range clients {
		if err := c.SetCredentials(res.Server, tok); err != nil {
			return err
		}
	}
	return nil
}

var joinPoolSchema = map[string]any{
	"type": "object",
	"properties": map[string]any{
		"key_file": map[string]any{"type": "string", "description": "The path of the fleet key file (mode 0600). Give the path only, never the contents of the file."},
		"labels":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional. Labels the pool allows."},
	},
	"required": []string{"key_file"},
}

// register adds aja_join_pool. onJoined offers the other tools of a server
// that had no token.
func (pj *PoolJoiner) register(srv *mcpsdk.Server, offered *offeredTools, onJoined func()) {
	// One join per MCP session: after it succeeds the tool is withdrawn, so
	// nothing can re-point the session at another server or agent.
	onJoin := onJoined
	onJoined = func() {
		offered.remove("aja_join_pool")
		srv.RemoveTools("aja_join_pool")
		onJoin()
	}
	offered.add("aja_join_pool")
	addTool(srv, &mcpsdk.Tool{
		Name:        "aja_join_pool",
		Description: "Join an agent pool with a fleet key file. Give the PATH of the file, never its contents. aja checks the file (mode 0600), makes this agent's own key and token, stores the token in a file and returns the agent name, the pool, the labels and the token file path. It never returns the token or the key. After it succeeds this server uses the new token for later tool calls.",
		InputSchema: joinPoolSchema,
	}, func(args json.RawMessage) toolResult {
		return pj.call(args, onJoined)
	})
}

func (pj *PoolJoiner) call(rawArgs json.RawMessage, onJoined func()) toolResult {
	pj.mu.Lock()
	defer pj.mu.Unlock()
	if pj.done {
		return errResult("already_joined: this MCP session has joined a pool. Do not join again; ask a person if you need another identity")
	}
	if pj.Server == "" {
		return errResult("no_server: this MCP server was started without --server, so it cannot join")
	}
	var args struct {
		KeyFile string   `json:"key_file"`
		Labels  []string `json:"labels"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil || strings.TrimSpace(args.KeyFile) == "" {
		return errResult("bad_arguments: give key_file, the path of the fleet key file")
	}
	// The argument must be a path. Something long or with a line break or a
	// brace is key contents: refuse it without echoing it.
	if len(args.KeyFile) > 4096 || strings.ContainsAny(args.KeyFile, "\n\r{}\"") {
		return errResult("bad_arguments: key_file must be the path of the file, never its contents")
	}
	join := pj.Join
	if join == nil {
		join = func(ctx context.Context, o client.PoolJoinOptions) (*client.PoolJoinResult, error) {
			return client.PoolJoin(ctx, nil, o)
		}
	}
	host, _ := os.Hostname()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := join(ctx, client.PoolJoinOptions{KeyFile: args.KeyFile, Server: pj.Server, Description: "pool agent on " + host + " (MCP)", Labels: args.Labels})
	if err != nil {
		// A refusal before anything is sent (wrong mode, not a key file)
		// has no server code: its plain words are safe and say what to do.
		if client.CodeOf(err) == "" {
			var se *client.JoinStoreError
			if errors.As(err, &se) {
				pj.done = true
				reason := "the disk refused it"
				var pe *fs.PathError
				if errors.As(se.Err, &pe) {
					reason = pe.Err.Error()
				}
				return errResult("joined_not_saved: the agent joined as " + se.Name + " but its credential could not be saved (" + reason + "). Do not join again. Ask a person to remove the agent and fix the disk")
			}
			var pe *fs.PathError
			if errors.As(err, &pe) {
				// Say what failed, not the path again.
				return errResult("the fleet key file could not be read: " + pe.Err.Error())
			}
			return errResult(client.SanitizeText(err.Error()))
		}
		return errorResult(err)
	}
	if pj.Adopt != nil {
		if err := pj.Adopt(res); err != nil {
			pj.done = true
			return errResult("joined as " + res.Name + " but this server could not use the new token: restart it with AJA_TOKEN_FILE=" + res.TokenFile)
		}
	}
	pj.done = true
	if onJoined != nil {
		onJoined()
	}
	var b strings.Builder
	b.WriteString("joined pool " + res.Pool + "\n")
	b.WriteString("agent: " + res.Name + "\n")
	b.WriteString("pool: " + res.Pool + "\n")
	b.WriteString("labels: " + strings.Join(res.Labels, ", ") + "\n")
	b.WriteString("token file: " + res.TokenFile + "\n")
	if pj.Adopt != nil {
		b.WriteString("next: this MCP server now uses that token. For other programs set AJA_TOKEN_FILE=" + res.TokenFile + ".\n")
	} else {
		b.WriteString("next: set AJA_TOKEN_FILE=" + res.TokenFile + " and restart the MCP server (aja mcp).\n")
	}
	b.WriteString("Do not use the fleet key file again, and do not copy it.")
	return okResult(b.String())
}

// helpText is what aja_help says; it is read-only and holds no secret.
const helpText = `aja gives agents short-lived access, approved by a person.
This MCP server has no agent token yet. To get one, join an agent pool: call aja_join_pool with key_file set to the PATH of the fleet key file your administrator gave you (mode 0600). Never paste the contents of the file.
After the join, the other aja tools appear and use the new token.`

func addHelpTool(srv *mcpsdk.Server) {
	addTool(srv, &mcpsdk.Tool{
		Name:        "aja_help",
		Description: "Explain how this server gets an agent token (read-only).",
		InputSchema: map[string]any{"type": "object"},
	}, func(json.RawMessage) toolResult { return okResult(helpText) })
}
