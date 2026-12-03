package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/ajahq/aja/internal/client"
)

// runJoin: `aja join --fleet-key FILE [--pool NAME] [--server URL] [--description D] [--label L ...] [--env] [--allow-server-mismatch]`.
// The key file names its pool and its server, so the file alone is enough:
// --pool and --server default to the file's values. An explicit --pool that
// differs from the file is refused; so is an explicit --server for another
// host, unless --allow-server-mismatch is given.
// It makes the agent's own key and token, joins the pool with the fleet key,
// and stores the credential under ~/.aja-poc/agents/<name>/ (mode 0700, files
// 0600). The token is printed only with --env, as an export line.
func runJoin(args []string) error {
	var pool, keyFile, serverURL, desc string
	var labels []string
	env, allowMismatch := false, false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--pool":
			pool = value(args, &i)
		case "--fleet-key":
			keyFile = value(args, &i)
		case "--server":
			serverURL = value(args, &i)
		case "--description":
			desc = value(args, &i)
		case "--label":
			labels = append(labels, value(args, &i))
		case "--env":
			env = true
		case "--allow-server-mismatch":
			allowMismatch = true
		default:
			return fmt.Errorf("unknown flag %q", args[i])
		}
	}
	if keyFile == "" {
		return errors.New("join requires --fleet-key FILE (the pool and the server come from the file)")
	}
	if desc == "" {
		host, _ := os.Hostname()
		desc = "pool agent on " + host
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// The key file names its pool; the flag guards against the wrong file.
	kf, _, err := client.ReadFleetKey(keyFile)
	if err != nil {
		return err
	}
	if pool == "" {
		pool = kf.Pool
	}
	if kf.Pool != pool {
		return fmt.Errorf("the fleet key file is for the pool %q, not %q", kf.Pool, pool)
	}
	res, err := client.PoolJoin(ctx, nil, client.PoolJoinOptions{KeyFile: keyFile, Server: serverURL, Description: desc, Labels: labels, AllowServerMismatch: allowMismatch})
	if err != nil {
		return err
	}
	if env {
		fmt.Fprintf(stdout, "export AJA_TOKEN_FILE=%q\n", res.TokenFile)
		return nil
	}
	// The result goes to stdout, so an agent can capture it; errors go to stderr.
	fmt.Fprintf(stdout, "joined pool %s as %s (%s)\n", res.Pool, res.Name, res.Inst)
	fmt.Fprintf(stdout, "agent: %s\n", res.Name)
	fmt.Fprintf(stdout, "pool: %s\n", res.Pool)
	if len(res.Labels) > 0 {
		fmt.Fprintf(stdout, "labels: %s\n", strings.Join(res.Labels, ", "))
	}
	fmt.Fprintf(stdout, "credential stored in %s\n", res.Dir)
	fmt.Fprintf(stdout, "token file: %s\n", res.TokenFile)
	fmt.Fprintf(stdout, "use it from now on: export AJA_TOKEN_FILE=%s\n", res.TokenFile)
	fmt.Fprintf(stdout, "MCP server: AJA_TOKEN_FILE=%s aja mcp\n", res.TokenFile)
	fmt.Fprintln(stdout, "do not use the fleet key file again, and do not copy it")
	return nil
}
