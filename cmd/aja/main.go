// Command aja is the single aja binary: the `server`, `request` and `mcp`
// subcommands.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/ajahq/aja/internal/awsclient"
	"github.com/ajahq/aja/internal/client"
	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/k8sclient"
	"github.com/ajahq/aja/internal/mcp"
	"github.com/ajahq/aja/internal/server"
)

// version is the version of the product. A release build overrides it with
// -ldflags "-X main.version=1.2.3"; a binary built without it says "dev".
var version = "dev"

// console is where the CLI writes text meant for the person at the terminal:
// the final error, approval links and the one-time setup link. It is not the
// server log. The setup link holds a secret token, so it must never reach
// the structured logger.
var console io.Writer = os.Stderr

// stdout is where a command writes its result, so a caller can capture it.
var stdout io.Writer = os.Stdout

func main() {
	client.Version = version
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(console, "aja:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) < 1 {
		return errUsage
	}
	if done, err := helpFor(args); done {
		return err
	}
	switch args[0] {
	case "version", "--version":
		fmt.Println(buildVersionLine())
		return nil
	case "server":
		return runServer(args[1:])
	case "request":
		return runRequest(args[1:])
	case "k8s":
		return runK8s(args[1:])
	case "aws":
		return runAWS(args[1:])
	case "mcp":
		return runMCP(args[1:])
	case "rules":
		return runRules(args[1:])
	case "cancel":
		return runCancel(args[1:])
	case "enroll":
		return runEnroll(args[1:])
	case "join":
		return runJoin(args[1:])
	case "policy":
		return runPolicy(args[1:])
	case "operator-values":
		return runOperatorValues(args[1:])
	case "keys":
		return runKeys(args[1:])
	case "state":
		return runState(args[1:])
	case "copy-secrets":
		return runCopySecrets(args[1:])
	default:
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

// ---------------------------------------------------------------------------
// server

func runServer(args []string) error {
	// SIGTERM and SIGINT stop the server the orderly way: stop accepting,
	// let the requests in flight finish, stop the background loops.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	return runServerContext(ctx, args)
}

// runServerContext runs the server until it fails or ctx is done. A stop by
// ctx is not an error: the function returns nil.
func runServerContext(ctx context.Context, args []string) error {
	// The server says which version it is when it starts, before it reads
	// the configuration, so the line exists even when the configuration is
	// wrong. It uses the default JSON format: the configured format is not
	// known yet.
	server.BuildVersion = version
	server.NewLogger(os.Stderr, "json").Info("starting", "version", buildVersionLine())

	var configPath string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--config":
			if i+1 >= len(args) {
				return errors.New("--config requires a value")
			}
			configPath = args[i+1]
			i++
		default:
			return fmt.Errorf("unknown flag %q", args[i])
		}
	}
	if configPath == "" {
		return errors.New("server requires --config FILE")
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	logger := server.NewLogger(os.Stderr, cfg.LogFormat)
	slog.SetDefault(logger)
	logger.Info("configuration loaded", "config", configPath)
	s, err := server.NewWithLoggerContext(ctx, cfg, logger)
	if err != nil {
		if errors.Is(err, server.ErrStoppedWaitingForLock) {
			// A stop request while another instance holds the state lock:
			// nothing was started, so this is a clean exit.
			logger.Info("stopped while waiting for the state lock")
			return nil
		}
		return err
	}

	// Registration token printed once to stderr at startup, only while no
	// passkeys are registered.
	if !s.HasPasskeys() {
		fmt.Fprintln(console, s.SetupURL())
	}

	// Start the periodic K8s cleanup (also runs the startup cleanup).
	s.StartK8sCleanup()
	// Warn about personal ntfy channels that are saved but not used.
	s.LogNTFYStartup()
	// Start the standing-approval sweeper.
	s.StartStandingSweeper()
	defer s.Stop()

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	logger.Info("listening", "addr", ln.Addr().String())
	err = s.ServeContext(ctx, ln)
	// Stop waits for the background loops, so nothing writes state after
	// the "stopped" line.
	s.Stop()
	logger.Info("stopped", "err", err)
	return err
}

// ---------------------------------------------------------------------------
// request

func runRequest(args []string) error {
	var (
		serverURL, host, login, ttl, command, reason string
	)
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--server":
			serverURL = value(args, &i)
		case "--host":
			host = value(args, &i)
		case "--login":
			login = value(args, &i)
		case "--ttl":
			ttl = value(args, &i)
		case "--command":
			command = value(args, &i)
		case "--reason":
			reason = value(args, &i)
		default:
			return fmt.Errorf("unknown flag %q", args[i])
		}
	}
	serverURL, err := orTokenFileServer(serverURL)
	if err != nil {
		return err
	}
	if serverURL == "" || host == "" || login == "" || ttl == "" || reason == "" {
		return errors.New("request requires --server, --host, --login, --ttl and --reason")
	}
	ttlSeconds, err := parseDuration(ttl)
	if err != nil {
		return fmt.Errorf("--ttl: %w", err)
	}

	token, err := client.TokenFromEnv()
	if err != nil {
		return err
	}

	cli, err := client.New(serverURL, token)
	if err != nil {
		return err
	}

	// Generate the Ed25519 key in a temp dir under ~/.aja-poc/requests/,
	// before the request is sent.
	requestsDir, err := k8sclient.RequestsRoot()
	if err != nil {
		return err
	}
	tmpDir, err := os.MkdirTemp(requestsDir, ".pending-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	pubLine, err := client.NewKeyPair(tmpDir)
	if err != nil {
		return err
	}

	// A client command: it owns the process, so the root context is right.
	ctx := context.Background()
	created, err := cli.CreateRequest(ctx, host, login, pubLine, ttlSeconds, command, reason)
	if err != nil {
		return err
	}

	// Rename the temp dir to the server-returned id.
	finalDir, err := client.RequestDir(requestsDir, created.ID)
	if err != nil {
		return err
	}
	if err := os.Rename(tmpDir, finalDir); err != nil {
		return err
	}

	fmt.Fprintln(stdout, created.ApproveURL)

	pollCtx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	st, err := client.WaitCancelling(pollCtx, created.ID, cli.Cancel, func(c context.Context) (*client.Status, error) {
		return cli.Poll(c, created.ID)
	})
	if err != nil {
		// Timeout, Ctrl-C or error: the command ends, so the key is of no
		// use. Ctrl-C has asked the server to cancel; after a timeout the
		// request lapses by itself.
		os.RemoveAll(finalDir)
		return err
	}
	if st.State != "approved" {
		os.RemoveAll(finalDir)
		return client.NotApproved(st.ID, st.State, st.Error, st.Message)
	}

	if err := client.WriteCertFiles(finalDir, st); err != nil {
		return err
	}

	sshCmd, err := client.SSHCommand(finalDir, st)
	if err != nil {
		return err
	}
	fmt.Println(sshCmd)
	return nil
}

// ---------------------------------------------------------------------------
// k8s

func runK8s(args []string) error {
	var (
		serverURL, cluster, namespace, ttl, reason string
		rules                                      []string
	)
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--server":
			serverURL = value(args, &i)
		case "--cluster":
			cluster = value(args, &i)
		case "--namespace":
			namespace = value(args, &i)
		case "--rule":
			rules = append(rules, value(args, &i))
		case "--ttl":
			ttl = value(args, &i)
		case "--reason":
			reason = value(args, &i)
		default:
			return fmt.Errorf("unknown flag %q", args[i])
		}
	}
	serverURL, err := orTokenFileServer(serverURL)
	if err != nil {
		return err
	}
	if serverURL == "" || cluster == "" || namespace == "" || len(rules) < 1 || ttl == "" || reason == "" {
		return errors.New("k8s requires --server, --cluster, --namespace, --rule, --ttl and --reason")
	}
	ttlSeconds, err := parseDuration(ttl)
	if err != nil {
		return fmt.Errorf("--ttl: %w", err)
	}

	token, err := client.TokenFromEnv()
	if err != nil {
		return err
	}

	parsedRules, err := k8sclient.ParseRules(rules)
	if err != nil {
		return err
	}

	cli, err := k8sclient.New(serverURL, token)
	if err != nil {
		return err
	}
	cancelClient, err := client.New(serverURL, token)
	if err != nil {
		return err
	}

	// A client command: it owns the process, so the root context is right.
	ctx := context.Background()
	root, err := k8sclient.RequestsRoot()
	if err != nil {
		return err
	}
	created, err := cli.CreateRequest(ctx, root, cluster, namespace, parsedRules, ttlSeconds, reason)
	if err != nil {
		return err
	}

	fmt.Fprintln(stdout, created.ApproveURL)

	pollCtx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	st, err := client.WaitCancelling(pollCtx, created.ID, cancelClient.Cancel, func(c context.Context) (*k8sclient.Status, error) {
		return cli.Poll(c, created.ID)
	})
	if err != nil {
		// Timeout, Ctrl-C or error: the command ends, so the key is of no
		// use. Ctrl-C has asked the server to cancel; after a timeout the
		// request lapses by itself.
		k8sclient.RemoveRequestFiles(root, created.ID)
		return err
	}
	if st.State != "approved" {
		k8sclient.RemoveRequestFiles(root, created.ID)
		return client.NotApproved(st.ID, st.State, st.Error, st.Message)
	}

	path, err := k8sclient.WriteKubeconfig(root, created.ID, st)
	if err != nil {
		return err
	}
	fmt.Println("KUBECONFIG=" + path)
	return nil
}

// ---------------------------------------------------------------------------
// aws

// runAWS requests AWS access (or polls an existing request with --request),
// opens the sealed credentials with the agent's key and prints them on
// stdout: shell exports (--format env, the default) or the JSON of an AWS
// credential_process (--format process). The approval URL and progress go
// to stderr, so stdout holds only the credentials.
func runAWS(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "saml-keygen":
			return runSAMLKeygen(args[1:])
		case "saml-metadata":
			return runSAMLMetadata(args[1:])
		}
	}
	var (
		serverURL, account, role, ttl, reason, requestID, format string
		actions, resources, regions                              []string
	)
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--server":
			serverURL = value(args, &i)
		case "--account":
			account = value(args, &i)
		case "--role":
			role = value(args, &i)
		case "--action":
			actions = append(actions, value(args, &i))
		case "--resource":
			resources = append(resources, value(args, &i))
		case "--region":
			regions = append(regions, value(args, &i))
		case "--ttl":
			ttl = value(args, &i)
		case "--reason":
			reason = value(args, &i)
		case "--request":
			requestID = value(args, &i)
		case "--format":
			format = value(args, &i)
		default:
			return fmt.Errorf("unknown flag %q", args[i])
		}
	}
	if format == "" {
		format = "env"
	}
	if format != "env" && format != "process" {
		return fmt.Errorf("--format must be env or process, got %q", format)
	}
	serverURL, err := orTokenFileServer(serverURL)
	if err != nil {
		return err
	}
	if serverURL == "" {
		return errors.New("aws requires --server")
	}
	token, err := client.TokenFromEnv()
	if err != nil {
		return err
	}
	cli, err := awsclient.New(serverURL, token)
	if err != nil {
		return err
	}
	cancelClient, err := client.New(serverURL, token)
	if err != nil {
		return err
	}
	root, err := k8sclient.RequestsRoot()
	if err != nil {
		return err
	}
	// A client command: it owns the process, so the root context is right.
	ctx := context.Background()
	id := requestID
	if id == "" {
		if account == "" || role == "" || len(actions) < 1 || len(resources) < 1 || ttl == "" || reason == "" {
			return errors.New("aws requires --account, --role, --action, --resource, --ttl and --reason (or --request ID)")
		}
		ttlSeconds, err := parseDuration(ttl)
		if err != nil {
			return fmt.Errorf("--ttl: %w", err)
		}
		created, err := cli.CreateRequest(ctx, root, account, role, actions, resources, regions, ttlSeconds, reason)
		if err != nil {
			return err
		}
		id = created.ID
		fmt.Fprintln(console, created.ApproveURL)
	}
	pollCtx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	st, err := client.WaitCancelling(pollCtx, id, cancelClient.Cancel, func(c context.Context) (*awsclient.Status, error) {
		return cli.Poll(c, id)
	})
	if err != nil {
		// The key stays: `aja aws --request ID` resumes the wait, and the
		// poll that sees the request end removes the files. Ctrl-C has
		// asked the server to cancel the request, so a later --request
		// finds it cancelled.
		return err
	}
	if st.State != "approved" {
		return client.NotApproved(st.ID, st.State, st.Error, st.Message)
	}
	creds, err := awsclient.Open(root, id, st)
	if err != nil {
		return err
	}
	out, err := awsclient.Format(creds, format)
	if err != nil {
		return err
	}
	fmt.Print(out)
	return nil
}

// ---------------------------------------------------------------------------
// cancel

// runCancel cancels one of this agent's own pending requests
// (POST /api/agent/requests/{id}/cancel). Access that was already granted
// cannot be cancelled: the server says so and the command fails.
func runCancel(args []string) error {
	var serverURL, id string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--server":
			serverURL = value(args, &i)
		default:
			if strings.HasPrefix(args[i], "-") || id != "" {
				return fmt.Errorf("unknown flag %q", args[i])
			}
			id = args[i]
		}
	}
	serverURL, err := orTokenFileServer(serverURL)
	if err != nil {
		return err
	}
	if serverURL == "" || id == "" {
		return errors.New("cancel requires a request id (and --server unless the token file names it): aja cancel <id>")
	}
	token, err := client.TokenFromEnv()
	if err != nil {
		return err
	}
	cli, err := client.New(serverURL, token)
	if err != nil {
		return err
	}
	if _, err := cli.Cancel(context.Background(), id); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "Cancelled request "+id)
	return nil
}

// ---------------------------------------------------------------------------
// rules

// runRules shows the rules that cover this agent (GET /api/agent/rules):
// readable text, or the raw JSON with --json.
func runRules(args []string) error {
	var serverURL string
	asJSON := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--server":
			serverURL = value(args, &i)
		case "--json":
			asJSON = true
		default:
			return fmt.Errorf("unknown flag %q", args[i])
		}
	}
	serverURL, err := orTokenFileServer(serverURL)
	if err != nil {
		return err
	}
	if serverURL == "" {
		return errors.New("rules requires --server URL")
	}
	token, err := client.TokenFromEnv()
	if err != nil {
		return err
	}
	cli, err := client.New(serverURL, token)
	if err != nil {
		return err
	}
	rules, err := cli.AgentRules(context.Background())
	if err != nil {
		return err
	}
	if asJSON {
		out, err := json.MarshalIndent(rules, "", "  ")
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, string(out))
		return nil
	}
	fmt.Fprint(stdout, client.RulesText(rules))
	return nil
}

// ---------------------------------------------------------------------------
// mcp

func runMCP(args []string) error {
	var serverURL string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--server":
			serverURL = value(args, &i)
		default:
			return fmt.Errorf("unknown flag %q", args[i])
		}
	}
	serverURL, err := orTokenFileServer(serverURL)
	if err != nil {
		return err
	}
	// Without a token (neither AJA_TOKEN nor AJA_TOKEN_FILE) the server still
	// starts: it offers aja_join_pool, which gets one from a fleet key file.
	// With both set it does not start: the same rule as every other command.
	if err := client.CheckTokenEnv(); err != nil {
		return err
	}
	tokenless := os.Getenv("AJA_TOKEN") == "" && os.Getenv("AJA_TOKEN_FILE") == ""
	token := ""
	if tokenless && serverURL == "" {
		// The server is never taken from a fleet key file: a key file for
		// another server could re-point the session.
		return errors.New("mcp without a token requires --server URL (the server the pool agent joins; a fleet key file does not choose it)")
	}
	if !tokenless {
		if serverURL == "" {
			return errors.New("mcp requires --server URL")
		}
		var err error
		if token, err = client.TokenFromEnv(); err != nil {
			return err
		}
	}
	cli, err := client.New(serverURL, token)
	if err != nil {
		return err
	}
	k8sCli, err := k8sclient.New(serverURL, token)
	if err != nil {
		return err
	}
	awsCli, err := awsclient.New(serverURL, token)
	if err != nil {
		return err
	}
	var app *mcp.Approver
	if keyLine := os.Getenv("AJA_APPROVER_PUBKEY"); keyLine != "" && !tokenless {
		if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" {
			app, err = mcp.NewApprover(keyLine, sock, cli)
			if err != nil {
				return err
			}
		}
	}
	pj := &mcp.PoolJoiner{Tokenless: tokenless, Server: serverURL, Adopt: func(res *client.PoolJoinResult) error {
		return mcp.AdoptTokenFile(res, cli, k8sCli, awsCli)
	}}
	return mcp.ServeWithPool(cli, k8sCli, awsCli, app, pj)
}

// ---------------------------------------------------------------------------
// version

// buildVersionLine returns the version line of this binary: the version
// (the package variable) and, when the go command stamped the build with
// them, the commit and the time of the build.
func buildVersionLine() string {
	info, _ := debug.ReadBuildInfo()
	return versionLine(version, info)
}

// versionLine returns the line the version subcommand prints:
// "aja <version> (<vcs.revision short>, <vcs.time>)". The version comes from
// the package variable; the revision and the time come from the build
// information. A binary built without build information (or one built
// without the go command stamping it) prints "aja <version>".
func versionLine(ver string, info *debug.BuildInfo) string {
	line := "aja " + ver
	if info == nil {
		return line
	}
	var revision, when string
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			revision = s.Value
		case "vcs.time":
			when = s.Value
		}
	}
	switch {
	case revision != "" && when != "":
		return fmt.Sprintf("%s (%s, %s)", line, shortRevision(revision), when)
	case revision != "":
		return fmt.Sprintf("%s (%s)", line, shortRevision(revision))
	case when != "":
		return fmt.Sprintf("%s (%s)", line, when)
	}
	return line
}

// shortRevision shortens a commit hash to the seven characters git shows.
func shortRevision(revision string) string {
	const short = 7
	if len(revision) <= short {
		return revision
	}
	return revision[:short]
}

// ---------------------------------------------------------------------------
// shared helpers

func value(args []string, i *int) string {
	if *i+1 >= len(args) {
		panic(fmt.Sprintf("flag %s requires a value", args[*i]))
	}
	*i++
	return args[*i]
}

// parseDuration accepts values like "15m", "90s", "1h30m" and returns whole
// seconds.
func parseDuration(s string) (int, error) {
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, err
	}
	seconds := int(d.Seconds())
	if seconds <= 0 {
		return 0, errors.New("ttl must be positive")
	}
	return seconds, nil
}

// orTokenFileServer returns serverURL, or when it is empty the server that
// `aja join` left beside the AJA_TOKEN_FILE token (an error when AJA_TOKEN is
// set as well).
func orTokenFileServer(serverURL string) (string, error) {
	if serverURL != "" {
		return serverURL, nil
	}
	return client.ServerFromTokenFile()
}
