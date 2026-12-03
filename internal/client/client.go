// Package client holds the HTTP logic shared by the `request` and `mcp`
// subcommands: creating a request, polling its state and building the ssh
// command from the server's response.
package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

// Version is the version of the aja binary. The main package sets it at
// startup; a binary that did not says "dev". It goes to the server in the
// X-Aja-Client header.
var Version = "dev"

// ClientHeader is the header that tells the server which client version
// made the call. The server records it (cleaned) with the request, as
// evidence of what was running, never as proof of who it was.
const ClientHeader = "X-Aja-Client"

// ClientString is the value of the X-Aja-Client header:
// "aja/<version> (<goos>/<goarch>)".
func ClientString() string {
	return "aja/" + Version + " (" + runtime.GOOS + "/" + runtime.GOARCH + ")"
}

// Client talks to the server on behalf of one agent.
type Client struct {
	http  *http.Client
	base  string // public base URL, no trailing slash
	token string
	// credMu guards base and token: SetCredentials may change them while
	// the MCP server runs (after aja_join_pool).
	credMu sync.RWMutex
}

// ErrNoToken is returned by a call made before the client has a token.
var ErrNoToken = errors.New("no_token")

// creds returns the server URL and the token now in use.
func (c *Client) creds() (base, token string) {
	c.credMu.RLock()
	defer c.credMu.RUnlock()
	return c.base, c.token
}

// SetCredentials makes the client use this server URL and token from now on.
func (c *Client) SetCredentials(serverURL, token string) error {
	base, err := BaseURL(serverURL)
	if err != nil {
		return err
	}
	c.credMu.Lock()
	c.base, c.token = base, token
	c.credMu.Unlock()
	return nil
}

// New creates a Client for the given server URL (e.g. https://aja.example or
// 127.0.0.1:8740) and raw bearer token.
func New(serverURL, token string) (*Client, error) {
	base, err := BaseURL(serverURL)
	if err != nil {
		return nil, err
	}
	return &Client{
		http:  NewHTTPClient(10 * time.Second),
		base:  base,
		token: token,
	}, nil
}

// NewHTTPClient returns the http.Client every aja agent-side caller must use.
// It never follows a redirect: aja's API is a fixed JSON API, and Go's default
// would re-send the bearer token to a same-host (any port) or subdomain target
// named by a 3xx. A 3xx comes back as an error (see requestError).
func NewHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: noRedirect}
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// noRedirects returns hc itself when it already refuses redirects, else a
// copy of it that does (a caller-supplied client must not leak either).
func noRedirects(hc *http.Client) *http.Client {
	if hc.CheckRedirect != nil {
		return hc
	}
	c := *hc
	c.CheckRedirect = noRedirect
	return &c
}

// Base returns the public base URL the client talks to.
func (c *Client) Base() string { b, _ := c.creds(); return b }

// CreateResult is the server's response to POST /api/requests.
type CreateResult struct {
	ID         string `json:"id"`
	ApproveURL string `json:"approve_url"`
	State      string `json:"state"`
	// AllowRule is the name of the allow rule that pre-approved the request
	// (state "approved"); empty otherwise.
	AllowRule string `json:"allow_rule,omitempty"`
}

// Status is the server's response to GET /api/requests/{id}.
type Status struct {
	ID          string    `json:"id"`
	State       string    `json:"state"`
	Cluster     *string   `json:"cluster"`
	Certificate *string   `json:"certificate"`
	KnownHosts  *[]string `json:"known_hosts"`
	Address     *string   `json:"address"`
	Principal   *string   `json:"principal"`
	ValidBefore *string   `json:"valid_before"`
	Error       *string   `json:"error"`
	Message     *string   `json:"message"`
}

// RequestResult is the state plus (when approved) the ssh command built
// locally from the certificate and known_hosts the server returned.
type RequestResult struct {
	ID          string
	State       string
	SSHCmd      string
	Address     string
	Principal   string
	ValidBefore string
}

// AgentRequirement is one requirement of a request as returned by
// GET /api/agent/pending.
type AgentRequirement struct {
	Rule      string   `json:"rule"`
	Approvers []string `json:"approvers"`
	Approvals int      `json:"approvals"`
	Have      int      `json:"have"`
}

// PendingItem is one pending request this agent may decide, as returned by
// GET /api/agent/pending; GrantB64 is the exact stored grant bytes
// (base64). Charter, when set, is the id of the active charter that covers
// the request.
type PendingItem struct {
	ID                string             `json:"id"`
	Agent             string             `json:"agent"`
	Kind              string             `json:"kind"`
	CreatedAt         int64              `json:"created_at"`
	ApprovalExpiresAt int64              `json:"approval_expires_at"`
	Requirements      []AgentRequirement `json:"requirements"`
	GrantB64          string             `json:"grant_b64"`
	Charter           string             `json:"charter"`
}

// AgentPending calls GET /api/agent/pending and returns the decoded items.
func (c *Client) AgentPending(ctx context.Context) ([]PendingItem, error) {
	var out []PendingItem
	if err := c.do(ctx, "GET", "/api/agent/pending", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// RuleView is one rule that covers this agent, as GET /api/agent/rules
// returns it. Deny rules are never in the list.
type RuleView struct {
	Name          string   `json:"name"`
	Decision      string   `json:"decision"`
	Kind          string   `json:"kind"`
	SSH           *SSHView `json:"ssh,omitempty"`
	K8s           *K8sView `json:"k8s,omitempty"`
	AWS           *AWSView `json:"aws,omitempty"`
	MaxTTLSeconds int      `json:"max_ttl_seconds,omitempty"`
	MinTTLSeconds int      `json:"min_ttl_seconds,omitempty"`
	ReasonPattern string   `json:"reason_pattern,omitempty"`
	ReasonHint    string   `json:"reason_hint,omitempty"`
	Approvals     int      `json:"approvals,omitempty"`
	// AllowUsesPerHour is set on allow rules only.
	AllowUsesPerHour int `json:"allow_uses_per_hour,omitempty"`
}

// SSHView, K8sView and AWSView are the scope of a rule in the terms of its
// connector.
type SSHView struct {
	Hosts     []string `json:"hosts"`
	Logins    []string `json:"logins"`
	Commands  []string `json:"commands"`
	FullShell bool     `json:"full_shell"`
}

type K8sView struct {
	Cluster    string   `json:"cluster"`
	Namespaces []string `json:"namespaces"`
	Resources  []string `json:"resources"`
	Verbs      []string `json:"verbs"`
	Names      []string `json:"names"`
}

type AWSView struct {
	Account   string   `json:"account"`
	Role      string   `json:"role"`
	Actions   []string `json:"actions"`
	Resources []string `json:"resources"`
	Regions   []string `json:"regions"`
}

// Rules is the answer of GET /api/agent/rules.
type Rules struct {
	PolicyVersion int `json:"policy_version"`
	// CharterExpiresAt is set for a worker: when its team-lead permission ends.
	CharterExpiresAt int64      `json:"charter_expires_at,omitempty"`
	Rules            []RuleView `json:"rules"`
}

// AgentRules calls GET /api/agent/rules: the rules that cover this agent.
func (c *Client) AgentRules(ctx context.Context) (*Rules, error) {
	var out Rules
	if err := c.do(ctx, "GET", "/api/agent/rules", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RulesText renders the rules for a person or an agent to read.
func RulesText(r *Rules) string {
	if len(r.Rules) == 0 {
		return fmt.Sprintf("No rule covers you (policy version %d). Ask a person to add one.\n", r.PolicyVersion)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Rules that cover you (policy version %d):\n", r.PolicyVersion)
	if r.CharterExpiresAt > 0 {
		fmt.Fprintf(&b, "You are a worker: your access ends at %s and is also limited by your supervisor's rules.\n",
			time.Unix(r.CharterExpiresAt, 0).UTC().Format(time.RFC3339))
	}
	for _, v := range r.Rules {
		fmt.Fprintf(&b, "\n%s: %s, %s\n", v.Name, decisionText(v), v.Kind)
		switch {
		case v.SSH != nil:
			line(&b, "hosts", v.SSH.Hosts)
			line(&b, "logins", v.SSH.Logins)
			line(&b, "commands", v.SSH.Commands)
			if v.SSH.FullShell {
				line(&b, "shell", []string{"full shell allowed"})
			}
		case v.K8s != nil:
			line(&b, "cluster", []string{v.K8s.Cluster})
			line(&b, "namespaces", v.K8s.Namespaces)
			line(&b, "resources", v.K8s.Resources)
			line(&b, "verbs", v.K8s.Verbs)
			line(&b, "names", v.K8s.Names)
		case v.AWS != nil:
			line(&b, "account", []string{v.AWS.Account})
			line(&b, "role", []string{v.AWS.Role})
			line(&b, "actions", v.AWS.Actions)
			line(&b, "resources", v.AWS.Resources)
			line(&b, "regions", v.AWS.Regions)
		}
		if v.MaxTTLSeconds > 0 {
			ttl := "up to " + durationText(v.MaxTTLSeconds)
			if v.MinTTLSeconds > 0 {
				ttl = durationText(v.MinTTLSeconds) + " to " + durationText(v.MaxTTLSeconds)
			}
			line(&b, "duration", []string{ttl})
		}
		if v.ReasonPattern != "" {
			reason := v.ReasonPattern
			if v.ReasonHint != "" {
				reason += " (" + v.ReasonHint + ")"
			}
			line(&b, "reason must match", []string{reason})
		}
	}
	b.WriteString("\nWhen several approve rules cover the same target, the shortest maximum duration among them applies.\n")
	return b.String()
}

func decisionText(v RuleView) string {
	switch {
	case v.Decision == "allow":
		return fmt.Sprintf("allowed at once, no approval needed (%d uses an hour, then a person approves)", v.AllowUsesPerHour)
	case v.Approvals > 1:
		return fmt.Sprintf("a person approves (%d approvals)", v.Approvals)
	}
	return "a person approves"
}

func line(b *strings.Builder, label string, vals []string) {
	if len(vals) > 0 && vals[0] != "" {
		fmt.Fprintf(b, "  %s: %s\n", label, strings.Join(vals, ", "))
	}
}

func durationText(seconds int) string {
	if seconds%3600 == 0 {
		return fmt.Sprintf("%dh", seconds/3600)
	}
	if seconds%60 == 0 {
		return fmt.Sprintf("%dm", seconds/60)
	}
	return fmt.Sprintf("%ds", seconds)
}

// Grant fetches the raw grant bytes of a request (GET /api/requests/{id}/grant).
func (c *Client) Grant(ctx context.Context, id string) ([]byte, error) {
	raw, err := c.raw(ctx, "GET", "/api/requests/"+id+"/grant", nil)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

// AgentDecide calls POST /api/requests/{id}/agent-decision with the decision
// ("approve" or "deny") and the base64 of the SSH wire-format signature, and
// returns the resulting state.
func (c *Client) AgentDecide(ctx context.Context, id, decision string, sig []byte) (string, error) {
	body := map[string]any{
		"decision":  decision,
		"signature": base64.StdEncoding.EncodeToString(sig),
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	var out struct {
		State string `json:"state"`
	}
	if err := c.do(ctx, "POST", "/api/requests/"+id+"/agent-decision", raw, &out); err != nil {
		return "", err
	}
	return out.State, nil
}

// Cancel calls POST /api/agent/requests/{id}/cancel: the agent withdraws its
// own pending request. It returns the resulting state ("cancelled"). A
// request that is not pending (already granted, denied, cancelled) is a
// *RequestError with code not_pending; granted access cannot be cancelled.
func (c *Client) Cancel(ctx context.Context, id string) (string, error) {
	var out struct {
		State string `json:"state"`
	}
	if err := c.do(ctx, "POST", "/api/agent/requests/"+url.PathEscape(id)+"/cancel", nil, &out); err != nil {
		return "", err
	}
	return out.State, nil
}

// ErrInterrupted is returned by WaitCancelling when Ctrl-C (or SIGTERM) ended
// the wait.
var ErrInterrupted = errors.New("interrupted")

// WaitCancelling runs wait with a context that is also done on SIGINT or
// SIGTERM. When the signal ends the wait, it asks the server to cancel the
// request (best effort, a few seconds at most, errors ignored) and returns
// ErrInterrupted, so the command can exit non-zero.
func WaitCancelling[S any](parent context.Context, id string, cancel func(ctx context.Context, id string) (string, error), wait func(ctx context.Context) (*S, error)) (*S, error) {
	sigCtx, stop := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Give the signals back before the cancel call, so a second Ctrl-C ends
	// the command at once instead of waiting out the cancel timeout.
	cancelAfterStop := func(ctx context.Context, id string) (string, error) {
		stop()
		return cancel(ctx, id)
	}
	return waitCancelling(parent, sigCtx, id, cancelAfterStop, wait)
}

// waitCancelling is WaitCancelling with the interrupt as a context, so a
// test needs no real signal. A wait that returned before the interrupt keeps
// its own result.
func waitCancelling[S any](parent, sigCtx context.Context, id string, cancel func(ctx context.Context, id string) (string, error), wait func(ctx context.Context) (*S, error)) (*S, error) {
	st, err := wait(sigCtx)
	if err == nil || parent.Err() != nil || sigCtx.Err() == nil {
		return st, err
	}
	cctx, done := context.WithTimeout(context.WithoutCancel(parent), 5*time.Second)
	defer done()
	_, _ = cancel(cctx, id)
	return nil, ErrInterrupted
}

// CharterResult is the server's response to POST /api/charters.
type CharterResult struct {
	ID    string `json:"id"`
	State string `json:"state"`
}

// WorkerResult is the server's response to
// POST /api/charters/{id}/workers. Token is returned once
// and only its SHA-256 is stored server-side.
type WorkerResult struct {
	Agent     string `json:"agent"`
	Token     string `json:"token"`
	ExpiresAt int64  `json:"expires_at"`
}

// RequestCharter calls POST /api/charters and returns the created charter's
// id and state.
func (c *Client) RequestCharter(ctx context.Context, rules []string, maxWorkers, hours int, reason string) (*CharterResult, error) {
	body := map[string]any{
		"rules":       rules,
		"max_workers": maxWorkers,
		"hours":       hours,
		"reason":      reason,
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	var out CharterResult
	if err := c.do(ctx, "POST", "/api/charters", raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CreateCharterWorker calls POST /api/charters/{id}/workers and returns the
// worker's agent name, its one-time token and its expiry.
func (c *Client) CreateCharterWorker(ctx context.Context, charterID, name string) (*WorkerResult, error) {
	body := map[string]any{"name": name}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	var out WorkerResult
	if err := c.do(ctx, "POST", "/api/charters/"+charterID+"/workers", raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RevokeCharter calls POST /api/charters/{id}/revoke and returns the
// resulting state.
func (c *Client) RevokeCharter(ctx context.Context, charterID string) (string, error) {
	var out struct {
		State string `json:"state"`
	}
	if err := c.do(ctx, "POST", "/api/charters/"+charterID+"/revoke", nil, &out); err != nil {
		return "", err
	}
	return out.State, nil
}

// raw performs one authenticated call and returns the raw response bytes
// (no JSON decoding).
func (c *Client) raw(ctx context.Context, method, path string, reqBody []byte) ([]byte, error) {
	var body io.Reader
	if reqBody != nil {
		body = bytes.NewReader(reqBody)
	}
	base, token := c.creds()
	if token == "" {
		return nil, ErrNoToken
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set(ClientHeader, ClientString())
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, requestError(resp, respBody)
	}
	return respBody, nil
}

// CreateRequest posts a new request and returns the server's response.
func (c *Client) CreateRequest(ctx context.Context, host, login, publicKey string, ttlSeconds int, command, reason string) (*CreateResult, error) {
	body := map[string]any{
		"host":        host,
		"login":       login,
		"public_key":  publicKey,
		"ttl_seconds": ttlSeconds,
		"command":     command,
		"reason":      reason,
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	var out CreateResult
	if err := c.do(ctx, "POST", "/api/requests", raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Poll fetches the state of one request until it reaches a terminal state
// (see Terminal) or the context is done. The issuing state lasts from the
// approval until the server holds the credentials. A connection error is
// retried with backoff (see PollUntil).
func (c *Client) Poll(ctx context.Context, id string) (*Status, error) {
	return PollUntil(ctx, func() (*Status, error) {
		var st Status
		if err := c.do(ctx, "GET", "/api/requests/"+id, nil, &st); err != nil {
			return nil, err
		}
		return &st, nil
	}, func(st *Status) string { return st.State })
}

// Terminal reports whether a request in state ends there: the server will not
// move it again. It is an explicit list, so a state this client does not know
// (a newer server) is never taken for the end: the poll goes on and the local
// files stay. This is the one place that decides it.
func Terminal(state string) bool {
	switch state {
	case "approved", "denied", "expired", "failed", "cancelled":
		return true
	}
	return false
}

// EndedWithoutAccess reports whether state is terminal and gave the agent no
// access: the local key (and any files written for it) are no longer needed.
func EndedWithoutAccess(state string) bool {
	return Terminal(state) && state != "approved"
}

// WaitError is how a wait ends when the context is done before the request
// reached a terminal state. It unwraps to the context error. LastErr is set
// when the last try failed to reach the server (the server may be down, the
// request is not known to be pending); LastState is the last state the server
// reported ("" if none did).
type WaitError struct {
	Cause     error
	LastState string
	LastErr   error
}

func (e *WaitError) Error() string {
	if e.LastErr != nil {
		return fmt.Sprintf("%v (last connection error: %v)", e.Cause, e.LastErr)
	}
	return e.Cause.Error()
}

func (e *WaitError) Unwrap() error { return e.Cause }

// Unreachable reports whether the wait ended because the server could not be
// reached, as opposed to the request still being pending.
func (e *WaitError) Unreachable() bool { return e.LastErr != nil }

// The waits of PollUntil. They are variables so a test may shorten them.
var (
	// PollInterval is the wait between two polls.
	PollInterval = 2 * time.Second
	// PollBackoffStart is the wait after the first connection error. Each
	// next one doubles it, up to PollBackoffMax.
	PollBackoffStart = 2 * time.Second
	PollBackoffMax   = 30 * time.Second
)

// Transient reports whether err is a failure to reach the server (refused or
// reset connection, timeout, truncated answer) that a later try may survive.
// A certificate or protocol failure is not transient.
// An answer from the server, even an error status, is not transient.
func Transient(err error) bool {
	if err == nil {
		return false
	}
	var re *RequestError
	if errors.As(err, &re) {
		return false
	}
	// A certificate or protocol failure does not heal with time: fail fast.
	var (
		unknownCA x509.UnknownAuthorityError
		hostname  x509.HostnameError
		invalid   x509.CertificateInvalidError
		verify    *tls.CertificateVerificationError
		record    tls.RecordHeaderError
	)
	if errors.As(err, &unknownCA) || errors.As(err, &hostname) || errors.As(err, &invalid) ||
		errors.As(err, &verify) || errors.As(err, &record) {
		return false
	}
	// Retry only what a restarting or unreachable server explains: a failed
	// dial, a refused or reset connection, a timeout, a cut answer.
	var op *net.OpError
	var dns *net.DNSError
	var ne net.Error
	return errors.As(err, &op) || errors.As(err, &dns) ||
		(errors.As(err, &ne) && ne.Timeout()) ||
		errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

// PollUntil calls fetch every PollInterval until the state of its result is
// terminal (see Terminal). A transient connection error (see Transient) does
// not end the wait: fetch is tried again after a backoff, until ctx is done.
// Any other error ends the wait at once. When ctx ends first, the error is a
// *WaitError that says whether the server was unreachable and what the last
// reported state was.
func PollUntil[T any](ctx context.Context, fetch func() (T, error), state func(T) string) (T, error) {
	var zero T
	failures := 0
	lastState := ""
	// lastErr is the last failure to reach the server, until a try succeeds.
	// A try cut short by ctx itself says nothing about the server.
	var lastErr error
	for {
		v, err := fetch()
		wait := PollInterval
		if err != nil {
			cut := ctx.Err() != nil && errors.Is(err, ctx.Err())
			if !Transient(err) && !cut {
				return zero, err
			}
			if !cut {
				lastErr = err
			}
			if ctx.Err() != nil {
				return zero, &WaitError{Cause: ctx.Err(), LastState: lastState, LastErr: lastErr}
			}
			failures++
			wait = PollBackoffStart
			for i := 1; i < failures && wait < PollBackoffMax; i++ {
				wait *= 2
			}
			if wait > PollBackoffMax {
				wait = PollBackoffMax
			}
		} else {
			failures = 0
			lastErr = nil
			lastState = state(v)
			if Terminal(lastState) {
				return v, nil
			}
		}
		select {
		case <-ctx.Done():
			return zero, &WaitError{Cause: ctx.Err(), LastState: lastState, LastErr: lastErr}
		case <-time.After(wait):
		}
	}
}

// NewKeyPair generates an Ed25519 key in dir (the file id_ed25519, mode
// 0600) for `aja request` and the MCP request tool, and returns the authorized-key line of its public key.
func NewKeyPair(dir string) (string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", err
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, "id_ed25519"), pem.EncodeToMemory(block), 0600); err != nil {
		return "", err
	}
	return string(ssh.MarshalAuthorizedKey(sshPub)), nil
}

// WriteFileAtomic writes data to path through a temporary file in the same
// directory and a rename, so a reader or a second writer never sees a partial
// file. The file has mode perm.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-"+filepath.Base(path)+"-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Chmod(perm); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// SSHCommand builds the ssh command for an approved status, using dir for
// the local files (id_ed25519, id_ed25519-cert.pub, known_hosts).
func SSHCommand(dir string, st *Status) (string, error) {
	if st.State != "approved" {
		return "", NotApproved(st.ID, st.State, st.Error, st.Message)
	}
	if st.Certificate == nil || st.KnownHosts == nil || st.Address == nil || st.Principal == nil {
		return "", errors.New("server response is missing certificate data")
	}
	host, err := HostOf(*st.Address)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(
		"ssh -i %s/id_ed25519 -o CertificateFile=%s/id_ed25519-cert.pub -o UserKnownHostsFile=%s/known_hosts -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes -p %s %s@%s",
		dir, dir, dir, PortOf(*st.Address), loginOf(*st.Principal), host), nil
}

// WriteCertFiles writes dir/id_ed25519-cert.pub with the certificate exactly
// as received (it already ends in one "\n") and dir/known_hosts with the
// lines joined by "\n" plus a final "\n", both mode 0600. It returns an error
// if st.Certificate or st.KnownHosts is nil.
func WriteCertFiles(dir string, st *Status) error {
	if st.Certificate == nil || st.KnownHosts == nil {
		return errors.New("server response is missing certificate data")
	}
	if err := WriteFileAtomic(filepath.Join(dir, "id_ed25519-cert.pub"), []byte(*st.Certificate), 0600); err != nil {
		return err
	}
	if err := WriteFileAtomic(filepath.Join(dir, "known_hosts"), []byte(strings.Join(*st.KnownHosts, "\n")+"\n"), 0600); err != nil {
		return err
	}
	return nil
}

// PortOf extracts the port from a host:port address (default 22).
func PortOf(address string) string {
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return "22"
	}
	return port
}

// HostOf extracts the bare host part of a host:port address. For an IPv6
// address the brackets are not part of the host part and are not added back.
func HostOf(address string) (string, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return "", err
	}
	return host, nil
}

func loginOf(principal string) string {
	if i := strings.LastIndex(principal, "@"); i >= 0 {
		return principal[:i]
	}
	return principal
}

func (c *Client) do(ctx context.Context, method, path string, raw []byte, out any) error {
	base, token := c.creds()
	return Do(c.http, token, base, method, path, ctx, raw, out)
}

// BaseURL normalises a server URL (e.g. https://aja.example or
// 127.0.0.1:8740) to a base with no trailing slash, defaulting to http when
// no scheme is given.
func BaseURL(serverURL string) (string, error) {
	u, err := url.Parse(serverURL)
	if err != nil {
		return "", err
	}
	if u.Scheme == "" {
		return "http://" + serverURL, nil
	}
	return strings.TrimSuffix(u.String(), "/"), nil
}

// RequestError carries an HTTP error from the server; Code is the server's
// error code when the body was {"error":"<code>"}.
type RequestError struct {
	StatusCode int
	Code       string
	Message    string // the server's plain-words message (with the hint), when the body had one
	Body       string
}

func (e *RequestError) Error() string {
	if e.Code != "" && e.Message != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Message)
	}
	if e.Code != "" {
		// The same "code: message" form as above; the message is the
		// plain words of the HTTP status when the server sent none.
		return fmt.Sprintf("%s: %s (HTTP %d)", e.Code, strings.ToLower(http.StatusText(e.StatusCode)), e.StatusCode)
	}
	return fmt.Sprintf("HTTP %d: %s", e.StatusCode, strings.TrimSpace(e.Body))
}

// Do performs one authenticated HTTP call against a base URL with a bearer
// token, decoding the body into out (when non-nil) and returning a
// *RequestError for non-2xx responses. Shared by the SSH and K8s clients.
func Do(hc *http.Client, token, base, method, path string, ctx context.Context, raw []byte, out any) error {
	if token == "" {
		return ErrNoToken
	}
	var body io.Reader
	if raw != nil {
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set(ClientHeader, ClientString())
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return requestError(resp, respBody)
	}
	if out != nil {
		if err := json.Unmarshal(respBody, out); err != nil {
			return err
		}
		// A request id the broker sends back becomes a directory name on
		// this machine: refuse one that is not a plain id before any caller
		// sees it.
		if c, ok := out.(interface{ CheckID() error }); ok {
			return c.CheckID()
		}
	}
	return nil
}

// CheckRequestID refuses a request id that is not plain lowercase letters
// and digits after the "req_" prefix (the broker mints req_ plus base32). It
// is the one rule for an id that names a local directory: an id such as
// "../x" or "a/b" is an error and nothing is written for it.
func CheckRequestID(id string) error {
	if len(id) <= len("req_") || len(id) > 64 || !strings.HasPrefix(id, "req_") {
		return errBadRequestID
	}
	for _, r := range id[len("req_"):] {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') {
			return errBadRequestID
		}
	}
	return nil
}

// RequestDir returns <root>/<id>, the local directory of one request, after
// CheckRequestID. Every agent-side path made from a broker id goes through it.
func RequestDir(root, id string) (string, error) {
	if err := CheckRequestID(id); err != nil {
		return "", err
	}
	return filepath.Join(root, id), nil
}

var errBadRequestID = errors.New("bad_request_id: the broker sent a request id that is not a plain id")

// CheckID makes CreateResult checked by Do.
func (r *CreateResult) CheckID() error { return CheckRequestID(r.ID) }

// CheckID makes Status checked by Do.
func (s *Status) CheckID() error { return CheckRequestID(s.ID) }

// SanitizeText makes server-supplied text safe to print on a terminal or
// show to an agent: every control character (C0 including ESC, CR and TAB,
// DEL, C1) and every bidirectional override or isolate becomes a space, runs
// of spaces collapse to one, and the ends are trimmed.
func SanitizeText(s string) string {
	var b strings.Builder
	space := false
	for _, r := range s {
		bad := r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) ||
			(r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069)
		if bad || r == ' ' {
			space = true
			continue
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		b.WriteRune(r)
	}
	return b.String()
}

func requestError(resp *http.Response, body []byte) error {
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return &RequestError{StatusCode: resp.StatusCode, Code: "redirect_refused", Message: fmt.Sprintf("the server answered with a redirect (HTTP %d) and aja does not follow redirects: check the --server address", resp.StatusCode)}
	}
	var e struct {
		Error   string `json:"error"`
		Message string `json:"message"`
		Hint    string `json:"hint"`
	}
	if json.Unmarshal(body, &e) == nil && e.Error != "" {
		msg := SanitizeText(e.Message)
		// The server's message normally carries the hint already; add it
		// only when it does not.
		if h := SanitizeText(e.Hint); h != "" && !strings.Contains(msg, h) {
			if msg != "" {
				msg += ": "
			}
			msg += h
		}
		return &RequestError{StatusCode: resp.StatusCode, Code: SanitizeText(e.Error), Message: msg, Body: SanitizeText(string(body))}
	}
	return &RequestError{StatusCode: resp.StatusCode, Body: SanitizeText(string(body))}
}

// CodeOf extracts the server's error code from an error returned by this
// package's methods ("" if the error has no code).
func CodeOf(err error) string {
	var re *RequestError
	if errors.As(err, &re) {
		return re.Code
	}
	return ""
}

// CodePaused is the error code of a refusal because a person paused aja
// (HTTP 409). It is final until a person resumes aja: retrying cannot help.
// An answer of the server is never Transient, so no wait or call retries it;
// callers that loop of their own must stop on Paused.
const CodePaused = "paused"

// PausedMessage is what to tell the person when aja answers paused and sent
// no message of its own.
const PausedMessage = "aja is paused by a person. No new requests are accepted. Do not retry until a person resumes it."

// Paused reports whether err is the refusal of a paused aja.
func Paused(err error) bool {
	return CodeOf(err) == CodePaused
}

// MessageOf extracts the server's plain-words message from an error returned
// by this package's methods ("" if the error has none).
func MessageOf(err error) string {
	var re *RequestError
	if errors.As(err, &re) {
		return re.Message
	}
	return ""
}

// NotApproved is the error for a request that ended in a state other than
// approved. It names the state and, when the server gave them, the error
// code and the message, for example "request req_1 failed: k8s_error" or
// "request req_1 failed: agent_suspended: The agent was suspended.".
func NotApproved(id, state string, errCode, message *string) error {
	msg := "request " + id + " " + state
	if errCode != nil && *errCode != "" {
		msg += ": " + *errCode
	}
	if message != nil && *message != "" {
		msg += ": " + *message
	}
	return errors.New(msg)
}
