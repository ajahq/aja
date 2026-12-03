// Package awsclient is the client side of the AWS connector: it requests
// access, polls the request, opens the sealed session credentials with the
// agent's X25519 key and renders them as shell exports or as the JSON an AWS
// credential_process prints. The credentials are secrets: they are written
// only to files with mode 0600 or to stdout on the caller's explicit
// request, and never returned in an MCP result.
package awsclient

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ajahq/aja/internal/client"
	"github.com/ajahq/aja/internal/k8sclient"

	"golang.org/x/crypto/nacl/box"
)

// Status is the server's response to GET /api/requests/{id} for an AWS
// request.
type Status struct {
	ID                string  `json:"id"`
	State             string  `json:"state"`
	Account           *string `json:"account"`
	Role              *string `json:"role"`
	SealedCredentials *string `json:"sealed_credentials"`
	ValidBefore       *string `json:"valid_before"`
	Error             *string `json:"error"`
	Message           *string `json:"message"`
}

// Credentials are the opened session credentials.
type Credentials struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token"`
	Expiration      string `json:"expiration"`
}

// Client talks to the server on behalf of one agent for AWS requests.
type Client struct {
	http   *http.Client
	base   string
	token  string
	credMu sync.RWMutex
	// roots maps a request id to the requests root of its CreateRequest;
	// Poll deletes the request's files there. A request not created here
	// uses the default root.
	mu    sync.Mutex
	roots map[string]string
}

// rootOf returns the requests root of request id ("" for the default root).
func (c *Client) rootOf(id string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.roots[id]
}

// New creates a Client for the server URL and the raw bearer token.
func New(serverURL, token string) (*Client, error) {
	base, err := client.BaseURL(serverURL)
	if err != nil {
		return nil, err
	}
	return &Client{http: client.NewHTTPClient(10 * time.Second), base: base, token: token}, nil
}

// CreateRequest posts a new AWS request. A fresh X25519 key pair is made,
// its public key is sent as recipient_key and the pair is stored in
// <root>/<id>/x25519.key (mode 0600) once the request exists.
func (c *Client) CreateRequest(ctx context.Context, root, account, role string, actions, resources, regions []string, ttlSeconds int, reason string) (*client.CreateResult, error) {
	if regions == nil {
		regions = []string{}
	}
	recipientKey, pair, err := k8sclient.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(map[string]any{
		"account":       account,
		"role":          role,
		"actions":       actions,
		"resources":     resources,
		"regions":       regions,
		"ttl_seconds":   ttlSeconds,
		"reason":        reason,
		"recipient_key": recipientKey,
	})
	if err != nil {
		return nil, err
	}
	var out client.CreateResult
	if err := c.do(ctx, http.MethodPost, "/api/aws/requests", body, &out); err != nil {
		return nil, err
	}
	c.mu.Lock()
	if c.roots == nil {
		c.roots = map[string]string{}
	}
	c.roots[out.ID] = root
	c.mu.Unlock()
	if err := k8sclient.SaveKeyPair(root, out.ID, pair); err != nil {
		return nil, err
	}
	return &out, nil
}

// CheckID makes Status checked by client.Do.
func (s *Status) CheckID() error { return client.CheckRequestID(s.ID) }

// Poll fetches the request until it reaches a terminal state
// (client.Terminal, 2 s cadence). A connection error is retried with backoff
// until the context is done. A request that ends without credentials loses
// its private key and any credential files written for it.
func (c *Client) Poll(ctx context.Context, id string) (*Status, error) {
	st, err := client.PollUntil(ctx, func() (*Status, error) {
		return c.Status(ctx, id)
	}, func(st *Status) string { return st.State })
	if err == nil && client.EndedWithoutAccess(st.State) {
		if root := c.rootOf(id); root != "" {
			k8sclient.RemoveRequestFiles(root, id)
		} else {
			k8sclient.RemoveRequestFilesUnderRoot(id)
		}
	}
	return st, err
}

// Status fetches the request once.
func (c *Client) Status(ctx context.Context, id string) (*Status, error) {
	var st Status
	if err := c.do(ctx, http.MethodGet, "/api/requests/"+id, nil, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// Open opens the sealed credentials of an approved status with the key pair
// stored for the request. Errors never carry key or credential material.
func Open(root, id string, st *Status) (*Credentials, error) {
	if st.State != "approved" {
		return nil, client.NotApproved(id, st.State, st.Error, st.Message)
	}
	if st.SealedCredentials == nil || *st.SealedCredentials == "" {
		return nil, errors.New("the credentials are no longer available (the session has ended)")
	}
	sealed, err := base64.StdEncoding.DecodeString(*st.SealedCredentials)
	if err != nil {
		return nil, errors.New("cannot_open_sealed_credentials")
	}
	kp, err := k8sclient.LoadKeyPair(root, id)
	if err != nil {
		return nil, errors.New("cannot_open_sealed_credentials")
	}
	msg, ok := box.OpenAnonymous(nil, sealed, &kp.Public, &kp.Secret)
	if !ok {
		return nil, errors.New("cannot_open_sealed_credentials")
	}
	var cr Credentials
	if err := json.Unmarshal(msg, &cr); err != nil || cr.AccessKeyID == "" || cr.SecretAccessKey == "" {
		return nil, errors.New("cannot_open_sealed_credentials")
	}
	return &cr, nil
}

// FormatEnv renders the credentials as shell exports.
func FormatEnv(c *Credentials) string {
	return "export AWS_ACCESS_KEY_ID=" + shellQuote(c.AccessKeyID) +
		" AWS_SECRET_ACCESS_KEY=" + shellQuote(c.SecretAccessKey) +
		" AWS_SESSION_TOKEN=" + shellQuote(c.SessionToken) + "\n"
}

func shellQuote(v string) string {
	return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'"
}

// FormatProcess renders the credentials as the JSON an AWS
// credential_process prints.
func FormatProcess(c *Credentials) ([]byte, error) {
	return json.MarshalIndent(map[string]any{
		"Version":         1,
		"AccessKeyId":     c.AccessKeyID,
		"SecretAccessKey": c.SecretAccessKey,
		"SessionToken":    c.SessionToken,
		"Expiration":      c.Expiration,
	}, "", "  ")
}

// Format renders in the named format ("env" or "process").
func Format(c *Credentials, format string) (string, error) {
	switch format {
	case "", "env":
		return FormatEnv(c), nil
	case "process":
		b, err := FormatProcess(c)
		return string(b) + "\n", err
	}
	return "", fmt.Errorf("unknown format %q (want env or process)", format)
}

// WriteFiles writes <root>/<id>/aws.env and <root>/<id>/aws-credentials.json
// (dir 0700, files 0600) and returns their paths.
func WriteFiles(root, id string, c *Credentials) (envPath, jsonPath string, err error) {
	dir, err := client.RequestDir(root, id)
	if err != nil {
		return "", "", err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", "", err
	}
	envPath = filepath.Join(dir, "aws.env")
	if err := client.WriteFileAtomic(envPath, []byte(FormatEnv(c)), 0600); err != nil {
		return "", "", err
	}
	pj, err := FormatProcess(c)
	if err != nil {
		return "", "", err
	}
	jsonPath = filepath.Join(dir, "aws-credentials.json")
	if err := client.WriteFileAtomic(jsonPath, append(pj, '\n'), 0600); err != nil {
		return "", "", err
	}
	return envPath, jsonPath, nil
}

func (c *Client) do(ctx context.Context, method, path string, raw []byte, out any) error {
	base, token := c.creds()
	return client.Do(c.http, token, base, method, path, ctx, raw, out)
}

// creds returns the server URL and the token now in use.
func (c *Client) creds() (base, token string) {
	c.credMu.RLock()
	defer c.credMu.RUnlock()
	return c.base, c.token
}

// SetCredentials makes the client use this server URL and token from now on.
func (c *Client) SetCredentials(serverURL, token string) error {
	base, err := client.BaseURL(serverURL)
	if err != nil {
		return err
	}
	c.credMu.Lock()
	c.base, c.token = base, token
	c.credMu.Unlock()
	return nil
}
