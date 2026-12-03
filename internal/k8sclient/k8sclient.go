// Package k8sclient is the client side of the K8s connector:
// the rule-syntax parser, the K8s
// status fields returned to the requesting agent, and the kubeconfig writer
// (dir 0700, file 0600, token as user.token, cluster CA, namespace). The
// token is a bearer secret: it is written to the kubeconfig file only and
// never put into any CLI stdout or MCP result.
package k8sclient

import (
	"context"
	"crypto/rand"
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
	"github.com/ajahq/aja/internal/keystore"
	"golang.org/x/crypto/nacl/box"
)

// Rule is one parsed rule of the CLI/MCP rule syntax
// `resource:verb[,verb][:name[,name]]`.
type Rule struct {
	Resource string
	Verbs    []string
	Names    []string
}

// ParseRule parses one rule of the form `resource:verb[,verb][:name[,name]]`.
// The names part is optional; verbs are 1–5 distinct non-empty entries, names
// 1–5 distinct non-empty entries. It never looks at the server policy: the
// server re-validates and returns its own error codes.
func ParseRule(s string) (Rule, error) {
	parts := strings.Split(s, ":")
	if len(parts) < 2 || len(parts) > 3 {
		return Rule{}, errors.New(`bad rule: want resource:verb[,verb][:name[,name]]`)
	}
	resource := parts[0]
	if resource == "" {
		return Rule{}, errors.New(`bad rule: empty resource`)
	}
	verbs := splitList(parts[1])
	if !validList(verbs, 5) {
		return Rule{}, fmt.Errorf("bad rule %q: verbs", s)
	}
	names := []string{}
	if len(parts) == 3 {
		names = splitList(parts[2])
		if !validList(names, 5) {
			return Rule{}, fmt.Errorf("bad rule %q: names", s)
		}
	}
	return Rule{Resource: resource, Verbs: verbs, Names: names}, nil
}

// ParseRules parses one or more rules.
func ParseRules(rules []string) ([]Rule, error) {
	out := make([]Rule, 0, len(rules))
	for _, r := range rules {
		rule, err := ParseRule(r)
		if err != nil {
			return nil, err
		}
		out = append(out, rule)
	}
	return out, nil
}

func splitList(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		out = append(out, strings.TrimSpace(p))
	}
	return out
}

// validList reports whether the list has 1–max entries, none empty and all
// distinct.
func validList(values []string, max int) bool {
	if len(values) < 1 || len(values) > max {
		return false
	}
	seen := make(map[string]bool, len(values))
	for _, v := range values {
		if v == "" || seen[v] {
			return false
		}
		seen[v] = true
	}
	return true
}

// Status is the server's response to GET /api/requests/{id} for a K8s
// request: the plain status fields plus the K8s-only fields (api_server,
// ca, namespace, token, sealed_token, valid_before) returned to the
// requesting agent.
type Status struct {
	ID        string  `json:"id"`
	State     string  `json:"state"`
	Cluster   *string `json:"cluster"` // server-side cluster name (for kubeconfig entries)
	APIServer *string `json:"api_server"`
	CA        *string `json:"ca"` // PEM of the cluster CA
	Namespace *string `json:"namespace"`
	Token     *string `json:"token"` // bearer secret: written to the kubeconfig file only
	// SealedToken is the standard base64 of the sealed token (X25519
	// anonymous box for operator-mode clusters): decrypted locally
	// with the stored key pair before the kubeconfig is written. Never
	// printed; only the decrypted token goes into the kubeconfig file.
	SealedToken *string `json:"sealed_token"`
	ValidBefore *string `json:"valid_before"`
	Error       *string `json:"error"`
	Message     *string `json:"message"`
}

// K8sClient talks to the server on behalf of one agent for K8s requests.
type K8sClient struct {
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
func (c *K8sClient) rootOf(id string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.roots[id]
}

// New creates a K8sClient for the given server URL (e.g. https://aja.example
// or 127.0.0.1:8740) and raw bearer token.
func New(serverURL, token string) (*K8sClient, error) {
	base, err := client.BaseURL(serverURL)
	if err != nil {
		return nil, err
	}
	return &K8sClient{
		http:  client.NewHTTPClient(10 * time.Second),
		base:  base,
		token: token,
	}, nil
}

// CreateRequest posts a new K8s request. rules are the parsed rule-syntax
// entries; ttlSeconds is the access duration in whole seconds. An X25519 key
// pair is always generated and its public key is always sent as
// recipient_key: the agent never looks up the cluster's mode, the
// server decides. The private key is stored in <root>/<id>/x25519.key
// (mode 0600) once the request is created, for decrypting the sealed token
// later. root is the requests root (~/.aja-poc/requests, created if needed).
func (c *K8sClient) CreateRequest(ctx context.Context, root, cluster, namespace string, rules []Rule, ttlSeconds int, reason string) (*client.CreateResult, error) {
	rulesOut := make([]map[string]any, 0, len(rules))
	for _, r := range rules {
		rulesOut = append(rulesOut, map[string]any{
			"resource": r.Resource,
			"verbs":    r.Verbs,
			"names":    r.Names,
		})
	}
	recipientKey, keyPair, err := GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(map[string]any{
		"cluster":       cluster,
		"namespace":     namespace,
		"rules":         rulesOut,
		"ttl_seconds":   ttlSeconds,
		"reason":        reason,
		"recipient_key": recipientKey,
	})
	if err != nil {
		return nil, err
	}
	var out client.CreateResult
	if err := c.do(ctx, http.MethodPost, "/api/k8s/requests", body, &out); err != nil {
		return nil, err
	}
	c.mu.Lock()
	if c.roots == nil {
		c.roots = map[string]string{}
	}
	c.roots[out.ID] = root
	c.mu.Unlock()
	if err := SaveKeyPair(root, out.ID, keyPair); err != nil {
		return nil, err
	}
	return &out, nil
}

// Poll fetches the state of one K8s request, polling until it reaches a
// terminal state (client.Terminal) or the context is done (same 2 s cadence as
// the SSH client). "issuing" is the operator-mode state between the
// human approval and the operator storing the sealed token; the agent keeps
// waiting through it.
func (c *K8sClient) Poll(ctx context.Context, id string) (*Status, error) {
	st, err := client.PollUntil(ctx, func() (*Status, error) {
		return c.Status(ctx, id)
	}, func(st *Status) string { return st.State })
	if err == nil && client.EndedWithoutAccess(st.State) {
		// The request ended without access: its files are no longer needed.
		if root := c.rootOf(id); root != "" {
			RemoveRequestFiles(root, id)
		} else {
			RemoveRequestFilesUnderRoot(id)
		}
	}
	return st, err
}

// RemoveRequestFilesUnderRoot deletes the files of request id under the
// default requests root (~/.aja-poc/requests), for a poll that did not create
// the request. It is best effort and creates nothing. Call it when a request
// ends without access (denied, failed, expired, cancelled).
func RemoveRequestFilesUnderRoot(id string) {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	RemoveRequestFiles(filepath.Join(home, ".aja-poc", "requests"), id)
}

// Status fetches the state of one K8s request once (no polling). It exists
// for the MCP wait's timeout path: when the wait times out while the
// request is still pending or issuing, the tool re-fetches the current state
// so it can report "issuing" (not just "pending") accurately.
func (c *K8sClient) Status(ctx context.Context, id string) (*Status, error) {
	var st Status
	if err := c.do(ctx, http.MethodGet, "/api/requests/"+id, nil, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// RequestsRoot returns ~/.aja-poc/requests, creating it with mode 0700.
func RequestsRoot() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	root := filepath.Join(home, ".aja-poc", "requests")
	if err := keystore.EnsureDir(root); err != nil {
		return "", fmt.Errorf("requests directory: %w", err)
	}
	return root, nil
}

// KubeconfigPath returns where the kubeconfig for one request is written:
// <root>/<id>/kubeconfig.
func KubeconfigPath(root, id string) string {
	return filepath.Join(root, id, "kubeconfig")
}

// KeyPath returns where the agent's X25519 key pair for one request is
// stored: <root>/<id>/x25519.key.
func KeyPath(root, id string) string {
	return filepath.Join(root, id, "x25519.key")
}

// KeyPair is one X25519 key pair (32-byte secret and public keys).
type KeyPair struct {
	Secret [32]byte
	Public [32]byte
}

// GenerateKeyPair generates an X25519 key pair (golang.org/x/crypto/nacl/box)
// and returns the standard-base64 encoding of its 32-byte public key (to be
// posted as recipient_key) and the pair itself (to be stored under
// x25519.key).
func GenerateKeyPair() (string, *KeyPair, error) {
	public, secret, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, err
	}
	pair := &KeyPair{Secret: *secret, Public: *public}
	return base64.StdEncoding.EncodeToString(public[:]), pair, nil
}

// CheckID makes Status checked by client.Do.
func (s *Status) CheckID() error { return client.CheckRequestID(s.ID) }

// SaveKeyPair stores the key pair in <root>/<id>/x25519.key with mode 0600
// (the directory is created with mode 0700 if needed). A bad id is an error
// and nothing is written.
func SaveKeyPair(root, id string, kp *KeyPair) error {
	dir, err := client.RequestDir(root, id)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	buf := make([]byte, 0, 64)
	buf = append(buf, kp.Secret[:]...)
	buf = append(buf, kp.Public[:]...)
	return os.WriteFile(KeyPath(root, id), buf, 0600)
}

// LoadKeyPair reads the key pair stored in <root>/<id>/x25519.key.
func LoadKeyPair(root, id string) (*KeyPair, error) {
	dir, err := client.RequestDir(root, id)
	if err != nil {
		return nil, err
	}
	buf, err := os.ReadFile(filepath.Join(dir, "x25519.key"))
	if err != nil {
		return nil, err
	}
	if len(buf) != 64 {
		return nil, errors.New("x25519.key has the wrong size")
	}
	kp := &KeyPair{}
	copy(kp.Secret[:], buf[:32])
	copy(kp.Public[:], buf[32:])
	return kp, nil
}

// RemoveKey deletes <root>/<id>/x25519.key; a missing file is not an error.
func RemoveKey(root, id string) {
	_ = os.Remove(KeyPath(root, id))
	// The request directory goes too when nothing else is in it.
	_ = os.Remove(filepath.Join(root, id))
}

// RemoveRequestFiles deletes everything the agent holds for a request that
// ended without access: the key pair and any kubeconfig or AWS credential
// files written for it. A missing file is not an error.
func RemoveRequestFiles(root, id string) {
	dir, err := client.RequestDir(root, id)
	if err != nil {
		return
	}
	for _, name := range []string{"x25519.key", "kubeconfig", "aws.env", "aws-credentials.json"} {
		_ = os.Remove(filepath.Join(dir, name))
	}
	_ = os.Remove(dir)
}

// ErrTokenNotAvailable is the error of a request whose token the server can
// no longer give (it restarted after issuing it): the access must be
// requested again.
var ErrTokenNotAvailable = errors.New("token_not_available")

type tokenNotAvailableError struct{ id string }

func (e tokenNotAvailableError) Error() string {
	return fmt.Sprintf("request %s: the token is not available after a restart of the server; request the access again", e.id)
}

func (e tokenNotAvailableError) Is(target error) bool { return target == ErrTokenNotAvailable }

// kubeCluster is one entry of kubeconfig clusters.
type kubeCluster struct {
	Name    string `json:"name"`
	Cluster struct {
		Server                   string `json:"server"`
		CertificateAuthorityData string `json:"certificate-authority-data,omitempty"`
	} `json:"cluster"`
}

// kubeContext is one entry of kubeconfig contexts: the fields live under the
// nested "context" object (cluster, user and namespace) as kubectl expects.
type kubeContext struct {
	Name    string `json:"name"`
	Context struct {
		Cluster   string `json:"cluster"`
		User      string `json:"user"`
		Namespace string `json:"namespace"`
	} `json:"context"`
}

// kubeUser is one entry of kubeconfig users; the token goes in user.token.
type kubeUser struct {
	Name string `json:"name"`
	User struct {
		Token string `json:"token"`
	} `json:"user"`
}

// kubeconfig is the document written to disk.
type kubeconfig struct {
	APIVersion     string        `json:"apiVersion"`
	Kind           string        `json:"kind"`
	Clusters       []kubeCluster `json:"clusters"`
	CurrentContext string        `json:"current-context"`
	Contexts       []kubeContext `json:"contexts"`
	Users          []kubeUser    `json:"users"`
}

// BuildKubeconfig builds the kubeconfig document from the server's status:
// the cluster CA (PEM, base64-encoded as certificate-authority-data), the
// token as the user's token, and the namespace as the context namespace.
// The cluster, context and user are all named "cluster:<name>", so
// current-context is "cluster:<name>" and the context references that
// cluster and user.
func BuildKubeconfig(st *Status, name string) (kubeconfig, error) {
	if st.APIServer == nil || st.CA == nil || st.Namespace == nil || st.Token == nil {
		return kubeconfig{}, errors.New("server response is missing kubeconfig data")
	}
	kc := kubeconfig{
		APIVersion:     "v1",
		Kind:           "Config",
		CurrentContext: "cluster:" + name,
	}
	cluster := kubeCluster{Name: "cluster:" + name}
	cluster.Cluster.Server = *st.APIServer
	cluster.Cluster.CertificateAuthorityData = base64.StdEncoding.EncodeToString([]byte(*st.CA))
	kc.Clusters = []kubeCluster{cluster}
	ctx := kubeContext{Name: "cluster:" + name}
	ctx.Context.Cluster = "cluster:" + name
	ctx.Context.User = "cluster:" + name
	ctx.Context.Namespace = *st.Namespace
	kc.Contexts = []kubeContext{ctx}
	user := kubeUser{Name: "cluster:" + name}
	user.User.Token = *st.Token
	kc.Users = []kubeUser{user}
	return kc, nil
}

// WriteKubeconfig writes the kubeconfig for an approved status to
// <root>/<id>/kubeconfig (dir 0700, file 0600) and returns the file path.
// The kubeconfig entry names come from the status's cluster (the
// server-side cluster name). When the response carries a sealed_token
// (operator-mode cluster) it is opened with the stored X25519 key
// pair (<root>/<id>/x25519.key, box.OpenAnonymous) before the kubeconfig is
// built; a failure to open it is the error cannot_open_sealed_token and no
// kubeconfig is written. In both cases (sealed or plain token) the key file
// is deleted once the kubeconfig has been written.
func WriteKubeconfig(root, id string, st *Status) (string, error) {
	dir, err := client.RequestDir(root, id)
	if err != nil {
		return "", err
	}
	if st.State != "approved" {
		return "", client.NotApproved(id, st.State, st.Error, st.Message)
	}
	if st.Error != nil && *st.Error == "token_not_available" {
		// The server restarted after it issued the access: it cannot give
		// the token again.
		RemoveKey(root, id)
		return "", tokenNotAvailableError{id}
	}
	// A second wait for a request whose kubeconfig is already written (the
	// key is gone by then): hand out the same file.
	if path := KubeconfigPath(root, id); fileExists(path) {
		return path, nil
	}
	if st.Cluster == nil || *st.Cluster == "" {
		return "", errors.New("server response is missing the cluster name")
	}
	if st.SealedToken != nil {
		token, err := OpenSealedToken(root, id, *st.SealedToken)
		if err != nil {
			// A concurrent wait may have written the kubeconfig and removed
			// the key between our check and now.
			if path := KubeconfigPath(root, id); fileExists(path) {
				return path, nil
			}
			return "", errors.New("cannot_open_sealed_token")
		}
		st.Token = &token
	}
	kc, err := BuildKubeconfig(st, *st.Cluster)
	if err != nil {
		return "", err
	}
	raw, err := json.MarshalIndent(kc, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, "kubeconfig")
	if err := client.WriteFileAtomic(path, append(raw, '\n'), 0600); err != nil {
		return "", err
	}
	// The key is no longer needed once the kubeconfig is written.
	RemoveKey(root, id)
	return path, nil
}

func fileExists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}

// OpenSealedToken decodes the standard-base64 sealed token and opens it with
// box.OpenAnonymous using the key pair stored in <root>/<id>/x25519.key,
// returning the decrypted bearer token. It is called only after the response
// has been fully received and before any kubeconfig is written, so a failure
// never leaves a partial kubeconfig behind.
func OpenSealedToken(root, id, sealedB64 string) (string, error) {
	sealed, err := base64.StdEncoding.DecodeString(sealedB64)
	if err != nil {
		return "", err
	}
	kp, err := LoadKeyPair(root, id)
	if err != nil {
		return "", err
	}
	msg, ok := box.OpenAnonymous(nil, sealed, &kp.Public, &kp.Secret)
	if !ok {
		return "", errors.New("sealed token does not open with the stored key")
	}
	return string(msg), nil
}

// WriteKubeconfig writes the kubeconfig for an approved status under the
// requests root (~/.aja-poc/requests) and returns the file path. It satisfies
// the mcp.K8sClient interface; the entry name is the status's cluster.
func (c *K8sClient) WriteKubeconfig(ctx context.Context, id string, st *Status) (string, error) {
	root, err := RequestsRoot()
	if err != nil {
		return "", err
	}
	return WriteKubeconfig(root, id, st)
}

// CodeOf extracts the server's error code from an error returned by this
// package's methods ("" if the error has no code). Errors from the shared
// HTTP layer are client.RequestError, so it delegates to client.CodeOf.
func CodeOf(err error) string { return client.CodeOf(err) }

// RequestError is the shared HTTP error type (alias of client.RequestError).
type RequestError = client.RequestError

func (c *K8sClient) do(ctx context.Context, method, path string, raw []byte, out any) error {
	base, token := c.creds()
	return client.Do(c.http, token, base, method, path, ctx, raw, out)
}

// creds returns the server URL and the token now in use.
func (c *K8sClient) creds() (base, token string) {
	c.credMu.RLock()
	defer c.credMu.RUnlock()
	return c.base, c.token
}

// SetCredentials makes the client use this server URL and token from now on.
func (c *K8sClient) SetCredentials(serverURL, token string) error {
	base, err := client.BaseURL(serverURL)
	if err != nil {
		return err
	}
	c.credMu.Lock()
	c.base, c.token = base, token
	c.credMu.Unlock()
	return nil
}
