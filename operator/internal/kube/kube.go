// Package kube is a minimal Kubernetes API client built on net/http and
// encoding/json only (no client-go). A Conn carries the API server URL, the
// CA pool and the token file, so tests can point it at an httptest.Server
// that fakes the endpoints used.
package kube

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// RequestError is a non-2xx response from the API server. Status is the HTTP
// status code. Message is the API server's Status object message field
// (truncated to 300 bytes), or "" when the body has none. The full body is
// never kept.
type RequestError struct {
	Status  int
	Message string
}

const maxRequestErrorMessage = 300

func (e *RequestError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("k8s api: HTTP %d: %s", e.Status, e.Message)
	}
	return fmt.Sprintf("k8s api: HTTP %d", e.Status)
}

// IsNotFound reports whether err is a 404 from the API server.
func IsNotFound(err error) bool {
	var re *RequestError
	return errors.As(err, &re) && re.Status == http.StatusNotFound
}

// IsConflict reports whether err is a 409 from the API server (a stale
// resourceVersion, or a delete whose UID precondition no longer holds).
func IsConflict(err error) bool {
	var re *RequestError
	return errors.As(err, &re) && re.Status == http.StatusConflict
}

// clients holds one HTTP client per CA pool, so connections are kept alive
// across calls instead of a new Transport (and TLS handshake) per request.
var (
	clientsMu sync.Mutex
	clients   = map[*x509.CertPool]*http.Client{}
)

func clientFor(caPool *x509.CertPool) *http.Client {
	clientsMu.Lock()
	defer clientsMu.Unlock()
	if c, ok := clients[caPool]; ok {
		return c
	}
	c := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{RootCAs: caPool},
			TLSHandshakeTimeout: 10 * time.Second,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     90 * time.Second,
		},
	}
	clients[caPool] = c
	return c
}

// call performs one HTTP call to the API server (10 s timeout, a fresh
// token) and, for 2xx and a non-nil out, decodes the body into out. The body
// is read up to 1 MiB: every object the operator reads this way is small
// (lists stream, see ListAccessGrants). Error response bodies are never
// returned or logged.
func (c *Conn) call(ctx context.Context, method, path string, in, out any) error {
	resp, err := c.do(ctx, method, path, in)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out == nil {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

// do sends the request with the current token and returns the response when
// it is 2xx; the caller closes the body. A non-2xx response is returned as a
// RequestError with its body consumed (never returned or logged beyond the
// Status message).
func (c *Conn) do(ctx context.Context, method, path string, in any) (*http.Response, error) {
	token, err := c.token()
	if err != nil {
		return nil, err
	}
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.apiServer+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		// The only PATCH is the status merge patch.
		ct := "application/json"
		if method == http.MethodPatch {
			ct = "application/merge-patch+json"
		}
		req.Header.Set("Content-Type", ct)
	}
	resp, err := clientFor(c.caPool).Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := statusMessage(resp.Body)
		resp.Body.Close()
		return nil, &RequestError{Status: resp.StatusCode, Message: msg}
	}
	return resp, nil
}

// defaultServiceAccountDir is the standard in-cluster ServiceAccount
// credential mount.
const defaultServiceAccountDir = "/var/run/secrets/kubernetes.io/serviceaccount"

// Conn holds the in-cluster connection to the API server: the server URL and
// the CA pool taken from the ServiceAccount mount.
type Conn struct {
	apiServer string
	caPool    *x509.CertPool
	tokenFile string
	// Log, when set, receives one event per AccessGrant that a list skipped
	// (malformed or oversized). nil drops them.
	Log func(event map[string]any)
}

// PodNamespaceEnv is the environment variable that carries the operator's own
// namespace (the Deployment sets it from metadata.namespace).
const PodNamespaceEnv = "POD_NAMESPACE"

// PodNamespace returns the operator's own namespace. The operator keeps its
// issued-grant record there, so it refuses to run without it.
func PodNamespace() (string, error) {
	ns := strings.TrimSpace(os.Getenv(PodNamespaceEnv))
	if ns == "" {
		return "", fmt.Errorf("k8s: %s is not set", PodNamespaceEnv)
	}
	return ns, nil
}

// InCluster builds a Conn from the in-cluster environment: the API server URL
// from KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT, and the CA bundle
// from ca.crt in dir (default /var/run/secrets/kubernetes.io/serviceaccount
// when dir is "").
func InCluster(dir string) (*Conn, error) {
	if dir == "" {
		dir = defaultServiceAccountDir
	}
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	if host == "" {
		return nil, errors.New("k8s: KUBERNETES_SERVICE_HOST is not set")
	}
	port := os.Getenv("KUBERNETES_SERVICE_PORT")
	if port == "" {
		return nil, errors.New("k8s: KUBERNETES_SERVICE_PORT is not set")
	}
	// The operator records the grants it issues in its own namespace, so it
	// refuses to start without it.
	if _, err := PodNamespace(); err != nil {
		return nil, err
	}
	caRaw, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("k8s: read CA bundle: %w", err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caRaw) {
		return nil, errors.New("k8s: no certificates in ca.crt")
	}
	return &Conn{
		apiServer: "https://" + net.JoinHostPort(host, port),
		caPool:    caPool,
		tokenFile: filepath.Join(dir, "token"),
	}, nil
}

// token re-reads the ServiceAccount token file on every call, since the token
// rotates.
func (c *Conn) token() (string, error) {
	raw, err := os.ReadFile(c.tokenFile)
	if err != nil {
		return "", fmt.Errorf("k8s: read token: %w", err)
	}
	return strings.TrimSpace(string(raw)), nil
}

// OwnerReference is a metadata ownerReference.
type OwnerReference struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	UID        string `json:"uid"`
	Controller *bool  `json:"controller,omitempty"`
}

// RoleRule is one policy rule in a Role.
type RoleRule struct {
	APIGroups     []string `json:"apiGroups"`
	Resources     []string `json:"resources"`
	Verbs         []string `json:"verbs"`
	ResourceNames []string `json:"resourceNames,omitempty"`
}

// ServiceAccount is the minimal ServiceAccount object.
type ServiceAccount struct {
	APIVersion string     `json:"apiVersion"`
	Kind       string     `json:"kind"`
	Metadata   ObjectMeta `json:"metadata"`
	Automount  *bool      `json:"automountServiceAccountToken"`
}

// Role is the minimal Role object.
type Role struct {
	APIVersion string     `json:"apiVersion"`
	Kind       string     `json:"kind"`
	Metadata   ObjectMeta `json:"metadata"`
	Rules      []RoleRule `json:"rules"`
}

// RoleBinding is the minimal RoleBinding object.
type RoleBinding struct {
	APIVersion string     `json:"apiVersion"`
	Kind       string     `json:"kind"`
	Metadata   ObjectMeta `json:"metadata"`
	RoleRef    RoleRef    `json:"roleRef"`
	Subjects   []Subject  `json:"subjects"`
}

// ObjectMeta carries the name, namespace and labels.
type ObjectMeta struct {
	Name            string            `json:"name"`
	Namespace       string            `json:"namespace"`
	Labels          map[string]string `json:"labels,omitempty"`
	OwnerReferences []OwnerReference  `json:"ownerReferences,omitempty"`
	UID             string            `json:"uid,omitempty"`
	// ResourceVersion is the optimistic-concurrency token of the object: it
	// is sent back on update, and a stale one is rejected with a conflict.
	ResourceVersion string `json:"resourceVersion,omitempty"`
}

// RoleRef is the referenced Role.
type RoleRef struct {
	APIGroup string `json:"apiGroup"`
	Kind     string `json:"kind"`
	Name     string `json:"name"`
}

// Subject is one bound subject (here: the ServiceAccount).
type Subject struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
}

// AccessGrant is the minimal aja.dev/v1alpha1 AccessGrant object.
type AccessGrant struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Metadata   ObjectMeta        `json:"metadata"`
	Spec       AccessGrantSpec   `json:"spec"`
	Status     AccessGrantStatus `json:"status"`
}

// AccessGrantSpec carries the sealed grant document and its approvals.
type AccessGrantSpec struct {
	Grant     string      `json:"grant"`
	Approvals []Assertion `json:"approvals"`
}

// AccessGrantStatus is the status subresource. Every field is omitempty
// except Phase; SealedToken is a *string so it can be cleared with an explicit
// empty string.
type AccessGrantStatus struct {
	Phase          string `json:"phase"`
	Reason         string `json:"reason,omitempty"`
	GrantDigest    string `json:"grantDigest,omitempty"`
	Namespace      string `json:"namespace,omitempty"`
	ServiceAccount string `json:"serviceAccount,omitempty"`
	// ServiceAccountUID is the UID of the ServiceAccount created at issue
	// time; expiry deletes the ServiceAccount only if it still has this UID.
	// The CRD schema must list it or the API server prunes it.
	ServiceAccountUID string `json:"serviceAccountUID,omitempty"`
	// Message is plain words for the reason; only unsupported_grant_version
	// has one. The CRD schema must list it or the API server prunes it.
	Message     string  `json:"message,omitempty"`
	IssuedAt    int64   `json:"issuedAt,omitempty"`
	ExpiresAt   int64   `json:"expiresAt,omitempty"`
	SealedToken *string `json:"sealedToken,omitempty"`
}

// DeleteOptions is the body of a delete with a UID precondition: the API
// server refuses (409) when the object at that name has a different UID.
type DeleteOptions struct {
	APIVersion    string         `json:"apiVersion"`
	Kind          string         `json:"kind"`
	Preconditions *Preconditions `json:"preconditions,omitempty"`
}

// Preconditions carries the UID a delete is conditional on.
type Preconditions struct {
	UID string `json:"uid"`
}

// deleteOptions returns the delete body for uid, or nil (no body) when uid
// is empty.
func deleteOptions(uid string) any {
	if uid == "" {
		return nil
	}
	return &DeleteOptions{APIVersion: "v1", Kind: "DeleteOptions", Preconditions: &Preconditions{UID: uid}}
}

// metaOnly decodes just the metadata of an object.
type metaOnly struct {
	Metadata ObjectMeta `json:"metadata"`
}

// Assertion is one passkey approval (same JSON names as passkey.Assertion).
type Assertion struct {
	CredentialID      string `json:"credential_id"`
	ClientDataJSON    string `json:"client_data_json"`
	AuthenticatorData string `json:"authenticator_data"`
	Signature         string `json:"signature"`
}

// TokenRequest is the authentication.k8s.io/v1 TokenRequest object.
type TokenRequest struct {
	APIVersion string           `json:"apiVersion"`
	Kind       string           `json:"kind"`
	Spec       TokenRequestSpec `json:"spec"`
	// Pointer so a request omits it: the API server rejects an empty expirationTimestamp (400).
	Status *TokenRequestStatus `json:"status,omitempty"`
}

// TokenRequestSpec carries the requested expiration.
type TokenRequestSpec struct {
	ExpirationSeconds int `json:"expirationSeconds"`
}

// TokenRequestStatus is the issued token (never logged or audited).
type TokenRequestStatus struct {
	Token               string `json:"token"`
	ExpirationTimestamp string `json:"expirationTimestamp"`
}

// ConfigMap is the minimal ConfigMap object.
type ConfigMap struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Metadata   ObjectMeta        `json:"metadata"`
	Data       map[string]string `json:"data,omitempty"`
}

// Path prefixes of the namespaced core and RBAC APIs.
const (
	coreNS = "/api/v1/namespaces/"
	rbacNS = "/apis/rbac.authorization.k8s.io/v1/namespaces/"
)

// CreateServiceAccount creates the ServiceAccount in the identity namespace.
// The object the API server created (with its UID) is written back into sa.
func (c *Conn) CreateServiceAccount(ctx context.Context, sa *ServiceAccount) error {
	return c.call(ctx, http.MethodPost, coreNS+sa.Metadata.Namespace+"/serviceaccounts", sa, sa)
}

// CreateRole creates the Role in the given namespace. The object the API
// server created (with its UID) is written back into role.
func (c *Conn) CreateRole(ctx context.Context, role *Role) error {
	return c.call(ctx, http.MethodPost, rbacNS+role.Metadata.Namespace+"/roles", role, role)
}

// CreateRoleBinding creates the RoleBinding in the given namespace. The
// object the API server created (with its UID) is written back into rb.
func (c *Conn) CreateRoleBinding(ctx context.Context, rb *RoleBinding) error {
	return c.call(ctx, http.MethodPost, rbacNS+rb.Metadata.Namespace+"/rolebindings", rb, rb)
}

// GetRole returns the metadata of a Role (ownerReferences and UID), or a
// 404 RequestError.
func (c *Conn) GetRole(ctx context.Context, namespace, name string) (*ObjectMeta, error) {
	return c.getMeta(ctx, rbacNS+namespace+"/roles/"+name)
}

// GetRoleBinding returns the metadata of a RoleBinding (ownerReferences and
// UID), or a 404 RequestError.
func (c *Conn) GetRoleBinding(ctx context.Context, namespace, name string) (*ObjectMeta, error) {
	return c.getMeta(ctx, rbacNS+namespace+"/rolebindings/"+name)
}

func (c *Conn) getMeta(ctx context.Context, path string) (*ObjectMeta, error) {
	var out metaOnly
	if err := c.call(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out.Metadata, nil
}

// CreateToken issues a token for the ServiceAccount and returns the status.
func (c *Conn) CreateToken(ctx context.Context, namespace, name string, expirationSeconds int) (*TokenRequestStatus, error) {
	in := &TokenRequest{
		APIVersion: "authentication.k8s.io/v1",
		Kind:       "TokenRequest",
		Spec:       TokenRequestSpec{ExpirationSeconds: expirationSeconds},
	}
	var out TokenRequest
	if err := c.call(ctx, http.MethodPost, coreNS+namespace+"/serviceaccounts/"+name+"/token", in, &out); err != nil {
		return nil, err
	}
	if out.Status == nil || out.Status.Token == "" {
		return nil, errors.New("k8s: token request returned an empty token")
	}
	return out.Status, nil
}

// DeleteServiceAccount deletes a ServiceAccount; 404 counts as success. A
// non-empty uid makes the delete conditional on the object still having that
// UID (409 otherwise).
func (c *Conn) DeleteServiceAccount(ctx context.Context, namespace, name, uid string) error {
	return c.delete(ctx, coreNS+namespace+"/serviceaccounts/"+name, uid)
}

// DeleteRole deletes a Role; 404 counts as success. A non-empty uid makes
// the delete conditional on the object still having that UID (409 otherwise).
func (c *Conn) DeleteRole(ctx context.Context, namespace, name, uid string) error {
	return c.delete(ctx, rbacNS+namespace+"/roles/"+name, uid)
}

// DeleteRoleBinding deletes a RoleBinding; 404 counts as success. A non-empty
// uid makes the delete conditional on the object still having that UID (409
// otherwise).
func (c *Conn) DeleteRoleBinding(ctx context.Context, namespace, name, uid string) error {
	return c.delete(ctx, rbacNS+namespace+"/rolebindings/"+name, uid)
}

func (c *Conn) delete(ctx context.Context, path, uid string) error {
	err := c.call(ctx, http.MethodDelete, path, deleteOptions(uid), nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

// Bounds on listing AccessGrants.
const (
	// listPageSize is the number of AccessGrants requested per page.
	listPageSize = 100
	// maxListPages bounds one list (a continue token that never ends).
	maxListPages = 1000
	// MaxAccessGrantBytes is the largest AccessGrant a list keeps: a bigger
	// one is skipped (and reported) so that it cannot stall the reconcile of
	// every other grant. A real grant is a few KiB.
	MaxAccessGrantBytes = 256 << 10
)

// ErrAccessGrantTooLarge is the reason a list skipped an oversized grant.
var ErrAccessGrantTooLarge = errors.New("k8s: AccessGrant larger than MaxAccessGrantBytes")

// ListAccessGrants lists all AccessGrants (cluster-scoped), page by page.
// Each page is streamed, so no response size cap applies to a list; one
// AccessGrant that is malformed or over MaxAccessGrantBytes is skipped and
// logged as a grant_skipped event instead of failing the list.
func (c *Conn) ListAccessGrants(ctx context.Context) ([]AccessGrant, error) {
	skipped := func(name string, err error) {
		if c.Log != nil {
			c.Log(map[string]any{"event": "grant_skipped", "grant": name, "error": err.Error()})
		}
	}
	var all []AccessGrant
	cont := ""
	for page := 0; page < maxListPages; page++ {
		path := fmt.Sprintf("/apis/aja.dev/v1alpha1/accessgrants?limit=%d", listPageSize)
		if cont != "" {
			path += "&continue=" + url.QueryEscape(cont)
		}
		resp, err := c.do(ctx, http.MethodGet, path, nil)
		if err != nil {
			return nil, err
		}
		items, next, err := decodeAccessGrantPage(resp.Body, skipped)
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		all = append(all, items...)
		if next == "" {
			return all, nil
		}
		cont = next
	}
	return nil, errors.New("k8s: AccessGrant list did not end")
}

// decodeAccessGrantPage streams one list page: it returns the items that
// decoded (skipping, and reporting, each one that did not or was oversized)
// and the continue token for the next page.
func decodeAccessGrantPage(r io.Reader, skipped func(name string, err error)) (items []AccessGrant, cont string, err error) {
	dec := json.NewDecoder(r)
	if err := expectDelim(dec, '{'); err != nil {
		return nil, "", err
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, "", err
		}
		key, _ := tok.(string)
		switch key {
		case "items":
			if err := expectDelim(dec, '['); err != nil {
				return nil, "", err
			}
			for dec.More() {
				var raw json.RawMessage
				if err := dec.Decode(&raw); err != nil {
					return nil, "", err
				}
				g, err := decodeAccessGrant(raw)
				if err != nil {
					if skipped != nil {
						skipped(itemName(raw), err)
					}
					continue
				}
				items = append(items, *g)
			}
			if err := expectDelim(dec, ']'); err != nil {
				return nil, "", err
			}
		case "metadata":
			var md struct {
				Continue string `json:"continue"`
			}
			if err := dec.Decode(&md); err != nil {
				return nil, "", err
			}
			cont = md.Continue
		default:
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return nil, "", err
			}
		}
	}
	if err := expectDelim(dec, '}'); err != nil {
		return nil, "", err
	}
	return items, cont, nil
}

// decodeAccessGrant decodes one list item, refusing an oversized one.
func decodeAccessGrant(raw json.RawMessage) (*AccessGrant, error) {
	if len(raw) > MaxAccessGrantBytes {
		return nil, ErrAccessGrantTooLarge
	}
	var g AccessGrant
	if err := json.Unmarshal(raw, &g); err != nil {
		return nil, err
	}
	return &g, nil
}

// itemName extracts metadata.name from a list item for reporting; "" when it
// cannot be read.
func itemName(raw json.RawMessage) string {
	var m metaOnly
	if err := json.Unmarshal(raw, &m); err != nil {
		return ""
	}
	return m.Metadata.Name
}

// expectDelim consumes one token and checks it is the delimiter d.
func expectDelim(dec *json.Decoder, d json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if t, ok := tok.(json.Delim); !ok || t != d {
		return fmt.Errorf("k8s: malformed list: want %q, got %v", d, tok)
	}
	return nil
}

// GetConfigMap reads a ConfigMap by name from a namespace.
func (c *Conn) GetConfigMap(ctx context.Context, namespace, name string) (*ConfigMap, error) {
	var out ConfigMap
	if err := c.call(ctx, http.MethodGet, coreNS+namespace+"/configmaps/"+name, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CreateConfigMap creates a ConfigMap. The object the API server created
// (with its resourceVersion) is written back into cm.
func (c *Conn) CreateConfigMap(ctx context.Context, cm *ConfigMap) error {
	return c.call(ctx, http.MethodPost, coreNS+cm.Metadata.Namespace+"/configmaps", cm, cm)
}

// UpdateConfigMap replaces a ConfigMap. cm must carry the resourceVersion the
// API server returned: a stale one is rejected with a conflict (409).
func (c *Conn) UpdateConfigMap(ctx context.Context, cm *ConfigMap) error {
	return c.call(ctx, http.MethodPut, coreNS+cm.Metadata.Namespace+"/configmaps/"+cm.Metadata.Name, cm, nil)
}

// PatchAccessGrantStatus applies a JSON merge patch to the AccessGrant status
// subresource. The body is {"status": {...}}: the status is a subresource, so
// a bare status object would be merged into the top level and change nothing.
func (c *Conn) PatchAccessGrantStatus(ctx context.Context, name string, status AccessGrantStatus) error {
	return c.call(ctx, http.MethodPatch, "/apis/aja.dev/v1alpha1/accessgrants/"+name+"/status",
		map[string]AccessGrantStatus{"status": status}, nil)
}

// statusMessage extracts the "message" field from an API server Status object
// body, truncated to maxRequestErrorMessage bytes (a UTF-8 rune boundary is
// preserved). It reads at most 4 KiB and returns "" for anything else.
func statusMessage(body io.Reader) string {
	raw, err := io.ReadAll(io.LimitReader(body, 4096))
	if err != nil {
		return ""
	}
	var st struct {
		Kind    string `json:"kind"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(raw, &st); err != nil || st.Kind != "Status" || st.Message == "" {
		return ""
	}
	if len(st.Message) <= maxRequestErrorMessage {
		return st.Message
	}
	cut := maxRequestErrorMessage
	for cut > 0 && st.Message[cut]&0xc0 == 0x80 {
		cut--
	}
	return st.Message[:cut]
}
