// Package k8s is a minimal Kubernetes API client built on net/http and
// encoding/json only (no client-go). Every call takes the API server URL,
// the CA pool and the bearer token, so tests can point it at an
// httptest.Server that fakes the endpoints used.
package k8s

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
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

// CallTimeout bounds the context of every call to the API server.
const CallTimeout = 30 * time.Second

// Call performs one HTTP call to the API server with a 10 s timeout and the
// issuer token. It returns the response status code and, for 2xx, the decoded
// body. Response bodies of error responses are never returned or logged.
// NewTransport returns the transport for one cluster: TLS verified against
// the cluster's CA pool, with connections kept and reused between calls. A
// cluster builds it once when its configuration is loaded and passes it to
// every call; two clusters never share one, so a connection is never reused
// across CAs. The bearer token is a per-request header, not part of the
// transport.
func NewTransport(caPool *x509.CertPool) *http.Transport {
	return &http.Transport{
		TLSClientConfig:     &tls.Config{RootCAs: caPool},
		ForceAttemptHTTP2:   true,
		IdleConnTimeout:     90 * time.Second,
		MaxIdleConnsPerHost: 16,
		TLSHandshakeTimeout: 10 * time.Second,
	}
}

func Call(ctx context.Context, apiServer string, rt http.RoundTripper, token string, method, path string, in, out any) (int, error) {
	// Every outbound call has a deadline, whatever the caller passes.
	ctx, cancel := context.WithTimeout(ctx, CallTimeout)
	defer cancel()
	client := &http.Client{Timeout: 10 * time.Second, Transport: rt}
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, apiServer+path, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := statusMessage(resp.Body)
		return resp.StatusCode, &RequestError{Status: resp.StatusCode, Message: msg}
	}
	if out == nil {
		return resp.StatusCode, nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return resp.StatusCode, err
	}
	return resp.StatusCode, nil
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
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Metadata   ObjectMeta        `json:"metadata"`
	Automount  *bool             `json:"automountServiceAccountToken"`
	Labels     map[string]string `json:"labels,omitempty"`
}

// Role is the minimal Role object.
type Role struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Metadata   ObjectMeta        `json:"metadata"`
	Rules      []RoleRule        `json:"rules"`
	Labels     map[string]string `json:"labels,omitempty"`
}

// RoleBinding is the minimal RoleBinding object.
type RoleBinding struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Metadata   ObjectMeta        `json:"metadata"`
	RoleRef    RoleRef           `json:"roleRef"`
	Subjects   []Subject         `json:"subjects"`
	Labels     map[string]string `json:"labels,omitempty"`
}

// ObjectMeta carries the name, namespace and labels.
type ObjectMeta struct {
	Name      string            `json:"name"`
	Namespace string            `json:"namespace"`
	Labels    map[string]string `json:"labels,omitempty"`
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

// ListResponse is the minimal list envelope (items + pagination).
type ListResponse struct {
	Items []Object `json:"items"`
}

// Object is the minimal object of a list response.
type Object struct {
	Metadata ObjectMeta `json:"metadata"`
}

// CreateServiceAccount creates the ServiceAccount in the identity namespace.
func CreateServiceAccount(ctx context.Context, apiServer string, rt http.RoundTripper, token string, sa *ServiceAccount) error {
	_, err := Call(ctx, apiServer, rt, token, http.MethodPost,
		"/api/v1/namespaces/"+sa.Metadata.Namespace+"/serviceaccounts", sa, nil)
	return err
}

// CreateRole creates the Role in the given namespace.
func CreateRole(ctx context.Context, apiServer string, rt http.RoundTripper, token string, role *Role) error {
	_, err := Call(ctx, apiServer, rt, token, http.MethodPost,
		"/apis/rbac.authorization.k8s.io/v1/namespaces/"+role.Metadata.Namespace+"/roles", role, nil)
	return err
}

// CreateRoleBinding creates the RoleBinding in the given namespace.
func CreateRoleBinding(ctx context.Context, apiServer string, rt http.RoundTripper, token string, rb *RoleBinding) error {
	_, err := Call(ctx, apiServer, rt, token, http.MethodPost,
		"/apis/rbac.authorization.k8s.io/v1/namespaces/"+rb.Metadata.Namespace+"/rolebindings", rb, nil)
	return err
}

// CreateToken issues a token for the ServiceAccount and returns the status.
func CreateToken(ctx context.Context, apiServer string, rt http.RoundTripper, token string, namespace, name string, expirationSeconds int) (*TokenRequestStatus, error) {
	in := &TokenRequest{
		APIVersion: "authentication.k8s.io/v1",
		Kind:       "TokenRequest",
		Spec:       TokenRequestSpec{ExpirationSeconds: expirationSeconds},
	}
	var out TokenRequest
	_, err := Call(ctx, apiServer, rt, token, http.MethodPost,
		"/api/v1/namespaces/"+namespace+"/serviceaccounts/"+name+"/token", in, &out)
	if err != nil {
		return nil, err
	}
	if out.Status == nil || out.Status.Token == "" {
		return nil, errors.New("k8s: token request returned an empty token")
	}
	return out.Status, nil
}

// DeleteServiceAccount deletes a ServiceAccount; 404 counts as success.
func DeleteServiceAccount(ctx context.Context, apiServer string, rt http.RoundTripper, token, namespace, name string) error {
	_, err := Call(ctx, apiServer, rt, token, http.MethodDelete,
		"/api/v1/namespaces/"+namespace+"/serviceaccounts/"+name, nil, nil)
	if err != nil && IsNotFound(err) {
		return nil
	}
	return err
}

// DeleteRole deletes a Role; 404 counts as success.
func DeleteRole(ctx context.Context, apiServer string, rt http.RoundTripper, token, namespace, name string) error {
	_, err := Call(ctx, apiServer, rt, token, http.MethodDelete,
		"/apis/rbac.authorization.k8s.io/v1/namespaces/"+namespace+"/roles/"+name, nil, nil)
	if err != nil && IsNotFound(err) {
		return nil
	}
	return err
}

// DeleteRoleBinding deletes a RoleBinding; 404 counts as success.
func DeleteRoleBinding(ctx context.Context, apiServer string, rt http.RoundTripper, token, namespace, name string) error {
	_, err := Call(ctx, apiServer, rt, token, http.MethodDelete,
		"/apis/rbac.authorization.k8s.io/v1/namespaces/"+namespace+"/rolebindings/"+name, nil, nil)
	if err != nil && IsNotFound(err) {
		return nil
	}
	return err
}

// ListRoles lists Roles in a namespace by label selector.
func ListRoles(ctx context.Context, apiServer string, rt http.RoundTripper, token, namespace, selector string) (*ListResponse, error) {
	var out ListResponse
	_, err := Call(ctx, apiServer, rt, token, http.MethodGet,
		"/apis/rbac.authorization.k8s.io/v1/namespaces/"+namespace+"/roles?labelSelector="+selector, nil, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// ListRoleBindings lists RoleBindings in a namespace by label selector.
func ListRoleBindings(ctx context.Context, apiServer string, rt http.RoundTripper, token, namespace, selector string) (*ListResponse, error) {
	var out ListResponse
	_, err := Call(ctx, apiServer, rt, token, http.MethodGet,
		"/apis/rbac.authorization.k8s.io/v1/namespaces/"+namespace+"/rolebindings?labelSelector="+selector, nil, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// ListServiceAccounts lists ServiceAccounts in a namespace by label selector.
func ListServiceAccounts(ctx context.Context, apiServer string, rt http.RoundTripper, token, namespace, selector string) (*ListResponse, error) {
	var out ListResponse
	_, err := Call(ctx, apiServer, rt, token, http.MethodGet,
		"/api/v1/namespaces/"+namespace+"/serviceaccounts?labelSelector="+selector, nil, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// AccessGrant is the aja.dev/v1alpha1 AccessGrant object (operator-mode
// clusters): aja creates it with the grant bytes and the human
// assertions; the operator issues the token and seals it to the recipient.
// The cluster garbage-collects the rest after expiry.
type AccessGrant struct {
	APIVersion string             `json:"apiVersion"`
	Kind       string             `json:"kind"`
	Metadata   ObjectMeta         `json:"metadata"`
	Spec       AccessGrantSpec    `json:"spec"`
	Status     *AccessGrantStatus `json:"status,omitempty"`
}

// AccessGrantSpec carries the grant bytes (standard base64) and the stored
// human assertions.
type AccessGrantSpec struct {
	Grant     string          `json:"grant"`
	Approvals []GrantApproval `json:"approvals"`
}

// GrantApproval is one stored human passkey assertion presented to the
// operator (the operator issues only for human passkey signatures).
type GrantApproval struct {
	CredentialID      string `json:"credential_id"`
	ClientDataJSON    string `json:"client_data_json"`
	AuthenticatorData string `json:"authenticator_data"`
	Signature         string `json:"signature"`
}

// AccessGrantStatus is the operator's status of an AccessGrant (matches the
// operator's type: Unix-seconds timestamps, sealed token as base64).
type AccessGrantStatus struct {
	Phase          string `json:"phase"` // "Issued", "Rejected" or "Expired" (absent: none yet)
	Reason         string `json:"reason,omitempty"`
	Message        string `json:"message,omitempty"` // the operator's words for Reason (newer operators set it for unsupported_grant_version only)
	GrantDigest    string `json:"grantDigest,omitempty"`
	Namespace      string `json:"namespace,omitempty"`
	ServiceAccount string `json:"serviceAccount,omitempty"`
	IssuedAt       int64  `json:"issuedAt,omitempty"`    // Unix seconds
	ExpiresAt      int64  `json:"expiresAt,omitempty"`   // Unix seconds
	SealedToken    string `json:"sealedToken,omitempty"` // standard base64
}

// CreateAccessGrant creates the AccessGrant for a request; a 409 (already
// exists) counts as success.
func CreateAccessGrant(ctx context.Context, apiServer string, rt http.RoundTripper, token string, ag *AccessGrant) error {
	_, err := Call(ctx, apiServer, rt, token, http.MethodPost,
		accessGrantPath(ag.Metadata.Name), ag, nil)
	if err != nil && IsConflict(err) {
		return nil
	}
	return err
}

// GetAccessGrant reads the AccessGrant (its status in particular). A 404 is
// returned as an error via IsNotFound.
func GetAccessGrant(ctx context.Context, apiServer string, rt http.RoundTripper, token, name string) (*AccessGrant, error) {
	var out AccessGrant
	_, err := Call(ctx, apiServer, rt, token, http.MethodGet, accessGrantPath(name), nil, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteAccessGrant deletes the AccessGrant so the cluster garbage-collects
// the rest; 404 counts as success.
func DeleteAccessGrant(ctx context.Context, apiServer string, rt http.RoundTripper, token, name string) error {
	_, err := Call(ctx, apiServer, rt, token, http.MethodDelete, accessGrantPath(name), nil, nil)
	if err != nil && IsNotFound(err) {
		return nil
	}
	return err
}

// accessGrantPath is the path of one AccessGrant in the aja.dev API group.
func accessGrantPath(name string) string {
	return "/apis/aja.dev/v1alpha1/accessgrants/" + name
}

// ListAccessGrants lists every AccessGrant (cluster-scoped). The caller
// filters by name: AccessGrants carry no aja label.
func ListAccessGrants(ctx context.Context, apiServer string, rt http.RoundTripper, token string) (*ListResponse, error) {
	var out ListResponse
	_, err := Call(ctx, apiServer, rt, token, http.MethodGet, "/apis/aja.dev/v1alpha1/accessgrants", nil, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// IsConflict reports whether err is a 409 from the API server.
func IsConflict(err error) bool {
	var re *RequestError
	return errors.As(err, &re) && re.Status == http.StatusConflict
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
