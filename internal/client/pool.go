package client

// Joining an agent pool (0.3.14): `aja join --pool`. The client makes the
// agent's own ed25519 key pair and its own bearer token, asks the server for a
// nonce, signs the join with the fleet key and with its own key, and stores
// the credential in a directory of mode 0700. The fleet key file is read, never
// copied, printed or logged. The fleet key is used for the join only: every
// later call is made with the agent's own token, like any enrolled agent.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ajahq/aja/internal/keystore"
	"github.com/ajahq/aja/internal/poolproto"
)

// PoolJoinOptions are the inputs of PoolJoin.
type PoolJoinOptions struct {
	// KeyFile is the path of the exported fleet key file.
	KeyFile string
	// Server is the aja URL; empty means the URL in the key file.
	Server      string
	Description string
	// AllowServerMismatch lets Server name another host than the key file's
	// url. The join is then signed for Server's URL. Without it a different
	// host is refused, so a fleet key is not sent to a server it was not
	// exported for.
	AllowServerMismatch bool
	Labels              []string
	// Root is the directory the agent's files go under (default
	// ~/.aja-poc/agents); the agent gets a directory of its name in it.
	Root string
}

// PoolJoinResult is what a successful join leaves behind.
type PoolJoinResult struct {
	Name      string
	Inst      string
	Pool      string
	Labels    []string
	ExpiresAt int64
	Dir       string
	TokenFile string
	// Server is the base URL the agent joined (and will call).
	Server string
	// Token is the agent's bearer token. Print it only when the person asked.
	Token string
}

// AgentsRoot returns ~/.aja-poc/agents, creating it with mode 0700.
func AgentsRoot() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	root := filepath.Join(home, ".aja-poc", "agents")
	if err := keystore.EnsureDir(root); err != nil {
		return "", fmt.Errorf("agents directory: %w", err)
	}
	return root, nil
}

// ReadFleetKey reads and checks a fleet key file. It refuses a file that
// other users can read: the file is a secret.
func ReadFleetKey(path string) (*poolproto.KeyFile, ed25519.PrivateKey, error) {
	if err := keystore.CheckKeyFile(path); err != nil {
		return nil, nil, fmt.Errorf("fleet key file: %w (it must be a regular file you own with mode 600: run chmod 600 on it)", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var kf poolproto.KeyFile
	if err := json.Unmarshal(raw, &kf); err != nil || kf.Format != poolproto.KeyFileFormat {
		return nil, nil, errors.New("not an aja fleet key file")
	}
	priv, err := poolproto.PrivateFromSeed(kf.PrivateKey)
	if err != nil {
		return nil, nil, errors.New("the fleet key file holds no valid key")
	}
	if poolproto.KeyID(priv.Public().(ed25519.PublicKey)) != kf.KeyID {
		return nil, nil, errors.New("the fleet key file is damaged (key id does not match)")
	}
	return &kf, priv, nil
}

// PoolJoin joins the pool of the key file and stores the credential.
func PoolJoin(ctx context.Context, hc *http.Client, o PoolJoinOptions) (*PoolJoinResult, error) {
	kf, fleet, err := ReadFleetKey(o.KeyFile)
	if err != nil {
		return nil, err
	}
	server := o.Server
	if server == "" {
		server = kf.URL
	}
	base, err := BaseURL(server)
	if err != nil {
		return nil, err
	}
	signURL := kf.URL
	if o.Server != "" {
		want, werr := BaseURL(kf.URL)
		if werr != nil || !sameOrigin(base, want) {
			if !o.AllowServerMismatch {
				return nil, fmt.Errorf("the fleet key file is for %s, not %s: use the server it was exported for, or --allow-server-mismatch to sign for %s", kf.URL, base, base)
			}
			signURL = base
		}
	}
	if hc == nil {
		hc = NewHTTPClient(15 * time.Second)
	} else {
		hc = noRedirects(hc)
	}
	root := o.Root
	if root == "" {
		if root, err = AgentsRoot(); err != nil {
			return nil, err
		}
	} else if err := os.MkdirAll(root, 0700); err != nil {
		return nil, err
	}

	// The agent's own key and token, before anything is sent. They are kept
	// in a pending directory, which is renamed to the agent's name once the
	// server has given one, so a failed join leaves nothing behind.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	var rawTok [32]byte
	if _, err := rand.Read(rawTok[:]); err != nil {
		return nil, err
	}
	token := hex.EncodeToString(rawTok[:])
	sum := sha256.Sum256([]byte(token))
	tmp, err := os.MkdirTemp(root, ".pending-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	if err := os.Chmod(tmp, 0700); err != nil {
		return nil, err
	}
	if err := WriteFileAtomic(filepath.Join(tmp, "token"), []byte(token+"\n"), 0600); err != nil {
		return nil, err
	}
	// The agent's private key is not stored: it signs the join and nothing
	// reads it afterwards (later calls use the token), and a secret that is
	// kept for nothing is a liability.

	var ch struct {
		Nonce string `json:"nonce"`
	}
	if err := poolCall(ctx, hc, "GET", base+"/api/pools/challenge?pool="+url.QueryEscape(kf.Pool), nil, &ch); err != nil {
		return nil, err
	}
	labels := append([]string{}, o.Labels...)
	sort.Strings(labels)
	doc := poolproto.JoinDoc{URL: signURL, Pool: kf.Pool, FleetKeyID: kf.KeyID, Nonce: ch.Nonce,
		AgentKey: poolproto.EncodeKey(pub), TokenSHA256: hex.EncodeToString(sum[:]), Description: o.Description,
		Labels: labels}.Bytes()
	body, _ := json.Marshal(map[string]any{
		"pool": kf.Pool, "nonce": ch.Nonce, "fleet_key_id": kf.KeyID, "agent_key": poolproto.EncodeKey(pub),
		"token_sha256": hex.EncodeToString(sum[:]), "description": o.Description, "labels": labels, "url": signURL,
		"fleet_sig": poolproto.Sign(fleet, poolproto.RoleFleet, doc),
		"agent_sig": poolproto.Sign(priv, poolproto.RoleAgent, doc),
	})
	var out struct {
		Name      string   `json:"name"`
		Inst      string   `json:"agent_inst"`
		Pool      string   `json:"pool"`
		Labels    []string `json:"labels"`
		ExpiresAt int64    `json:"expires_at"`
	}
	if err := poolCall(ctx, hc, "POST", base+"/api/pools/join", body, &out); err != nil {
		return nil, err
	}
	if !agentNameOK(out.Name) {
		return nil, errors.New("the server returned an agent name that is not valid")
	}
	meta, _ := json.Marshal(map[string]any{"name": out.Name, "agent_inst": out.Inst, "pool": out.Pool, "server": base, "expires_at": out.ExpiresAt})
	if err := WriteFileAtomic(filepath.Join(tmp, "agent.json"), append(meta, '\n'), 0600); err != nil {
		return nil, &JoinStoreError{Name: out.Name, Err: err}
	}
	dir := filepath.Join(root, out.Name)
	if err := os.Rename(tmp, dir); err != nil {
		return nil, &JoinStoreError{Name: out.Name, Err: err}
	}
	return &PoolJoinResult{Name: out.Name, Inst: out.Inst, Pool: out.Pool, Labels: out.Labels, ExpiresAt: out.ExpiresAt,
		Dir: dir, TokenFile: filepath.Join(dir, "token"), Server: base, Token: token}, nil
}

// JoinStoreError: the server accepted the join (the agent exists under Name)
// but the credential could not be saved here. Joining again would make a
// second agent; a person must look at it.
type JoinStoreError struct {
	Name string
	Err  error
}

func (e *JoinStoreError) Error() string {
	return fmt.Sprintf("joined as %s but could not store the credential: %v", e.Name, e.Err)
}

func (e *JoinStoreError) Unwrap() error { return e.Err }

// sameOrigin reports whether two base URLs have the same scheme and host.
func sameOrigin(a, b string) bool {
	ua, err1 := url.Parse(a)
	ub, err2 := url.Parse(b)
	if err1 != nil || err2 != nil {
		return false
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) && strings.EqualFold(ua.Host, ub.Host)
}

func agentNameOK(n string) bool {
	if len(n) == 0 || len(n) > 32 {
		return false
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		if !(c >= 'a' && c <= 'z' || (i > 0 && (c >= '0' && c <= '9' || c == '-'))) {
			return false
		}
	}
	return true
}

// poolCall makes one unauthenticated call of the join endpoints.
func poolCall(ctx context.Context, hc *http.Client, method, u string, body []byte, out any) error {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, r)
	if err != nil {
		return err
	}
	req.Header.Set(ClientHeader, ClientString())
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return requestError(resp, b)
	}
	return json.Unmarshal(b, out)
}

// CheckTokenEnv refuses AJA_TOKEN and AJA_TOKEN_FILE both set (empty counts as
// unset). A stale AJA_TOKEN in a shell must not quietly beat the token file.
func CheckTokenEnv() error {
	if os.Getenv("AJA_TOKEN") != "" && os.Getenv("AJA_TOKEN_FILE") != "" {
		return errors.New("AJA_TOKEN and AJA_TOKEN_FILE are both set: please pick one (unset AJA_TOKEN to use the token file; the server and your enrollment are not the problem)")
	}
	return nil
}

// TokenFromEnv returns the agent's token: AJA_TOKEN, or the first line of the
// file AJA_TOKEN_FILE names (where `aja join --pool` leaves it). Both set is
// an error.
func TokenFromEnv() (string, error) {
	if err := CheckTokenEnv(); err != nil {
		return "", err
	}
	if t := os.Getenv("AJA_TOKEN"); t != "" {
		return t, nil
	}
	if f := os.Getenv("AJA_TOKEN_FILE"); f != "" {
		raw, err := os.ReadFile(f)
		if err != nil {
			return "", fmt.Errorf("AJA_TOKEN_FILE: %w", err)
		}
		// The token is the first line: a file may carry a trailing newline.
		first, _, _ := strings.Cut(string(raw), "\n")
		if t := strings.TrimSpace(first); t != "" {
			if fi, err := os.Stat(f); err == nil && fi.Mode().Perm()&0077 != 0 {
				fmt.Fprintf(os.Stderr, "aja: warning: %s is readable by other users: run chmod 600 on it\n", f)
			}
			return t, nil
		}
		return "", errors.New("AJA_TOKEN_FILE is empty")
	}
	return "", errors.New("AJA_TOKEN is not set")
}

// ServerFromTokenFile returns the server of the agent whose token file is
// named by AJA_TOKEN_FILE, from the agent.json that `aja join` leaves beside
// it. It is "" when AJA_TOKEN_FILE is not set, when there is no such file, or
// when the file names no server; the error is AJA_TOKEN and AJA_TOKEN_FILE both
// set. A command uses it when --server is missing.
func ServerFromTokenFile() (string, error) {
	if err := CheckTokenEnv(); err != nil {
		return "", err
	}
	f := os.Getenv("AJA_TOKEN_FILE")
	if f == "" {
		return "", nil
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(f), "agent.json"))
	if err != nil {
		return "", nil
	}
	var meta struct {
		Server string `json:"server"`
	}
	if json.Unmarshal(raw, &meta) != nil {
		return "", nil
	}
	return meta.Server, nil
}
