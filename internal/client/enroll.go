package client

// Enrolling a normal agent (0.5.0): `aja enroll`. The client makes the
// agent's own token, writes it to a file of mode 0600 before it sends
// anything, then asks the server to enrol the agent. A person approves the
// join. The token is never printed.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/ajahq/aja/internal/keystore"
)

// EnrollOptions are the inputs of Enroll.
type EnrollOptions struct {
	Server      string
	Name        string
	Description string
	Labels      []string
	// Root is the directory the agent's files go under (default
	// ~/.aja-poc/agents); the agent gets a directory of its name in it.
	Root string
}

// EnrollResult is what a successful enrolment request leaves behind.
type EnrollResult struct {
	ID        string
	Status    string
	Server    string
	Dir       string
	TokenFile string
	// RequestPage is the page where an owner approves the join.
	RequestPage string
	token       string
}

// Enroll makes the token file, sends the enrolment request and returns the
// enrolment id. It refuses to overwrite an existing token file. When the
// server refuses the request, the token file is removed again, so a retry
// starts clean.
func Enroll(ctx context.Context, hc *http.Client, o EnrollOptions) (*EnrollResult, error) {
	base, err := BaseURL(o.Server)
	if err != nil {
		return nil, err
	}
	if !agentNameOK(o.Name) {
		return nil, errors.New("the agent name must be 1 to 32 characters: lower-case letters, digits and -, starting with a letter")
	}
	if o.Description == "" {
		return nil, errors.New("a description is required")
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
	} else if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	dir := filepath.Join(root, o.Name)
	if err := keystore.EnsureDir(dir); err != nil {
		return nil, fmt.Errorf("agent directory: %w", err)
	}
	tokenFile := filepath.Join(dir, "token")
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	token := hex.EncodeToString(raw[:])
	created, err := keystore.WriteNew(tokenFile, []byte(token+"\n"))
	if err != nil {
		return nil, err
	}
	if !created {
		return nil, fmt.Errorf("%s already exists: aja does not overwrite a token file. Choose another name, or remove the file if you are sure it is not in use", tokenFile)
	}
	sum := sha256.Sum256([]byte(token))
	labels := o.Labels
	if labels == nil {
		labels = []string{}
	}
	body, _ := json.Marshal(map[string]any{
		"name": o.Name, "description": o.Description, "labels": labels,
		"token": token, "token_sha256": hex.EncodeToString(sum[:]),
	})
	var out struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if err := poolCall(ctx, hc, "POST", base+"/api/agents/enroll", body, &out); err != nil {
		os.Remove(tokenFile)
		return nil, err
	}
	// agent.json lets later commands find the server from AJA_TOKEN_FILE.
	meta, _ := json.Marshal(map[string]any{"name": o.Name, "server": base, "enrollment_id": out.ID})
	if err := WriteFileAtomic(filepath.Join(dir, "agent.json"), append(meta, '\n'), 0o600); err != nil {
		return nil, fmt.Errorf("the server accepted enrolment %s but agent.json could not be saved: %w", out.ID, err)
	}
	return &EnrollResult{ID: out.ID, Status: out.Status, Server: base, Dir: dir, TokenFile: tokenFile,
		RequestPage: base + "/agents#waiting", token: token}, nil
}

// EnrollTerminalError says the enrolment ended without approval.
type EnrollTerminalError struct{ Status string }

func (e *EnrollTerminalError) Error() string {
	switch e.Status {
	case "denied":
		return "the owner refused the enrolment"
	case "expired":
		return "nobody decided within 24 hours: the enrolment expired. Run aja enroll again"
	}
	return "the enrolment ended with status " + SanitizeText(e.Status)
}

// WaitEnroll polls the enrolment until it is no longer pending. It returns
// nil when approved, an *EnrollTerminalError for denied, expired or any
// other end state, and ctx's error when ctx ends first.
func WaitEnroll(ctx context.Context, hc *http.Client, r *EnrollResult, every time.Duration) error {
	if hc == nil {
		hc = NewHTTPClient(15 * time.Second)
	}
	for {
		var st struct {
			Status string `json:"status"`
		}
		err := Do(hc, r.token, r.Server, "GET", "/api/agents/enroll/"+r.ID, ctx, nil, &st)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// A short network or server fault does not end the wait.
			var re *RequestError
			if errors.As(err, &re) && re.StatusCode >= 400 && re.StatusCode < 500 && re.StatusCode != 429 {
				return err
			}
		} else {
			switch st.Status {
			case "approved":
				return nil
			case "pending":
			default:
				return &EnrollTerminalError{Status: st.Status}
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(every):
		}
	}
}
