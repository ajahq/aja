package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/ajahq/aja/internal/grant"
)

// AuditEventRefused is the event name for a request the policy refused.
// The agent gets a message saying what to do next, and a person
// sees the refusal on the Audit page.
const AuditEventRefused = "request_refused"

// ApprovalInfo is the approval summary of a pending request. It
// is attached to the "requested" audit event and tells a webhook receiver
// which request needs a decision, who may decide it and where to load it.
// The webhook is only a nudge: the decision itself is signed over aja's
// digest (the existing HTTP flow), so a forged or replayed webhook can
// never cause an approval.
type ApprovalInfo struct {
	// RequestID is the id of the request that needs a decision.
	RequestID string `json:"request_id"`
	// Kind is the kind of the request: "ssh", "k8s" or "aws".
	Kind string `json:"kind"`
	// ExpiresAt is when the request stops being approvable (RFC 3339).
	ExpiresAt string `json:"expires_at"`
	// ApproverGroups are the approver teams of the request's requirements.
	ApproverGroups []string `json:"approver_groups"`
	// ApproverAgents are the agents that may decide the request (sorted).
	// It is empty when no agent may decide it (an operator-mode K8s
	// request or any AWS request: only a human passkey may decide those; the
	// receiver should send a person to links.page).
	ApproverAgents []string `json:"approver_agents"`
	// Links are the absolute URLs (built from public_url) a receiver needs
	// to act on the request.
	Links ApprovalLinks `json:"links"`
}

// ApprovalLinks are the absolute URLs of one pending request.
type ApprovalLinks struct {
	// Request is the URL of the request (GET /api/requests/{id}).
	Request string `json:"request"`
	// Pending is the URL of the pending list of the receiving agent
	// (GET /api/agent/pending).
	Pending string `json:"pending"`
	// Decide is the URL of the agent decision endpoint
	// (POST /api/requests/{id}/agent-decision).
	Decide string `json:"decide"`
	// Page is the URL of the approval page (/r/{id}).
	Page string `json:"page"`
}

// AuditEvent is one line of the audit file.
type AuditEvent struct {
	Time  time.Time `json:"time"`
	Event string    `json:"event"`
	ID    string    `json:"id"`
	Agent string    `json:"agent"`
	// AgentInst is the incarnation of the agent at the time of the event
	// (see incarnation.go): it tells apart two agents that used the same
	// name. Empty for an event without an agent and for events written
	// before 0.3.12.
	AgentInst string `json:"agent_inst,omitempty"`
	// PersonInst is the incarnation of the deciding agent when the person
	// of the event is an agent ("agent:<name>", agent decisions only).
	PersonInst     string          `json:"person_inst,omitempty"`
	Kind           string          `json:"kind,omitempty"`    // "ssh" or "k8s"
	Cluster        string          `json:"cluster,omitempty"` // K8s only
	Namespace      string          `json:"namespace,omitempty"`
	Rules          []grant.K8sRule `json:"rules,omitempty"` // K8s only, as validated
	AWS            *auditAWS       `json:"aws,omitempty"`   // AWS only; no secrets
	Host           string          `json:"host"`
	Login          string          `json:"login"`
	Principal      string          `json:"principal"`
	Command        string          `json:"command"`
	TTLSeconds     int             `json:"ttl_seconds"`
	Person         *string         `json:"person,omitempty"`
	CredentialName *string         `json:"credential_name,omitempty"`
	Error          *string         `json:"error,omitempty"`
	// Reason says why a "cleaned" event happened when it was not the
	// request's own expiry ("orphan": access aja's state does not know
	// about).
	Reason *string `json:"reason,omitempty"`
	// Rule is the allow rule that pre-approved the request (event
	// "auto_approved" only).
	Rule *string `json:"rule,omitempty"`
	// PolicyVersion is the policy version the request was evaluated under
	// (event "auto_approved" only).
	PolicyVersion *int `json:"policy_version,omitempty"`
	// Error is a machine-readable code for a failed or revoked event. It is
	// also set for standing_revoked (e.g. "policy_changed").
	// Count is the number of workers on the charter (event
	// "workers_revoked" only).
	Count *int `json:"count,omitempty"`
	// ViaCharter is the charter of a supervisor's charter approval (event
	// "approval_recorded" or "approved" only).
	ViaCharter *string `json:"via_charter,omitempty"`
	// IP is the IP of the client that made the agent call (a request, a
	// charter, a worker, an agent decision or a join). It is
	// evidence, not identity, and only admins see it.
	IP *string `json:"ip,omitempty"`
	// Peer is the address that opened the connection (a proxy, when there
	// is one) next to IP; admins only.
	Peer *string `json:"peer,omitempty"`
	// Client is the client version the agent call sent (header
	// X-Aja-Client), cleaned: printable ASCII, 80 characters at most. Only
	// admins see it.
	Client string `json:"client,omitempty"`
	// TokenFingerprint is the first 12 hex characters of the SHA-256 of an
	// agent's token (event "agent_enroll_requested" only). The
	// token itself is never logged.
	TokenFingerprint *string `json:"token_fingerprint,omitempty"`
	// Fingerprint is the public fingerprint of a generated key (event
	// "key_generated" only; never key bytes).
	Fingerprint string `json:"fingerprint,omitempty"`
	// OldFingerprint is the other key of a CA rotation event ("ca_rotation_*"):
	// the key in use before a stage or a cancel, the retiring key at a switch,
	// the dropped key at completion.
	OldFingerprint string `json:"old_fingerprint,omitempty"`
	// Approval is the approval summary of a pending request (event
	// "requested" only): who may decide it and where to load it.
	// It is nil for every other event (an auto-approved or refused request
	// has no approval to make).
	Approval *ApprovalInfo `json:"approval,omitempty"`
	// Webhook names the webhook of a site_webhook_* event (set in Site
	// settings): its name and format. Never its URL.
	Webhook *auditWebhook `json:"webhook,omitempty"`
	// PausedBy is the person who paused aja (event "site_resumed" only).
	PausedBy *string `json:"paused_by,omitempty"`
	// Rev is the pause revision the person signed (events "site_paused" and
	// "site_resumed" only): it ties a resume to the pause it ends.
	Rev *int `json:"rev,omitempty"`
	// StoredCounter and SeenCounter are the passkey's stored WebAuthn
	// signature counter and the one the assertion presented (event
	// "passkey_counter_regressed" only).
	StoredCounter *uint32 `json:"stored_counter,omitempty"`
	SeenCounter   *uint32 `json:"seen_counter,omitempty"`
	// Recent is true on a "passkey_counter_regressed" event when the stored
	// counter was accepted within the last 30 seconds: probably two approvals
	// in flight from one key, not a clone.
	Recent *bool `json:"recent,omitempty"`
	// Labels are the labels the agent had when the request was made (request
	// events), or the new label set (event "agent_labels_changed", where
	// LabelsOld is the set before). A pointer, so an empty new set is still
	// written as [].
	Labels    *[]string `json:"labels,omitempty"`
	LabelsOld *[]string `json:"labels_old,omitempty"`
	// Cancelled lists the requests a label change cancelled (event
	// "agent_labels_changed" only).
	Cancelled []string `json:"cancelled,omitempty"`
	// Pool is the agent pool an event is about (0.3.14): set on the events
	// of a pool agent (Append fills it from the agent's incarnation, so no
	// writer can forget it) and on the pool's own events. Via is "pool" on
	// the agent_enrolled event of a pool join; FleetKey is the id of the
	// fleet key that admitted it (never the key).
	Pool string `json:"pool,omitempty"`
	// ExportedByOwner says whether the person who exported a pool key (event
	// "pool_key_exported") was an owner: a policy change that makes a pool's
	// agents more powerful tells the owner which keys to replace.
	ExportedByOwner *bool `json:"exported_by_owner,omitempty"`
	// OwnerSigned is true on a "policy_applied" event when an owner signed
	// the change (a change that widens access needs one). It is absent when
	// no owner signed. The weekly report lists it.
	OwnerSigned *bool  `json:"owner_signed,omitempty"`
	Via         string `json:"via,omitempty"`
	// SlackUser is the Slack member ID of a "slack_linked" or "slack_unlinked"
	// event.
	SlackUser string `json:"slack_user,omitempty"`
	FleetKey  string `json:"fleet_key,omitempty"`
}

// auditWebhook is the webhook an audit event is about.
type auditWebhook struct {
	Name   string `json:"name"`
	Format string `json:"format"`
}

// Audit appends one JSON line per event to the audit file. It never receives
// tokens, assertions or certificates: only the fields above, which never
// hold them.
type Audit struct {
	mu   sync.Mutex
	path string
	// skipped is the number of undecodable lines counted by the most recent
	// ReadAll.
	skipped int
	// publisher, when set (SetPublisher), is called after each successful
	// write, under a.mu so the order of the webhooks is the order of the
	// file, with the event including its final Time. It must not
	// block.
	publisher func(AuditEvent)
	// poolOf, when set, names the pool of an agent incarnation ("" for an
	// agent that is in no pool). It runs under a.mu and takes only its own
	// leaf lock, never Server.mu.
	poolOf func(inst string) string
	// observer, when set, is told each event after it is written (the
	// metrics counters). It must not block.
	observer func(AuditEvent)
	// fatal, when set, is called when an event could not be written and
	// synced: an operation must never succeed without its audit record, so
	// the server stops (fatalState). It runs under a.mu; Append still returns
	// the error when fatal returns (tests).
	fatal func(err error)
	// fence, when set, is called before each write: it stops the process
	// when another instance took over the state directory.
	fence func()
}

// SetPoolLookup sets the lookup Append uses to stamp the pool on the events
// of a pool agent.
func (a *Audit) SetPoolLookup(f func(inst string) string) {
	a.mu.Lock()
	a.poolOf = f
	a.mu.Unlock()
}

// SetPublisher sets the optional webhook publisher. Append calls it
// after a successful write, under the mutex, with the event including its
// final Time. It must not block.
func (a *Audit) SetPublisher(p func(AuditEvent)) {
	a.publisher = p
}

// NewAudit creates the audit file (if it does not exist) for appending.
func NewAudit(path string) (*Audit, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0600)
	if err != nil {
		return nil, err
	}
	if err := terminateTornLine(f); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return &Audit{path: path}, nil
}

// terminateTornLine ends a last line that has no newline. A crash in the
// middle of a write, or a copy of the file made while aja wrote to it (a
// backup), leaves such a fragment. Without this, the next event would be
// appended to the fragment, and the reader would skip both. With it, the
// fragment stays a line of its own: the reader skips it and counts it.
func terminateTornLine(f *os.File) error {
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if fi.Size() == 0 {
		return nil
	}
	var last [1]byte
	if _, err := f.ReadAt(last[:], fi.Size()-1); err != nil {
		return err
	}
	if last[0] == '\n' {
		return nil
	}
	if _, err := f.Write([]byte("\n")); err != nil {
		return err
	}
	return f.Sync()
}

// Append writes one event as a single JSON line and syncs the file. A
// failure is fatal for the process (see Audit.fatal), for every caller,
// including those that ignore the returned error.
func (a *Audit) Append(ev AuditEvent) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fence != nil {
		a.fence()
	}
	if err := a.appendLocked(ev); err != nil {
		if a.fatal != nil {
			a.fatal(err)
		}
		return err
	}
	return nil
}

func (a *Audit) appendLocked(ev AuditEvent) error {
	// The time is taken under the mutex, so the order of the lines is the
	// order of the times.
	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}
	if ev.Pool == "" && ev.AgentInst != "" && a.poolOf != nil {
		ev.Pool = a.poolOf(ev.AgentInst)
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(a.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err = f.Write(append(b, '\n')); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if a.publisher != nil {
		a.publisher(ev)
	}
	if a.observer != nil {
		a.observer(ev)
	}
	return nil
}

// Path returns the configured audit file path.
func (a *Audit) Path() string { return a.path }

// ReadAll reads the whole audit file and decodes each non-blank line into
// an AuditEvent, in file order, with the event's line number in the file as
// its Seq (a stable position: other events may be appended between reads,
// and corrupt lines keep the following events' seqs). A line that fails to
// decode is counted in a.skipped and its Seq is not reused. A missing file
// is not an error (it yields zero events).
func (a *Audit) ReadAll() ([]auditEventOut, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	data, err := os.ReadFile(a.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []auditEventOut{}, nil
		}
		return nil, err
	}
	var out []auditEventOut
	a.skipped = 0
	for seq, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ev AuditEvent
		if jerr := json.Unmarshal([]byte(line), &ev); jerr != nil {
			a.skipped++
			continue
		}
		out = append(out, auditEventOut{AuditEvent: ev, Seq: seq})
	}
	return out, nil
}

// pauseScanLimit is how much of the end of the audit log lastPauseAuditEvent
// reads at most.
const pauseScanLimit = 64 << 20

// lastPauseAuditEvent returns the last "site_paused" or "site_resumed" event
// of the audit file, or nil when there is none (or the file cannot be read).
// It reads the file backwards in blocks, so a long log costs only the part
// after the last pause or resume.
func lastPauseAuditEvent(path string) *AuditEvent {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil
	}
	const block = 256 << 10
	off := st.Size()
	end := off
	var carry []byte
	for off > 0 && end-off < pauseScanLimit {
		n := int64(block)
		if off < n {
			n = off
		}
		off -= n
		buf := make([]byte, n)
		if _, err := f.ReadAt(buf, off); err != nil {
			return nil
		}
		buf = append(buf, carry...)
		// The first piece may be the end of a line that starts in the
		// earlier block: keep it for the next round (unless this is the
		// start of the file).
		lines := bytes.Split(buf, []byte{'\n'})
		start := 1
		if off == 0 {
			start = 0
		}
		for i := len(lines) - 1; i >= start; i-- {
			l := lines[i]
			if !bytes.Contains(l, []byte(`"site_paused"`)) && !bytes.Contains(l, []byte(`"site_resumed"`)) {
				continue
			}
			var ev AuditEvent
			if json.Unmarshal(l, &ev) == nil && (ev.Event == "site_paused" || ev.Event == "site_resumed") {
				return &ev
			}
		}
		if start == 1 {
			carry = lines[0]
		} else {
			carry = nil
		}
	}
	return nil
}
