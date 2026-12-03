package server

import (
	"encoding/json"
	"os"
)

// stateApproval is one recorded approval of a request as stored in the state
// file (the approvals list is persisted so it survives a
// server restart).
type stateApproval struct {
	Person  string `json:"person"`
	Passkey string `json:"passkey"`
	At      int64  `json:"at"`
	// ViaCharter is the ID of the charter whose supervisor granted this
	// approval through the charter path; empty otherwise.
	ViaCharter string `json:"via_charter,omitempty"`
	// AgentInst: see requestApproval.
	AgentInst string `json:"agent_inst,omitempty"`
}

// stateAssertion is the exact WebAuthn assertion a person used to approve a
// request on an operator-mode cluster (the operator issues only for
// human passkey signatures, and the assertion must be presented to it). Not
// stored for direct clusters.
type stateAssertion struct {
	CredentialID      string `json:"credential_id"`
	ClientDataJSON    string `json:"client_data_json"`
	AuthenticatorData string `json:"authenticator_data"`
	Signature         string `json:"signature"`
}

// stateRequirement is one stored requirement of a request (
// the requirement as evaluated at submission, so approvals are checked
// against the policy the request was made under, never the current one).
type stateRequirement struct {
	Rule      string   `json:"rule"`
	Approvers []string `json:"approvers"`
	Approvals int      `json:"approvals"`
}

// stateRequest is one request as stored in the state file. SSH and K8s
// requests share this shape: the grant bytes identify the connector (version
// "aja-poc/2" vs "aja-poc/k8s/2"). For K8s requests AgentPub is the literal
// string "k8s" (there is no SSH public key), and the token is never stored.
type stateRequest struct {
	GrantJSON []byte `json:"grant_json"`
	AgentPub  string `json:"agent_public_key"`
	AgentName string `json:"agent_name"`
	// CharterID is the charter of the worker that submitted the request.
	CharterID string `json:"charter_id,omitempty"`
	// AgentInst is the agent instance that submitted the request (an
	// enrolled agent's enrollment ID, "config:<fingerprint>", the legacy "config" or "charter:<id>").
	AgentInst string `json:"agent_inst,omitempty"`
	// SourceIP and Client are where the request came from (client IP and
	// the client version header): evidence, shown to admins.
	SourceIP string `json:"source_ip,omitempty"`
	Client   string `json:"client,omitempty"`
	// SourcePeer is the address that opened the connection (the proxy).
	SourcePeer string `json:"source_peer,omitempty"`
	// Labels are the agent's labels when it made the request.
	Labels []string `json:"labels,omitempty"`
	State  string   `json:"state"`
	// Cluster is the cluster a K8s request belongs to (carried
	// through the state file so the cleanup after a restart can resolve
	// the cluster and delete the ServiceAccount, Role and RoleBinding).
	Cluster       string              `json:"cluster,omitempty"`
	PolicyVersion int                 `json:"policy_version,omitempty"`
	Requirements  *[]stateRequirement `json:"requirements,omitempty"`
	Certificate   *string             `json:"certificate,omitempty"`
	KnownHosts    *[]string           `json:"known_hosts,omitempty"`
	Address       *string             `json:"address,omitempty"`
	Principal     *string             `json:"principal,omitempty"`
	ValidBefore   *string             `json:"valid_before,omitempty"`
	DecidedBy     *string             `json:"decided_by,omitempty"`
	DecidedAt     *int64              `json:"decided_at,omitempty"`
	Cleaned       *bool               `json:"cleaned,omitempty"`
	Approvals     *[]stateApproval    `json:"approvals,omitempty"`
	CancelReason  *string             `json:"cancel_reason,omitempty"`
	// Assertions is one exact assertion per approval (operator-mode
	// clusters only).
	Assertions *[]stateAssertion `json:"assertions,omitempty"`
	// SealedToken is the operator-issued sealed token, standard base64
	// (operator-mode clusters only): persisted because it is not a
	// plaintext secret (only the agent's recipient key can open it).
	SealedToken *string `json:"sealed_token,omitempty"`
	// OpIssued records that the operator issued the grant (operator-mode
	// clusters only); it outlives the sealed token, which is cleared at
	// expiry.
	OpIssued *bool `json:"op_issued,omitempty"`
	// OpGrantCreatedAt is when the AccessGrant was created (RFC 3339), the
	// basis of the operator timeout; it survives a restart.
	OpGrantCreatedAt *string `json:"op_grant_created_at,omitempty"`
	// SealedCredentials is the AWS session credentials sealed to the
	// agent's recipient key, standard base64 (AWS requests only).
	SealedCredentials *string `json:"sealed_credentials,omitempty"`
	// FailError is the stored failure error of a failed request:
	// the operator failure code (operator_rejected:<reason>,
	// operator_timeout) for operator-mode requests; "k8s_error" is the
	// default and never stored.
	FailError *string `json:"fail_error,omitempty"`
	// FailDetail is the operator's message for an
	// operator_rejected:unsupported_grant_version failure.
	FailDetail *string `json:"fail_detail,omitempty"`
}

// stateStanding is one standing approval as stored in the state file.
type stateStanding struct {
	ID            string          `json:"id"`
	Agent         string          `json:"agent"`
	AgentInst     string          `json:"agent_inst,omitempty"`
	Kind          string          `json:"kind"`
	Scope         json.RawMessage `json:"scope"`
	MaxTTLSeconds int             `json:"max_ttl_seconds"`
	Rules         []string        `json:"rules"`
	PolicyVersion int             `json:"policy_version"`
	ApprovedBy    *standingBy     `json:"approved_by"`
	CreatedAt     int64           `json:"created_at"`
	ExpiresAt     int64           `json:"expires_at"`
	Uses          int             `json:"uses"`
}

// stateCharter is one charter as stored in the state file.
type stateCharter struct {
	ID         string `json:"id"`
	Supervisor string `json:"supervisor"`
	// SupervisorInst is the supervisor's incarnation when it asked.
	SupervisorInst string          `json:"supervisor_inst,omitempty"`
	Rules          []string        `json:"rules"`
	MaxWorkers     int             `json:"max_workers"`
	CreatedAt      int64           `json:"created_at"`
	ExpiresAt      int64           `json:"expires_at"`
	PolicyVersion  int             `json:"policy_version"`
	Reason         string          `json:"reason"`
	State          string          `json:"state"`
	RevokedBy      *string         `json:"revoked_by,omitempty"`
	ApprovedBy     *charterBy      `json:"approved_by,omitempty"`
	DeniedBy       *charterBy      `json:"denied_by,omitempty"`
	Bytes          json.RawMessage `json:"bytes"`
	Workers        []workerEntry   `json:"workers,omitempty"`
}

// stateNotify is one person's personal ntfy channel as stored in the state
// file, keyed by person name in stateDoc.Notify.
type stateNotify struct {
	Server string `json:"server"`
	Topic  string `json:"topic"`
	Token  string `json:"token,omitempty"`
}

// stateEnrollment is one agent enrollment request as stored in the state
// file. Document is the exact canonical enrollment document that
// the owner's passkey signed; it is never re-marshalled. The token is never
// stored: only its SHA-256.
type stateEnrollment struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	TokenSHA256 string          `json:"token_sha256"`
	ApproverKey string          `json:"approver_key,omitempty"`
	IP          string          `json:"ip"`
	RequestedAt int64           `json:"requested_at"`
	ExpiresAt   int64           `json:"expires_at"`
	State       string          `json:"state"`
	DecidedBy   string          `json:"decided_by,omitempty"`
	DecidedAt   int64           `json:"decided_at,omitempty"`
	Assertion   *stateAssertion `json:"assertion,omitempty"`
	Document    json.RawMessage `json:"document,omitempty"`
	// Labels are the labels the agent asked for in its join request; they
	// are part of the signed Document.
	Labels []string `json:"labels,omitempty"`
}

// stateEnrolledAgent is one agent enrolled through the enrollment flow,
// as stored in the state file: the agent the owner approved. Only
// the SHA-256 of the agent's token is stored, never the token.
type stateEnrolledAgent struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	TokenSHA256 string `json:"token_sha256"`
	ApproverKey string `json:"approver_key,omitempty"`
	ApprovedBy  string `json:"approved_by"`
	ApprovedAt  int64  `json:"approved_at"`
	// EnrollmentID is the ID of the enrollment that produced this agent:
	// unique to this agent instance, binding the remove signature
	// to the exact enrollment.
	EnrollmentID string          `json:"enrollment_id,omitempty"`
	Assertion    *stateAssertion `json:"assertion,omitempty"`
	// Suspended is the suspension record: who suspended the agent,
	// when (unix seconds) and the stated reason; nil while the agent is
	// active.
	Suspended *stateSuspension `json:"suspended,omitempty"`
	// DisplayName is the display name; empty means "use the name".
	DisplayName string `json:"display_name,omitempty"`
	// Labels are the agent's labels (0.3.13), sorted. LabelsRev counts the
	// owner's label changes (0 for the labels of the join), so a signed change
	// cannot be replayed. LabelsSource says where the set came from: "join"
	// (the owner approved the join request), "owner" (a later passkey-signed
	// edit); 0.3.14 pools set "pool:<name>" at join.
	Labels       []string `json:"labels,omitempty"`
	LabelsRev    int64    `json:"labels_rev,omitempty"`
	LabelsSource string   `json:"labels_source,omitempty"`
	// Pool agents (0.3.14): the pool the agent joined, the pool id, the id
	// of the fleet key that admitted it, the agent's own public key (base64)
	// and its incarnation ("key:<key id>"), and when it is removed by itself
	// (unix seconds, 0 for never). Empty for every other agent.
	Pool       string `json:"pool,omitempty"`
	PoolID     string `json:"pool_id,omitempty"`
	FleetKeyID string `json:"fleet_key_id,omitempty"`
	AgentKey   string `json:"agent_key,omitempty"`
	Inst       string `json:"inst,omitempty"`
	ExpiresAt  int64  `json:"expires_at,omitempty"`
}

// stateSuspension is the stored record of a suspended agent: the
// suspension is kept in the state file, so it survives a restart and the
// suspended agent's token is refused after the restart as well.
type stateSuspension struct {
	By     string `json:"by"`
	At     int64  `json:"at"`
	Reason string `json:"reason"`
	// ID is a random 128-bit id of this one suspension. The resume document
	// carries it, so a resume signature is single-use: a later suspension of
	// the same agent, even in the same second, has another id. A record
	// loaded from an older state file has none and gets one at load.
	ID string `json:"id,omitempty"`
}

// stateRemovedAgent is the tombstone of a removed enrolled agent: the record
// that lets the Agents page keep showing the agent under Inactive after
// Remove deleted the enrolled record. It holds no secret (no token hash, no
// key, no assertion). The server keeps the newest removedAgentsCap of them.
type stateRemovedAgent struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name,omitempty"`
	Description string `json:"description,omitempty"`
	// AgentInst is the agent instance that was removed ("enrolled:<id>"),
	// the same value the requests of that instance carry, so the old
	// instance and a later re-enrolment under the same name stay apart.
	AgentInst string `json:"agent_inst"`
	JoinedAt  int64  `json:"joined_at,omitempty"`
	RemovedAt int64  `json:"removed_at"`
	RemovedBy string `json:"removed_by"`
	Reason    string `json:"reason,omitempty"`
	// Pool is the pool the removed agent had joined (0.3.14).
	Pool string `json:"pool,omitempty"`
}

// stateDoc is the whole state file: one JSON document with all requests and
// the standing approvals and charters.
type stateDoc struct {
	Requests map[string]*stateRequest `json:"requests"`
	Standing []*stateStanding         `json:"standing,omitempty"`
	Charters []*stateCharter          `json:"charters,omitempty"`
	Notify   map[string]*stateNotify  `json:"notify,omitempty"`
	// Enrollments are the agent enrollment requests and their decisions;
	// EnrolledAgents are the agents the owners enrolled.
	Enrollments    []*stateEnrollment    `json:"enrollments,omitempty"`
	EnrolledAgents []*stateEnrolledAgent `json:"enrolled_agents,omitempty"`
	// LastSeen is the time (RFC 3339) of each agent's most recent
	// authenticated call (kept in memory and in the state file), by
	// agent name.
	LastSeen map[string]string `json:"last_seen,omitempty"`
	// SuspendedConfigAgents are the suspensions of config agents:
	// suspending a config agent does not edit the config, so the suspension
	// record lives here, in the state file, and survives a restart.
	SuspendedConfigAgents []*stateConfigAgentSuspension `json:"suspended_config_agents,omitempty"`
	// RemovedAgents are the tombstones of the removed enrolled agents, oldest
	// first (the newest removedAgentsCap are kept).
	RemovedAgents []*stateRemovedAgent `json:"removed_agents,omitempty"`
	// OwnerBaselineVersion is the version of the owner baseline:
	// the last policy an owner signed (or the policy in force when there is
	// none yet). Every proposal is compared with that policy too, so a
	// weakening cannot be split across proposals. It is absent (zero) in the
	// state files written by an older version.
	OwnerBaselineVersion int `json:"owner_baseline_version,omitempty"`
	// Pause is the site-wide pause of new requests: absent while
	// aja accepts new requests. It is kept in the state file, so a restart
	// does not lift the pause.
	Pause *statePause `json:"pause,omitempty"`
	// PauseRev counts the pauses and resumes so far. The passkey documents of
	// a pause and a resume carry the current value, so a signed document
	// works for one transition only and cannot be replayed later.
	PauseRev int `json:"pause_rev,omitempty"`
	// PauseUsed is the members who have used their one pause (person to the
	// unix time); an owner or admin clears an entry. Rekey is the people an
	// owner re-keyed who have no passkey yet (person to the unix time).
	PauseUsed map[string]int64 `json:"pause_used,omitempty"`
	Rekey     map[string]int64 `json:"rekey,omitempty"`
	// Pools are the agent pools (0.3.14). The private part of a fleet key is
	// never here: it is a file next to the state file (pool-keys/).
	Pools []*statePool `json:"pools,omitempty"`
	// DeletedPools are the tombstones of deleted pools: their names stay
	// reserved for ever.
	DeletedPools []*stateDeletedPool `json:"deleted_pools,omitempty"`
	// RetiredNames are the names of removed agents and people. They are
	// never used again and never capped or removed (retirednames.go).
	RetiredNames []*stateRetiredName `json:"retired_names,omitempty"`
	// SeenNames are the live config agents and passkey people, to find at
	// start the ones that were removed since. NamesSeeded says the retired
	// list was seeded from the tombstones.
	SeenNames   *stateSeenNames `json:"seen_names,omitempty"`
	NamesSeeded bool            `json:"names_seeded,omitempty"`
	// CAFingerprint and SAMLFingerprint pin the root of trust: the public
	// fingerprints of the SSH CA key and the SAML certificate in use. A start
	// with a different key is refused (keys.go). InstallID is random, made
	// once, and bound into the sealed session file.
	CAFingerprint   string `json:"ca_fingerprint,omitempty"`
	SAMLFingerprint string `json:"saml_fingerprint,omitempty"`
	InstallID       string `json:"install_id,omitempty"`
	// CARotation is the SSH CA rotation in progress (carotation.go). It is
	// absent while the phase is "steady". CAFingerprint is always the key
	// that signs now.
	CARotation *stateCARotation `json:"ca_rotation,omitempty"`
	// CAMaxExpiry is the latest expiry (unix seconds) of a certificate signed
	// by the key in use. A switch uses it to keep the old key listed.
	CAMaxExpiry int64 `json:"ca_max_expiry,omitempty"`
	// ModelVersion is the version counter of the model (the People, Targets
	// and Rules texts together): one integer, raised by every applied change
	// to any of the texts. The migration to 0.4 starts it at the policy
	// version of 0.3.
	ModelVersion int `json:"model_version,omitempty"`
	// MigratedConfig holds the fingerprint of each moved config key the
	// migration read. A later start ignores a leftover key that still holds
	// the same value (with a warning) and refuses one that was edited.
	MigratedConfig map[string]string `json:"migrated_config,omitempty"`
	// ReportLastWeek is the Monday (YYYY-MM-DD, server local time) of the
	// last week for which the weekly report push was sent or skipped. It is
	// written before the push is queued, so a restart never sends it twice.
	ReportLastWeek string `json:"report_last_week,omitempty"`
}

// statePause is the stored pause: who paused aja, when (unix seconds) and the
// stated reason.
type statePause struct {
	By     string `json:"by"`
	Since  int64  `json:"since"`
	Reason string `json:"reason"`
}

// stateConfigAgentSuspension is the stored suspension of a config agent:
// who suspended the agent, when (unix seconds) and the stated
// reason.
type stateConfigAgentSuspension struct {
	Name   string `json:"name"`
	By     string `json:"by"`
	At     int64  `json:"at"`
	Reason string `json:"reason"`
	// ID is the suspension id (see stateSuspension.ID).
	ID string `json:"id,omitempty"`
}

// loadStandings parses the standing-approvals section of the state file and
// returns them keyed by ID, dropping any that already expired (now is unix
// seconds).
func loadStandings(list []*stateStanding, now int64) map[string]*standingApproval {
	out := map[string]*standingApproval{}
	for _, st := range list {
		if st == nil || st.ID == "" || now >= st.ExpiresAt {
			continue
		}
		out[st.ID] = &standingApproval{
			ID:            st.ID,
			Agent:         st.Agent,
			AgentInst:     st.AgentInst,
			Kind:          st.Kind,
			Scope:         st.Scope,
			MaxTTLSeconds: st.MaxTTLSeconds,
			Rules:         st.Rules,
			PolicyVersion: st.PolicyVersion,
			ApprovedBy:    st.ApprovedBy,
			CreatedAt:     st.CreatedAt,
			ExpiresAt:     st.ExpiresAt,
			Uses:          st.Uses,
		}
	}
	return out
}

// loadStateDoc reads the state file (if it exists) and returns the whole
// document: the requests, the standing approvals, the charters, the personal
// ntfy prefs (empty when the section is absent, as in state files
// written by an older version) and the agent enrollments.
func loadStateDoc(path string) (*stateDoc, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &stateDoc{Requests: map[string]*stateRequest{}, Notify: map[string]*stateNotify{}}, nil
		}
		return nil, err
	}
	if len(raw) == 0 {
		return &stateDoc{Requests: map[string]*stateRequest{}, Notify: map[string]*stateNotify{}}, nil
	}
	var doc stateDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if doc.Requests == nil {
		doc.Requests = map[string]*stateRequest{}
	}
	if doc.Notify == nil {
		doc.Notify = map[string]*stateNotify{}
	}
	return &doc, nil
}

// saveStateDoc writes the whole document (the requests, the standing
// approvals, the charters, the personal ntfy prefs and the agent
// enrollments) to the state file (writeFileAtomic, 0600).
func saveStateDoc(path string, doc *stateDoc) error {
	if doc.Requests == nil {
		doc.Requests = map[string]*stateRequest{}
	}
	if doc.SuspendedConfigAgents == nil {
		doc.SuspendedConfigAgents = []*stateConfigAgentSuspension{}
	}
	return writeFileAtomic(path, doc)
}
