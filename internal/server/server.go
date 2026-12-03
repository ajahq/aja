// Package server implements aja's HTTP API and pages: the API (docs/api.md)
// plus the state file, sessions, sign-in and passkey management.
package server

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ajahq/aja/internal/secretfile"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/k8s"
	"github.com/ajahq/aja/internal/keystore"
	"github.com/ajahq/aja/internal/passkey"
	"github.com/ajahq/aja/internal/policy"

	"golang.org/x/crypto/ssh"
)

// requestState is the state of one request.
type requestState string

const (
	statePending  requestState = "pending"
	stateApproved requestState = "approved"
	stateDenied   requestState = "denied"
	stateExpired  requestState = "expired"
	stateFailed   requestState = "failed"
	// stateIssuing is an AWS request whose STS call, or a direct-mode
	// Kubernetes request whose cluster calls, are in flight (s.mu is not
	// held during them). It is persisted; at startup it becomes failed.
	stateIssuing   requestState = "issuing"
	stateCancelled requestState = "cancelled"
)

// k8sMarker is stored in agentPub for K8s requests (there is no SSH key).
const k8sMarker = "k8s"

// k8sCleanupInterval is how often the periodic cleanup goroutine runs.
const k8sCleanupInterval = 30 * time.Second

// request is one stored request with its grant and (when approved) either the
// SSH certificate or the K8s token (memory only, never persisted).
type request struct {
	grant    grant.Grant
	k8sGrant *grant.K8sGrant // set for K8s requests
	awsGrant *grant.AWSGrant // set for AWS requests
	// awsSealed is the standard base64 of the AWS session credentials
	// sealed to the agent's recipient key (AWS requests only). It is
	// persisted: only the agent's key opens it. The plaintext never
	// exists outside awsCallSTS.
	awsSealed string
	grantJSON []byte
	digest    []byte
	// operatorMode is true for requests on operator-mode clusters:
	// the grant is v3, pre-approval and standing approvals are off, and the
	// human assertions are stored on the approval records.
	operatorMode bool
	// recipientKey is the standard-base64 X25519 public key from the request
	// (operator mode only; carried in the v3 grant).
	recipientKey string
	// assertions stores the exact human assertion of each approval (operator
	// mode only). Parallel to approvals.
	assertions []stateAssertion

	agentPub  ssh.PublicKey
	agentName string
	// agentInst identifies the agent instance that submitted the request
	// (see agentInstanceLocked); it is persisted (empty in a state file
	// that predates it). The submission and read paths re-check it under
	// s.mu, so a suspension or removal since authenticate, and an agent
	// re-enrolled under the same name, refuse the request.
	agentInst string
	// caller is where the request came from: the client IP and the client
	// version at submission (persisted; empty in a state file that predates
	// it). Evidence only, shown to admins.
	caller callerInfo
	// labels are the labels the agent carried when it made the request
	// (sorted; empty for a worker and for a request that predates labels).
	// They are what the policy was evaluated with, and they are persisted.
	labels []string
	// charterID is the charter of the worker that submitted the request
	// (empty for a base agent); it is persisted, so only that charter's
	// worker can read the request, not a same-named worker of a later one.
	charterID string

	state requestState

	// Approvals, one per person who approved.
	approvals []requestApproval
	// policyVersion and requirements are stored at submission from the
	// Evaluate result; eligibility and satisfaction are
	// checked against them, never against the current policy.
	policyVersion int
	requirements  []policy.Requirement
	// allowRule is the name of the allow rule that pre-approved the request;
	// empty for requests that need human approval.
	allowRule string
	// cancelReason is set when the request was cancelled by a policy change.
	cancelReason *string

	// Set when approved (SSH).
	certificate string
	knownHosts  []string
	address     string
	principal   string
	validBefore time.Time

	// Set when approved (K8s). The token is a bearer secret: in memory
	// only, returned to the requesting agent only, dropped at validBefore.
	k8sToken   string
	k8sCluster string // cluster name for cleanup
	// k8sEntry is the cluster entry the request was made on. A Targets apply
	// that removes or redirects the cluster replaces the table, but the objects
	// of this request are deleted on the entry they were made on (set at
	// creation, never changed; nil after a restart: the table in force is then
	// used).
	k8sEntry   *k8sCluster
	k8sCleaned bool
	// revokeInFlight is true from the moment a revoked request is queued for
	// cluster cleanup until the delete of its objects ends (guarded by
	// s.mu, never persisted). The sweep of leftover objects skips such a
	// request, so only the revoke flush deletes and audits it.
	revokeInFlight bool

	// Operator-mode K8s requests: instead of a plaintext token the
	// operator seals one to the agent's recipient key. The sealed token is
	// persisted (it is not a plaintext secret), the access grant is created
	// at approval and its status is polled by the k8s sweeper until issued
	// or rejected; an operator_timeout of two minutes fails the request when
	// the operator never responds.
	k8sSealedToken    string // standard base64, persisted, agent-only
	k8sServiceAccount string // status.serviceAccount of the issued grant
	// opIssued is true once the operator issued the grant and the sealed
	// token was stored (persisted). Unlike the sealed token, which is
	// cleared again at expiry and cleanup, it never goes back to false, so
	// the status poll can tell "not issued yet" from "issued and finished".
	opIssued         bool
	opGrantCreatedAt time.Time // when the AccessGrant was created (timeout basis, persisted)
	// opCreating is true while the AccessGrant is being created with s.mu
	// released (memory only): the status poll skips the request, since the
	// grant may not exist yet.
	opCreating bool

	// policyGen is the model generation the request was evaluated under
	// (memory only; see Server.modelGen).
	policyGen uint64
	// failError is the stored failure error of a failed request (persisted):
	// "k8s_error" for the direct issue sequence, or the operator failure
	// code (operator_rejected:<reason>, operator_timeout) for operator-mode
	// requests.
	failError *string
	// failDetail is the operator's own message for an
	// operator_rejected:unsupported_grant_version failure (persisted).
	failDetail *string

	// isLegacy is true for requests restored from the state file whose grant
	// document carries a version older than the current one (or that cannot
	// be parsed): the record keeps its history but is never usable — it can
	// never be approved, issued or signed for.
	isLegacy bool

	// Decision record.
	decidedBy *string
	decidedAt *int64
}

// Server holds all in-memory state, guarded by a single mutex.
type Server struct {
	mu sync.Mutex

	// dl is the running executable that /download/aja serves (nil when it
	// cannot be read).
	dl *downloadFile
	// clients are the other platforms ("os/arch" keys), from ClientsDir.
	clients map[string]*downloadFile

	// revokeQueue holds the requests whose access was revoked in the state
	// and whose cluster objects are still to be deleted. It is guarded by
	// s.mu; flushRevokeCleanup empties it outside s.mu.
	revokeQueue []*request
	revokeWG    sync.WaitGroup

	// allowMu serialises count → Evaluate → insert for allow-rule rate
	// limiting. Always taken before s.mu.
	allowMu sync.Mutex
	// modelGen counts the swaps of the compiled policy model (guarded by
	// s.mu): a request create re-checks it with the policy version, since a
	// recompile swaps the model without a version bump.
	modelGen uint64

	cfg *config.Config
	// tvp is the view of the Targets text in force (see targetsView).
	tvp      atomic.Pointer[targetsView]
	origin   string
	caKey    ssh.Signer
	agentTOK map[string]map[string]bool // tokenSHA256 (hex) -> agentName -> true
	passkeys passkey.PasskeyFile
	audit    *Audit
	metrics  *metrics
	// readyMu guards the cached filesystem checks of /readyz.
	readyMu      sync.Mutex
	readyAt      time.Time
	readyReasons []string
	requests     map[string]*request
	regToken     string
	// Policy state.
	ps *policyState

	// ownerBaselineVersion is the version of the owner baseline:
	// the last policy an owner signed, or the policy in
	// force when there is none yet. Every proposal is compared with that
	// policy too, so a weakening cannot be split across proposals.
	ownerBaselineVersion int
	// migratedConfig is what the migration recorded of the moved config keys
	// (see stateDoc.MigratedConfig); every state write keeps it.
	migratedConfig map[string]string

	// stateDirty is set when a state write failed after the change it
	// records had already taken effect and could not be undone (an applied
	// policy, the ended workers of a revoked charter); the charter sweep
	// retries the write until it succeeds.
	stateDirty bool
	// applyBlocked, when set, is why policy applies are refused until the
	// next start (the policy store files are out of step with memory).
	applyBlocked string

	// lock is the single-instance lock on the state directory; outbox holds
	// the notifications and webhook deliveries that have not ended.
	lock   *stateLock
	outbox *outbox
	// readyProbeLimit and readyProbeHook are set by tests only.
	readyProbeLimit time.Duration
	readyProbeHook  func()
	probeBusy       atomic.Bool
	// exitFn ends the process on a fatal state write (tests replace it).
	exitFn func(int)

	// Policy proposals and invites, in memory only.
	proposals map[string]*policyProposalRecord
	invites   map[string]inviteEntry

	// Per-cluster Kubernetes API settings, built at startup (CA pool
	// parsed once; the token is re-read from disk on each use).
	k8sClusters map[string]*k8sCluster
	// operatorAbsent holds the operator-mode clusters whose operator was found
	// missing by the last sweep (see operatorMissing), so that the error is
	// logged once, and again after the operator came and went.
	operatorAbsent sync.Map
	// stateWritten, when set, is called after every state file write (test
	// hook).
	stateWritten func()

	// Sign-in nonces (b64url -> expiry), single use.
	nonces map[string]nonceEntry
	// Passkey registration challenges (b64url -> scope, expiry), single use.
	regChallenges map[string]regChallengeEntry
	// Sessions (SHA-256 hex of token -> session), in memory only.
	sessions map[string]session
	// sessionSeal is the AES key that seals sessions.json (keys/session.key).
	sessionSeal []byte
	// caFingerprint, samlFingerprint and installID are pinned in the state
	// file (keys.go); newPins are the pin events to audit at start.
	caFingerprint, samlFingerprint, installID string
	newPins                                   []AuditEvent

	// caNext is the next CA key while a rotation is staged; caRot is the
	// rotation (nil when steady); caOnConfigKey says that the signing key is
	// the file of ca_key_file. All three are guarded by s.mu (carotation.go).
	caNext        ssh.Signer
	caRot         *stateCARotation
	caOnConfigKey bool
	// caMaxExpiry is the latest expiry (unix seconds) of any certificate the
	// key in use has signed. It is kept in the state file, and a switch reads
	// it to set the retire time of the old key.
	caMaxExpiry int64

	// now is the source of the current time; tests may override it.
	// It is stored atomically because the periodic cleanup goroutine
	// reads it without holding s.mu.
	now atomic.Pointer[func() time.Time]
	// log is the structured logger (JSON on stderr by default). A Server
	// built without New has none; logger() then falls back to JSON on
	// stderr.
	log atomic.Pointer[slog.Logger]
	// baseCtx is the context of background work that is not tied to one
	// request. Stop cancels it. A Server built without New has none.
	baseCtx    context.Context
	baseCancel context.CancelFunc
	// k8sCleaner is the periodic cleanup ticker; tests may point it at a
	// short interval.
	k8sCleaner time.Duration
	// ntfyTimeout is the per-target ntfy POST timeout; zero means the 5 s
	// default (SetNTFYTimeout is the test hook).
	ntfyTimeout time.Duration
	// standingSweeper is the interval of the standing-approval sweeper.
	standingSweeper time.Duration
	// reportLastWeek is the Monday of the last weekly report push (state
	// file, under s.mu); reportPush is the sender (a test replaces it).
	reportLastWeek string
	reportPush     func(persons []string, title, click, body string)
	// standing approvals, by ID.
	standings map[string]*standingApproval
	// slack is the Slack app (slack.go); nil in a Server built without New.
	slack *slackSvc
	// personal ntfy prefs, by person name.
	notify map[string]*notifyPref
	// last test-send per person (rate limit, in memory only).
	notifyTestSent map[string]time.Time
	// charters, by ID.
	charters map[string]*charter
	// Agent enrollments: the enrollment requests by ID and the
	// agents the owners enrolled, by name.
	enrollments    map[string]*enrollment
	enrolledAgents map[string]*enrolledAgent
	// lastSeen is the time of each agent's most recent authenticated call:
	// kept in memory and in the state file, by agent name.
	lastSeen map[string]time.Time
	// suspendedConfigAgents holds the config agents suspended:
	// suspending a config agent does not edit the config, so the refusal is
	// kept here; the suspension record lives in the state file
	// (stateDoc.SuspendedConfigAgents), so it survives a restart. The
	// suspension of an enrolled agent lives in the state file as well
	// (enrolledAgent.Suspended).
	suspendedConfigAgents map[string]*stateSuspension
	// removedAgents are the tombstones of the removed enrolled agents, oldest
	// first, at most removedAgentsCap (see removedagents.go).
	removedAgents []*stateRemovedAgent
	// retiredNames are the names that are never used again (retirednames.go).
	retiredNames []*stateRetiredName

	// pools are the agent pools (0.3.14, see pools.go); poolRT is their
	// runtime state (nonces, limiter, incarnation lookup) under its own lock.
	pools  []*statePool
	poolRT *poolRuntime
	// deletedPools are the tombstones of deleted pools (names reserved).
	deletedPools []*stateDeletedPool
	// pause is the site-wide pause of new requests, nil while aja
	// accepts them. It is kept in the state file (stateDoc.Pause). Caller
	// holds s.mu to read or change it.
	pause *statePause
	// pauseRev is the number of pauses and resumes so far (stateDoc.PauseRev).
	// Caller holds s.mu.
	pauseRev int
	// pauseUsed holds the members who have used their one pause (person to
	// the unix time of it); an owner or admin clears an entry
	// (stateDoc.PauseUsed). rekey holds the people an owner re-keyed and who
	// have no passkey yet (stateDoc.Rekey). Caller holds s.mu.
	pauseUsed map[string]int64
	rekey     map[string]int64
	// passkeyAdds are the passkey additions waiting for an owner or for 24
	// hours (person_security.go). In memory only: a restart cancels them.
	passkeyAdds map[string]*passkeyAddition
	// rekeyPending are the re-keys that wait for approval; rekeyCooldown is, per
	// person, the unix time before which no new re-key is accepted (after a
	// cancel); actionNonces are the one-shot nonces of the signed owner actions.
	// additionCooldown is, per person, the unix time before which no new
	// passkey addition is accepted (after a cancel). In memory only.
	rekeyPending     map[string]*pendingRekey
	rekeyCooldown    map[string]int64
	actionNonces     map[string]actionNonce
	additionCooldown map[string]int64
	// sessionIdle is how long a session may have no request (a test sets it).
	sessionIdle time.Duration
	// policyTextLocked: a test hook (agents_test.go) that swaps in a
	// compiled policy in force (version + 1, policy file and history
	// updated) without going through the proposal flow.
	policyTextLocked func(text string) error
	// agentDecisionTestHook: a test hook that runs in the
	// window of handleAgentDecision between the first locked check block and
	// the signature verification; nil in production. It must not take s.mu.
	agentDecisionTestHook func()
	// submitTestHook: a test hook that runs in the window of the three
	// request-submission handlers between the policy snapshot and the
	// locked insertion; nil in production. It runs without s.mu.
	submitTestHook func()
	// sessionTestHook runs at the end of requireSession, without s.mu: the
	// window between the session check and the locked act. verifyTestHook
	// runs after a passkey assertion is verified and before the lock that
	// applies it (enrollment approve, request approve, sign-in finish).
	// Both are nil in production.
	sessionTestHook func()
	verifyTestHook  func()
	// enrollRate counts the enrollment requests per client IP in the last
	// minute.
	enrollRate map[string][]time.Time
	// refusedAt is the window of the last refusal audit event per agent,
	// incarnation, code and target (see refusalaudit.go): one event per
	// key per minute, and the ones left out are counted in a
	// refusals_coalesced event, so a looping agent cannot flood the log and
	// nothing disappears.
	refusedAt map[string]*refusalWindow
	// charterNotifiedAt is the time of the last charter push per supervisor
	// incarnation (charter.go).
	charterNotifiedAt map[string]time.Time
	charterPushes     int // pushes that passed the coalescing (tests read it)
	// authFailStart and authFailNew count the new auth_failed windows of the
	// current minute (refusalaudit.go).
	refusalCapTest int // lowers the cap of coalescer keys (tests only)
	authFailStart  time.Time
	authFailNew    int

	// agentRate holds the per-agent request token buckets (own lock).
	agentRate agentRates

	// counterAt is when the signature counter of each passkey (by credential
	// id) was last raised. It is memory only: it lets a refused counter say
	// "recent" in the audit event. It is under s.mu.
	counterAt map[string]time.Time
	// done, when closed, stops the periodic goroutines.
	done      chan struct{}
	closeOnce sync.Once
	// loops tracks the background loops (Start*); loopMu orders their Add
	// against Stop closing done and waiting, so no loop starts after Stop.
	loops  sync.WaitGroup
	loopMu sync.Mutex
	// hooks is the outgoing webhook dispatcher. It always exists
	// after New: webhooks set in Site settings are added to it at run time.
	hooks *dispatcher
	// site is the Site settings state: the webhooks set in the web UI.
	site siteState

	// connectors holds the server's connectors, one per configured kind
	// (docs/connectors.md). Built at startup
	// before loadPolicy; nothing else in the server uses them yet.
	connectors connectors

	// oidc is the OIDC sign-in connector; nil when the
	// configuration has no "oidc" block (the feature is then off).
	oidc *oidcConnector
	// oidcClient is the HTTP client used for the provider's discovery,
	// JWKS and token requests. It is nil by default: the calls then go
	// through the default client (with the timeout of the request
	// context).
	oidcClient *http.Client
}

// New constructs a Server from a validated configuration. It loads the CA
// key, the passkeys file, the audit file, the state file, the policy (3.1:
// refuses to start on policy errors, printing each one) and generates the
// registration token.
func New(c *config.Config) (*Server, error) {
	return NewWithLogger(c, NewLogger(os.Stderr, c.LogFormat))
}

// NewWithLogger is New with the structured logger given by the caller.
func NewWithLogger(c *config.Config, logger *slog.Logger) (*Server, error) {
	return NewWithLoggerContext(context.Background(), c, logger)
}

// NewWithLoggerContext is NewWithLogger with a context that ends the wait for
// the state lock: when ctx ends while another instance holds the lock, it
// returns ErrStoppedWaitingForLock.
func NewWithLoggerContext(ctx context.Context, c *config.Config, logger *slog.Logger) (*Server, error) {
	// One instance only: the lock on the state directory is taken before
	// anything is read, and kept until Stop (or the end of the process).
	stateDir := filepath.Dir(c.StateFile)
	lock, err := acquireStateLock(stateDir, logger.Warn, ctx.Done(), lockRetry)
	if err != nil {
		return nil, err
	}
	// A probe file of a run that ended in the middle of a probe.
	removeStaleProbes(stateDir)
	s, err := newWithLogger(c, logger, lock)
	if err != nil {
		lock.release()
		return nil, err
	}
	return s, nil
}

func newWithLogger(c *config.Config, logger *slog.Logger, lock *stateLock) (*Server, error) {
	origin, err := c.Origin()
	if err != nil {
		return nil, fmt.Errorf("public_url: %w", err)
	}

	if strings.HasPrefix(c.PublicURL, "http://") {
		logger.Warn("public_url is http: the client download (/download/aja) and its checksum are served without TLS")
	}

	// The state file is read first: it holds the pins of the root of trust.
	stored, err := loadStateDoc(c.StateFile)
	if err != nil {
		return nil, fmt.Errorf("state_file: %w", err)
	}
	// Keys are made only while this process holds the state lock, so two
	// instances can never both generate one.
	if err := lock.check(); err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}
	if err := keystore.EnsureDir(keystore.Dir(filepath.Dir(c.StateFile))); err != nil {
		return nil, fmt.Errorf("keys directory: %w", err)
	}
	// An installation that has state but no pin (made before 0.4.0) never
	// gets a new key made for it: a missing configured key is an error.
	if _, serr := os.Lstat(c.StateFile); serr == nil {
		if stored.CAFingerprint == "" && c.CAKeyFromState() {
			if _, kerr := os.Lstat(c.CAKeyFile); kerr != nil {
				return nil, fmt.Errorf("the SSH CA key is missing (the configured file is not there, and %s has none): this installation has state, so aja will not make a new CA. Restore the old key (check the secret mount), or accept a new CA with `aja keys repin --config FILE --kind ssh_ca`", c.CAKeyFile)
			}
		}
		if c.AWS != nil && stored.SAMLFingerprint == "" && c.SAMLKeyFromState() {
			if _, kerr := os.Lstat(c.AWS.SAML.SigningKeyFile); kerr != nil {
				return nil, fmt.Errorf("the SAML key is missing (the configured file is not there, and %s has none): this installation has state, so aja will not make a new SAML identity. Restore the old key, or accept a new one with `aja keys repin --config FILE --kind saml`", c.AWS.SAML.SigningKeyFile)
			}
		}
	}
	// A switched rotation of a generated CA keeps the retiring key in ssh_ca and
	// the key in use in ssh_ca_next. A missing ssh_ca is then not a missing
	// mount of the CA: say what is true.
	if r := stored.CARotation; r != nil && r.Phase == caPhaseSwitched && c.CAKeyFromState() {
		_, e1 := os.Lstat(c.CAKeyFile)
		_, e2 := os.Lstat(c.NextCAKeyPath())
		if e1 != nil && errors.Is(e1, os.ErrNotExist) && e2 == nil {
			return nil, fmt.Errorf("an SSH CA rotation switched to the key %s, which is in %s, and %s (the retiring key) is missing. The retiring key needs no file: move %s to %s, then start again", stored.CAFingerprint, c.NextCAKeyPath(), c.CAKeyFile, c.NextCAKeyPath(), c.CAKeyFile)
		}
	}
	if err := c.EnsureKeys(time.Now(), stored.CAFingerprint, stored.SAMLFingerprint); err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}
	ca, err := loadCAKeys(c, stored, logger)
	if err != nil {
		return nil, err
	}
	caKey := ca.current

	pins, err := checkPins(c, stored, ca, logger)
	if err != nil {
		return nil, err
	}
	// The pins go into the state document now, so the migration, which saves
	// that document, never writes a state without them.
	stored.CAFingerprint, stored.SAMLFingerprint, stored.InstallID = pins.ca, pins.saml, pins.installID

	audit, err := NewAudit(c.AuditFile)
	if err != nil {
		return nil, fmt.Errorf("audit_file: %w", err)
	}

	var pf passkey.PasskeyFile
	if raw, err := os.ReadFile(c.PasskeysFile); err == nil {
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &pf); err != nil {
				return nil, fmt.Errorf("passkeys_file: %w", err)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("passkeys_file: %w", err)
	}
	if pf == nil {
		pf = passkey.PasskeyFile{}
	}

	// The state file was read first (the key pins are in it). The policy is compiled after it: the agents the
	// owners enrolled are part of the policy's ceilings, so a rule
	// or a group may name an enrolled agent (and the server starts with
	// such a policy).
	// The model (0.4): the three texts. On the first start of 0.4 the 0.3
	// policy file and the moved config keys are migrated into them; a config
	// that still has a moved key after that is refused.
	texts, err := ensureModel(c, stored, audit, logger, lock.check)
	if err != nil {
		return nil, err
	}
	// The server runs on the config without the moved keys: the agents are the
	// enrolled agents, and the targets come from the model (applied below).
	c.StripMoved()
	// The agent enrollments: the enrollment requests (with their
	// decisions) and the agents the owners enrolled.
	// A suspension from an older state file has no id: loading gives it one,
	// and it is written at startup below, so the id a person signs is the one
	// a restart finds.
	suspensionIDAdded := storedSuspensionMissingID(stored)
	enrollments, enrolledAgents := loadEnrollments(stored.Enrollments, stored.EnrolledAgents, logger)
	if err := checkAgentIdentities(c, enrolledAgents); err != nil {
		return nil, err
	}
	// Names are permanent: the retired list is seeded and brought up to date,
	// and a config agent with a retired name stops the start.
	retired, err := reconcileRetiredNames(stored, c, pf, time.Now().Unix(), logger)
	if err != nil {
		return nil, err
	}
	// The snapshot of the live names is written whenever it is stale, so a
	// name added and removed between two writes is still found.
	namesChanged := !stored.NamesSeeded || len(retired) != len(stored.RetiredNames) ||
		!sameSeenNames(stored.SeenNames, seenNamesOf(c, pf, stored.Rekey))

	// The three texts are compiled together; the targets they hold become
	// the hosts, clusters and accounts the connectors read (applied to c below,
	// where the connectors and the pages read them).
	ps, err := loadPolicy(c, enrolledAgentsSorted(enrolledAgents), texts, logger)
	if err != nil {
		return nil, err
	}
	if err := c.ApplyTargets(ps.targets); err != nil {
		return nil, fmt.Errorf("targets: %w", err)
	}
	c.Migrated = true
	// A removed name is never used again: the People text may not link a
	// sign-in subject to a person with a retired name.
	for _, e := range ps.people.SSO {
		for _, r := range retired {
			if strings.EqualFold(r.Name, e.Person) {
				return nil, fmt.Errorf("people text: sso %q maps to the person %q, a name that belonged to a removed %s, and a removed name is never used again (rules and teams still refer to it). Map the subject to a new person", e.Subject, e.Person, r.Kind)
			}
		}
	}

	// The connectors are built from the targets of the model.
	conns, err := buildConnectors(c)
	if err != nil {
		return nil, err
	}
	if ps.recovered {
		// The version was promoted from the policy file at
		// startup; record it in the audit log, which never saw it applied.
		_ = audit.Append(AuditEvent{
			Event:          "policy_applied",
			ID:             "recovered",
			Agent:          fmt.Sprintf("v%d", ps.version),
			CredentialName: strPtr("recovered after restart"),
		})
	}

	// The owner baseline: the version file of the policy in
	// force must be in the history dir, because the baseline text is read
	// from there. A fresh install has no version file yet.
	if err := ensurePolicyVersionFile(c.PolicyHistoryDir, ps.version, ps.canon); err != nil {
		// Not fatal: the baseline is then unreadable and every proposal
		// waits for an owner (the check fails closed).
		logger.Warn("policy_history_dir: baseline version file not written", "err", err)
	}
	for _, name := range []string{policy.TextPeople, policy.TextTargets} {
		dir := c.ModelHistoryDir(name)
		werr := os.MkdirAll(dir, 0700)
		if werr == nil {
			werr = ensurePolicyVersionFile(dir, ps.version, texts.Get(name))
		}
		if werr != nil {
			logger.Warn("model: the version file of a text was not written", "text", name, "err", werr)
		}
	}

	// The owner baseline: the last policy an owner signed, or
	// the policy in force when the state file has none yet (a state file
	// written by an older version, or a fresh install).
	ownerBaselineVersion := stored.OwnerBaselineVersion
	// An apply whose state write failed before a restart left the state
	// file behind; the history entry, written first, says an owner signed.
	for _, h := range ps.history {
		if h.OwnerSigned && h.Version > ownerBaselineVersion && h.Version <= ps.version {
			ownerBaselineVersion = h.Version
		}
	}
	baselineSet := false
	if ownerBaselineVersion <= 0 {
		ownerBaselineVersion = ps.version
		baselineSet = true
	}

	// The OIDC sign-in: the connector is built at startup, so a
	// misconfigured issuer stops the server, and every subject must name
	// a person the installation knows.
	oidcConn, err := newOIDCConnector(c)
	if err != nil {
		return nil, err
	}
	if oidcConn != nil {
		if err := checkOIDCSubjects(c, ps.people, ps.model, pf); err != nil {
			return nil, err
		}
	}

	// Passkeys without a person belong to the bootstrap person.
	if err := migratePasskeyPersonsWith(c, pf); err != nil {
		return nil, err
	}

	requests := make(map[string]*request, len(stored.Requests))
	var interruptedAWS []*request
	var interruptedSSH []*request
	var interruptedK8s []*request
	for id, sr := range stored.Requests {
		rec, err := restoreRequest(sr, ps.version)
		if rec != nil {
			rec.charterID = sr.CharterID
			rec.agentInst = sr.AgentInst
			rec.caller = callerInfo{IP: sr.SourceIP, Client: sr.Client, Peer: sr.SourcePeer}
			rec.labels = sr.Labels
		}
		if err != nil {
			return nil, fmt.Errorf("state_file: request %s: %w", id, err)
		}
		// An AWS request left "issuing" by a restart may or may not have
		// reached STS: it is failed (the agent asks again), never re-issued.
		// The approved state is stored before "issuing" and the STS
		// call, so an approved AWS request with no sealed credentials and no
		// expiry never got them. (An expired one has its credentials cleared
		// but keeps its expiry, and is left alone.) Both rules fail the
		// request once and audit it once.
		if rec.awsGrant != nil && (rec.state == stateIssuing ||
			(rec.state == stateApproved && rec.awsSealed == "" && rec.validBefore.IsZero())) {
			rec.state = stateFailed
			rec.awsSealed = ""
			rec.failError = strPtr("aws_error")
			interruptedAWS = append(interruptedAWS, rec)
		}
		// A direct-mode Kubernetes request left "issuing" by a restart may
		// have created objects but never delivered a token (the token lives
		// in memory only): it is failed, its objects are deleted below, and
		// it is never re-issued. Operator mode is not affected: the
		// operator issues, and the request is never "issuing" in aja.
		if rec.k8sGrant != nil && !rec.operatorMode && rec.state == stateIssuing {
			rec.state = stateFailed
			rec.k8sToken = ""
			rec.failError = strPtr("k8s_error")
			interruptedK8s = append(interruptedK8s, rec)
		}
		// The approved state is stored before the SSH certificate is
		// signed, so an approved SSH request with no certificate never got
		// one: it fails, once and audited once, and is never re-issued.
		if rec.awsGrant == nil && rec.k8sGrant == nil && !rec.legacy() &&
			rec.state == stateApproved && rec.certificate == "" {
			rec.state = stateFailed
			rec.failError = strPtr("internal")
			interruptedSSH = append(interruptedSSH, rec)
		}
		requests[id] = rec
	}
	standings := loadStandings(stored.Standing, time.Now().Unix())
	charters := loadCharters(stored.Charters)
	notify := make(map[string]*notifyPref, len(stored.Notify))
	for person, sp := range stored.Notify {
		if sp == nil {
			continue
		}
		notify[person] = &notifyPref{Server: sp.Server, Topic: sp.Topic, Token: sp.Token}
	}

	agentTOK := make(map[string]map[string]bool, len(c.Agents))
	for name, a := range c.Agents {
		m, ok := agentTOK[a.TokenSHA256]
		if !ok {
			m = map[string]bool{}
			agentTOK[a.TokenSHA256] = m
		}
		m[name] = true
	}

	k8sClusters, err := buildK8sClusters(c)
	if err != nil {
		return nil, err
	}

	regToken := randomToken()

	// Outgoing webhooks: the dispatcher is built from the config and always
	// set as the audit publisher, so webhooks set later in Site settings
	// join it without a restart.
	hooks, err := newDispatcher(c.Webhooks, logger)
	if err != nil {
		return nil, err
	}
	// The Slack app is told of each event after the webhooks. The holder is
	// filled once the server exists, so the publisher needs no lock.
	var slackHolder atomic.Pointer[slackSvc]
	audit.SetPublisher(func(ev AuditEvent) {
		hooks.publish(ev)
		if sv := slackHolder.Load(); sv != nil {
			sv.publish(ev)
		}
	})
	// The deliveries that did not end survive a restart (outbox.go). A file
	// that cannot be opened costs only that: the deliveries are best effort.
	ob, obErr := openOutbox(filepath.Join(filepath.Dir(c.StateFile), outboxFileName), logger)
	if obErr != nil {
		logger.Warn("outbox: notifications and webhook deliveries will not survive a restart", "err", obErr)
		ob = nil
	}
	hooks.ob = ob
	met := newMetrics()
	audit.observer = met.observeAudit
	hooks.onDone = func(ok bool) {
		if ok {
			met.inc("aja_webhook_deliveries_total", "result", "ok")
		} else {
			met.inc("aja_webhook_deliveries_total", "result", "failed")
		}
	}
	// The emergency pause must survive a restart even when its state write
	// failed (the audit line of a pause is written, and synced, before the
	// answer): when the last pause or resume in the audit log is a pause that
	// the state file does not know, aja starts paused.
	startPause, startPauseRev := copyPause(stored.Pause), stored.PauseRev
	pauseRestored := false
	if startPause == nil {
		if ev := lastPauseAuditEvent(c.AuditFile); ev != nil && ev.Event == "site_paused" && ev.Rev != nil && stored.PauseRev <= *ev.Rev {
			by := ""
			if ev.Person != nil {
				by = *ev.Person
			}
			reason := ""
			if ev.Reason != nil {
				reason = *ev.Reason
			}
			startPause = &statePause{By: by, Since: ev.Time.Unix(), Reason: reason}
			startPauseRev = *ev.Rev + 1
			pauseRestored = true
			logger.Warn("starting paused: the audit log shows a pause that the state file does not have", "by", by, "since", ev.Time.Unix())
		}
	}

	s := &Server{
		dl:                    openDownload(),
		clients:               loadClients(clientsDir()),
		cfg:                   c,
		origin:                origin,
		caKey:                 caKey,
		caNext:                ca.next,
		caRot:                 copyCARotation(stored.CARotation),
		caOnConfigKey:         ca.onCAKeyFile,
		caMaxExpiry:           stored.CAMaxExpiry,
		agentTOK:              agentTOK,
		lastSeen:              lastSeenFromState(stored.LastSeen),
		passkeys:              pf,
		audit:                 audit,
		metrics:               met,
		requests:              requests,
		regToken:              regToken,
		ps:                    ps,
		outbox:                ob,
		lock:                  lock,
		ownerBaselineVersion:  ownerBaselineVersion,
		migratedConfig:        stored.MigratedConfig,
		reportLastWeek:        stored.ReportLastWeek,
		k8sClusters:           k8sClusters,
		nonces:                make(map[string]nonceEntry),
		regChallenges:         make(map[string]regChallengeEntry),
		sessions:              make(map[string]session),
		proposals:             make(map[string]*policyProposalRecord),
		invites:               make(map[string]inviteEntry),
		now:                   atomic.Pointer[func() time.Time]{},
		k8sCleaner:            k8sCleanupInterval,
		standingSweeper:       standingSweeperInterval,
		standings:             standings,
		notify:                notify,
		notifyTestSent:        make(map[string]time.Time),
		charters:              charters,
		enrollments:           enrollments,
		enrolledAgents:        enrolledAgents,
		suspendedConfigAgents: configAgentSuspendedFromState(stored.SuspendedConfigAgents, c.Agents),
		removedAgents:         removedAgentsFromState(stored.RemovedAgents),
		retiredNames:          retired,
		pools:                 loadPools(stored.Pools),
		deletedPools:          loadDeletedPools(stored.DeletedPools),
		poolRT:                newPoolRuntime(),
		pause:                 startPause,
		pauseRev:              startPauseRev,
		pauseUsed:             copyInt64Map(stored.PauseUsed),
		rekey:                 copyInt64Map(stored.Rekey),
		passkeyAdds:           map[string]*passkeyAddition{},
		rekeyPending:          map[string]*pendingRekey{},
		rekeyCooldown:         map[string]int64{},
		actionNonces:          map[string]actionNonce{},
		additionCooldown:      map[string]int64{},
		sessionIdle:           sessionIdleTTL,
		enrollRate:            make(map[string][]time.Time),
		refusedAt:             make(map[string]*refusalWindow),
		done:                  make(chan struct{}),
		hooks:                 hooks,
		connectors:            conns,
		policyTextLocked:      nil,
		oidc:                  oidcConn,
		caFingerprint:         pins.ca,
		samlFingerprint:       pins.saml,
		installID:             pins.installID,
		newPins:               pins.events,
	}
	s.log.Store(logger)
	// An operation must never succeed without its audit record: a failed
	// append stops the process.
	audit.fatal = func(err error) { s.fatalState("audit record not written", "err", err) }
	audit.fence = s.checkFence
	if ob != nil {
		ob.fence = s.checkFence
	}

	if err := s.initKeysAndSessions(); err != nil {
		hooks.stop()
		return nil, err
	}
	s.seedPoolInst()
	s.cleanPoolKeys()
	s.audit.SetPoolLookup(s.poolRT.lookup)
	s.warnPoolNameClashesLocked()
	s.migrateLegacyConfigInstLocked()

	// The root of the background work: Stop cancels it.
	s.baseCtx, s.baseCancel = context.WithCancel(context.Background())

	// The webhooks set in Site settings (site.json) join the dispatcher.
	if err := s.initSite(); err != nil {
		hooks.stop()
		ob.close()
		return nil, err
	}
	hooks.onResult = s.siteReport
	s.mu.Lock()
	s.applySiteLocked()
	s.mu.Unlock()
	if err := s.initSlack(); err != nil {
		hooks.stop()
		ob.close()
		return nil, err
	}
	slackHolder.Store(s.slack)
	s.slack.start(s.baseCtx)
	s.replayOutbox()

	if len(interruptedAWS) > 0 || len(interruptedSSH) > 0 || len(interruptedK8s) > 0 {
		for _, rec := range interruptedSSH {
			ev := s.auditEventBase(rec)
			ev.Event = "issue_failed"
			ev.Error = strPtr("interrupted before the certificate was issued; not re-issued")
			_ = s.audit.Append(ev)
		}
		for _, rec := range interruptedAWS {
			g := rec.awsGrant
			_ = s.audit.Append(AuditEvent{
				Event: "issue_failed", ID: g.ID, Agent: g.Agent, AgentInst: rec.agentInst, Kind: "aws", TTLSeconds: g.TTL,
				Error: strPtr("aws_error: issue interrupted by a restart (issuing, or approved with no credentials); not re-issued (an STS session may exist)"),
				AWS:   auditAWSOf(g),
			})
		}
		for _, rec := range interruptedK8s {
			// Delete the objects now (best effort): a leftover
			// ServiceAccount would keep its access until its expiry label.
			// The periodic sweep retries what fails here.
			kg := rec.k8sGrant
			detail := "k8s_error: issue interrupted by a restart (issuing); not re-issued"
			if err := s.deleteRequestObjects(rec); err != nil {
				detail += "; the objects were not all deleted"
			}
			_ = s.audit.Append(AuditEvent{
				Event: "issue_failed", ID: kg.ID, Agent: kg.Agent, AgentInst: rec.agentInst, Kind: "k8s",
				Cluster: kg.Cluster, Namespace: kg.Namespace, Rules: kg.Rules,
				Error: strPtr(detail),
			})
		}
		s.mu.Lock()
		stateErr := s.writeState()
		s.mu.Unlock()
		if stateErr != nil {
			return nil, fmt.Errorf("state_file: %w", stateErr)
		}
	}

	// The owner baseline is part of the state file, so it is
	// written now, when it was set: a restart must not forget the
	// checkpoint. Without it, the restart would take the policy in force
	// as the baseline, and a weakening that was split across proposals
	// would slip through.
	if baselineSet || suspensionIDAdded || namesChanged || pauseRestored || pins.changed {
		s.mu.Lock()
		stateErr := s.writeState()
		s.mu.Unlock()
		if stateErr != nil {
			return nil, fmt.Errorf("state_file: %w", stateErr)
		}
	}

	// Owner recovery: when the config
	// names a recovery owner, that person is an owner for this run. The
	// audit log records it once, at startup.
	if c.RecoveryOwner != "" {
		_ = s.audit.Append(AuditEvent{
			Event:  "owner_recovery_enabled",
			Person: strPtr(c.RecoveryOwner),
		})
	}
	s.tvp.Store(viewOf(c, s.k8sClusters))
	return s, nil
}

// migratePasskeyPersonsWith assigns bootstrap_person to every passkey that
// has no person and rewrites the passkeys file. It refuses to start if
// such passkeys exist without a bootstrap_person.
func migratePasskeyPersonsWith(c *config.Config, pf passkey.PasskeyFile) error {
	needMigration := false
	for i := range pf {
		if pf[i].Person == "" {
			needMigration = true
			break
		}
	}
	if !needMigration {
		return nil
	}
	if c.BootstrapPerson == "" {
		return fmt.Errorf("passkeys without a person exist: bootstrap_person is required in the config")
	}
	changed := false
	for i := range pf {
		if pf[i].Person == "" {
			pf[i].Person = c.BootstrapPerson
			changed = true
		}
	}
	if changed {
		if err := writeFileAtomic(c.PasskeysFile, pf); err != nil {
			return fmt.Errorf("passkeys_file: %w", err)
		}
	}
	return nil
}

// personOfPasskey resolves the person a passkey belongs to: passkeys without
// a person belong to the bootstrap person.
func personOfPasskey(c *config.Config, pk passkey.Passkey) string {
	if pk.Person != "" {
		return pk.Person
	}
	return c.BootstrapPerson
}

// k8sCluster holds the parsed API settings of one configured cluster. The
// issuer token is re-read from disk on each use (see loadToken).
type k8sCluster struct {
	name      string
	apiServer string
	// transport is built once with the cluster and shared by all its calls.
	transport         *http.Transport
	caFile            string
	tokenFile         string
	identityNamespace string
	namespaces        []string // target namespace names
	mode              string   // "direct" (default) or "operator"
}

// buildK8sClusters parses the CA pools for the configured clusters.
func buildK8sClusters(c *config.Config) (map[string]*k8sCluster, error) {
	out := make(map[string]*k8sCluster, len(c.Clusters))
	for name, cl := range c.Clusters {
		caRaw, err := secretfile.Read(cl.CAFile)
		if err != nil {
			return nil, fmt.Errorf("clusters[%s].ca_file: %w", name, err)
		}
		caPool := x509.NewCertPool()
		if !caPool.AppendCertsFromPEM(caRaw) {
			return nil, fmt.Errorf("clusters[%s].ca_file: no certificates parsed", name)
		}
		var namespaces []string
		for ns := range cl.Namespaces {
			namespaces = append(namespaces, ns)
		}
		sort.Strings(namespaces)
		out[name] = &k8sCluster{
			name:              name,
			apiServer:         cl.APIServer,
			transport:         k8s.NewTransport(caPool),
			caFile:            cl.CAFile,
			tokenFile:         cl.TokenFile,
			identityNamespace: cl.IdentityNamespace,
			namespaces:        namespaces,
			mode:              cl.Mode,
		}
	}
	return out, nil
}

// loadToken re-reads the issuer token from disk for one cluster.
func (s *k8sCluster) loadToken() (string, error) {
	raw, err := secretfile.Read(s.tokenFile)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

// caFilePath returns the CA file path (its PEM is sent to the requesting agent).
func (s *k8sCluster) caFilePath() string { return s.caFile }

// SetupURL is the full /setup?token= URL to print once to stderr at
// startup, but only while no passkeys are registered.
func (s *Server) SetupURL() string {
	return s.cfg.PublicURL + "/setup?token=" + s.regToken
}

// Now returns the current time from the server's clock. The clock is
// stored in an atomic.Pointer so it can be read without holding s.mu
// (the periodic cleanup goroutine does) and swapped by tests.
func (s *Server) Now() time.Time {
	if f := s.now.Load(); f != nil {
		return (*f)()
	}
	return time.Now()
}

// PasskeysFile returns the path of the passkeys file (for tests).
func (s *Server) PasskeysFile() string { return s.cfg.PasskeysFile }

// StateFile returns the path of the state file (for tests).
func (s *Server) StateFile() string { return s.cfg.StateFile }

// SetNow overrides the time source (test hook).
// SetNow overrides the time source (test hook). The clock is stored in
// an atomic.Pointer so it can be read without holding s.mu (the periodic
// cleanup goroutine does) and swapped by tests.
func (s *Server) SetNow(f func() time.Time) { s.now.Store(&f) }

// SetLogger replaces the structured logger, also the logger of the webhook
// dispatcher (test hook). Call it before the server handles traffic.
func (s *Server) SetLogger(l *slog.Logger) {
	if l == nil {
		return
	}
	s.log.Store(l)
	if s.hooks != nil {
		s.hooks.log.Store(l)
	}
}

// NewLogger builds the server logger: format "json" (the default) or "text",
// level info, written to w.
func NewLogger(w io.Writer, format string) *slog.Logger {
	if format == "text" {
		return slog.New(slog.NewTextHandler(w, nil))
	}
	return slog.New(slog.NewJSONHandler(w, nil))
}

// fallbackLogger serves a Server that was not built by New.
var fallbackLogger = NewLogger(os.Stderr, "json")

// logger returns the structured logger of the server.
func (s *Server) logger() *slog.Logger {
	if l := s.log.Load(); l != nil {
		return l
	}
	return fallbackLogger
}

// bg returns the context for background work that must not end with one
// request (cleanup, revocation, issuing). Stop cancels it.
func (s *Server) bg() context.Context {
	if s.baseCtx != nil {
		return s.baseCtx
	}
	// No base context: a Server not built by New (tests).
	return context.Background()
}

// SetK8sCleanupInterval overrides the periodic K8s cleanup interval (test
// hook).
func (s *Server) SetK8sCleanupInterval(d time.Duration) { s.k8sCleaner = d }

// SetNTFYTimeout overrides the per-target ntfy POST timeout (test hook; the
// default is 5 s). Call it before the server handles requests.
func (s *Server) SetNTFYTimeout(d time.Duration) { s.ntfyTimeout = d }

// SetOIDCClient sets the HTTP client used for the OIDC provider's
// discovery, JWKS and token requests (test hook: the fake provider in the
// tests serves HTTPS with a certificate the default client does not
// trust). A nil client is ignored.
func (s *Server) SetOIDCClient(c *http.Client) {
	if c == nil {
		return
	}
	s.oidcClient = c
}

// StartK8sCleanup starts the periodic K8s cleanup goroutine (every 30 s) and
// runs the startup cleanup (deleting labelled objects that expired while the
// server was down).
func (s *Server) StartK8sCleanup() {
	if !s.startLoop() {
		return
	}
	// Run the startup cleanup first: delete the labelled objects that
	// expired while the broker was down (main.go calls this at startup).
	if err := s.startupK8sCleanup(); err != nil {
		s.logger().Error("k8s startup cleanup failed", "err", err)
	}
	go func() {
		defer s.loops.Done()
		ticker := time.NewTicker(s.k8sCleaner)
		defer ticker.Stop()
		for {
			select {
			case <-s.done:
				return
			case <-ticker.C:
				// The connectors' health, logged on every sweep tick
				// (docs/connectors.md). No
				// endpoint yet.
				s.sweepTick()
			}
		}
	}()
}

// sweepTick is one tick of the sweep loop: the connectors' health is logged
// and the cleanup runs. The probe can take up to its own timeout when a
// target does not answer, and the cleanup does not need its answer, so the
// two run together and the cleanup is not held up by the probe.
func (s *Server) sweepTick() {
	healthDone := make(chan struct{})
	go func() {
		defer close(healthDone)
		s.logConnectorHealth()
	}()
	s.periodicK8sCleanup()
	<-healthDone
}

// startLoop registers one background loop. It reports false (and registers
// nothing) once Stop has been called. The caller must run s.loops.Done on exit.
func (s *Server) startLoop() bool {
	s.loopMu.Lock()
	defer s.loopMu.Unlock()
	select {
	case <-s.done:
		return false
	default:
	}
	s.loops.Add(1)
	return true
}

// Stop stops the background loops and waits for them to return, so none can
// still be writing state after Stop returns. It is idempotent and must not be
// called with s.mu held.
func (s *Server) Stop() {
	s.loopMu.Lock()
	s.closeOnce.Do(func() { close(s.done) })
	s.loopMu.Unlock()
	if s.baseCancel != nil {
		s.baseCancel()
	}
	// The hooks stop last: the loops and the revoke flushes still audit
	// (and so publish) while they finish.
	s.loops.Wait()
	s.revokeWG.Wait()
	if s.hooks != nil {
		s.hooks.stop()
	}
	s.slack.stop()
	s.outbox.close()
	if s.dl != nil {
		s.dl.f.Close()
	}
	for _, d := range s.clients {
		d.f.Close()
	}
	s.lock.release()
}

// HasPasskeys reports whether any passkeys are registered.
func (s *Server) HasPasskeys() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.passkeys) > 0
}

// randomToken returns 32 random bytes base64url-encoded without padding:
// the unguessable form of session tokens, nonces, OIDC states, invite and
// registration tokens.
func randomToken() string {
	var raw [32]byte
	_, _ = rand.Read(raw[:]) // never fails (crypto/rand, Go 1.24+)
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

// recompilePolicyTextLocked compiles the policy text against the current
// agents (config + enrolled) and replaces the compiled model in
// force, but keeps the policy version: the text is unchanged, so the
// version must not move. A new version cancels every pending request and
// revokes the standing approvals, and the
// agent-remove path must not do that. It is used by the remove
// path, where the policy still names the removed agent in a "*" list and
// the model has to be compiled against the agents that are left.
// Caller holds s.mu.
func (s *Server) recompilePolicyTextLocked(text string) error {
	if s.policyTextLocked != nil {
		return s.policyTextLocked(text)
	}
	m, errs := policy.CompileModel(s.ps.texts.With(policy.TextRules, text), legacyModelOptions(s.cfg, s.enrolledAgentsLocked()))
	if len(errs) > 0 {
		return fmt.Errorf("policy compile: %d error(s): %w", len(errs), errs[0])
	}
	// The version, the text, the history and the applied-by stay as they
	// are: only the compiled model changes.
	s.ps.install(s.ps.texts.With(policy.TextRules, text), m)
	s.modelGen++
	return nil
}

// agentApproverKey returns the agent's approver key: the configured one, or
// the one of an enrolled agent. It is "" when the agent has none.
// Caller holds s.mu.
func (s *Server) agentApproverKey(agent string) string {
	if a, ok := s.cfg.Agents[agent]; ok {
		return a.ApproverKey
	}
	if ea, ok := s.enrolledAgents[agent]; ok {
		return ea.ApproverKey
	}
	return ""
}

// approvalInfoLocked builds the approval summary of a pending request:
// the request id, its kind, when it stops being approvable, the
// approver teams of its requirements, the agents that may decide it and the
// absolute URLs a receiver needs to act. It is nil only for a record that is
// not a request. Caller holds s.mu.
func (s *Server) approvalInfoLocked(rec *request) *ApprovalInfo {
	if rec == nil {
		return nil
	}
	id, kind := rec.grant.ID, "ssh"
	var expires int64
	if rec.k8sGrant != nil {
		id, kind = rec.k8sGrant.ID, "k8s"
		expires = rec.k8sGrant.Expires
	} else if rec.awsGrant != nil {
		id, kind = rec.awsGrant.ID, "aws"
		expires = rec.awsGrant.Expires
	} else {
		expires = rec.grant.Expires
	}
	groups := s.requirementGroupNames(rec)
	if groups == nil {
		groups = []string{}
	}
	agents := s.approverAgentsLocked(rec)
	if agents == nil {
		agents = []string{}
	}
	pub := s.cfg.PublicURL
	return &ApprovalInfo{
		RequestID:      id,
		Kind:           kind,
		ExpiresAt:      time.Unix(expires, 0).UTC().Format(time.RFC3339),
		ApproverGroups: groups,
		ApproverAgents: agents,
		Links: ApprovalLinks{
			Request: pub + "/api/requests/" + id,
			Pending: pub + "/api/agent/pending",
			Decide:  pub + "/api/requests/" + id + "/agent-decision",
			Page:    pub + "/r/" + id,
		},
	}
}

// approverAgentsLocked returns the agents that may decide the request:
// the configured and enrolled agents that have an approver key
// and are eligible approvers for the request's stored requirements, sorted.
// The requesting agent is never in the list (an agent never approves its own
// request) and the list is empty for a request no agent may decide (an
// operator-mode K8s request, answered operator_needs_passkey, or an AWS
// request, which agents may only deny and so are never offered as approvable).
// Caller holds s.mu.
func (s *Server) approverAgentsLocked(rec *request) []string {
	out := []string{}
	if rec == nil || rec.operatorMode || rec.awsGrant != nil {
		return out
	}
	names := make([]string, 0, len(s.cfg.Agents)+len(s.enrolledAgents))
	for name := range s.cfg.Agents {
		names = append(names, name)
	}
	for name, ea := range s.enrolledAgents {
		if ea == nil || ea.Name == "" {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	seen := map[string]bool{}
	for _, name := range names {
		if seen[name] {
			continue
		}
		seen[name] = true
		if name == rec.agentName {
			continue // an agent never decides its own request
		}
		if s.agentApproverKey(name) == "" {
			continue // no approver key: the agent may not decide anything
		}
		if !s.eligibleApprover(rec, "agent:"+name) {
			continue
		}
		out = append(out, name)
	}
	return out
}

func (s *Server) effectiveState(r *request) requestState {
	if r.state == statePending {
		var expires int64
		if r.k8sGrant != nil {
			expires = r.k8sGrant.Expires
		} else if r.awsGrant != nil {
			expires = r.awsGrant.Expires
		} else if !r.legacy() {
			expires = r.grant.Expires
		} else {
			return r.state
		}
		if s.Now().Unix() >= expires {
			return stateExpired
		}
	}
	return r.state
}

// policyMovedLocked reports whether the policy changed since the request was
// evaluated: a new version, or a recompiled model. Caller holds s.mu.
func (s *Server) policyMovedLocked(rec *request) bool {
	// A change of the agent's labels since the evaluation moves the rules
	// that cover it, like a policy change does.
	return s.ps.version != rec.policyVersion || s.modelGen != rec.policyGen ||
		!sameLabels(rec.labels, s.agentLabelsLocked(rec.agentName))
}

// wireState is the state every response and page shows for a request
// (effectiveState plus the two display rules): an approved request whose
// valid_before has passed reads "expired" (the stored state stays approved
// until the cleanup runs), and an operator-mode request the operator has
// not issued yet reads "issuing". Decisions (approve, deny, cancel) use
// effectiveState, which has the pending rule only.
func (s *Server) wireState(r *request) requestState {
	st := s.effectiveState(r)
	if st != stateApproved || r.legacy() {
		return st
	}
	if !r.validBefore.IsZero() && !s.Now().Before(r.validBefore) {
		return stateExpired
	}
	if r.operatorMode && r.k8sGrant != nil && !r.opIssued && r.k8sSealedToken == "" {
		return stateIssuing
	}
	return st
}

// failureCode is the error code of a failed request: the stored one, else
// the default of its kind (nil for a legacy request, which has none).
func failureCode(r *request) *string {
	if r.failError != nil {
		return strPtr(*r.failError)
	}
	switch {
	case r.k8sGrant != nil:
		return strPtr("k8s_error")
	case r.awsGrant != nil:
		return strPtr("aws_error")
	case !r.legacy():
		return strPtr("internal")
	}
	return nil
}

// defaultPasskeyName is the name for a passkey the user did not name: "Passkey"
// plus today's date (e.g. "Passkey 2026-10-27").
func defaultPasskeyName(now time.Time) string {
	return "Passkey " + now.Format("2006-01-02")
}

// passkeyNameTaken reports whether pk is a passkey of person with the given
// name. Names are unique per person (two people may each have "MacBook");
// the credential ID is the only global key.
func passkeyNameTaken(pk passkey.Passkey, person, name string) bool {
	return strings.EqualFold(pk.Person, person) && pk.Name == name
}

// uniquePasskeyNameLocked returns base, or base with " (2)", " (3)" ... when
// the person already has a passkey of that name. Caller holds s.mu.
func (s *Server) uniquePasskeyNameLocked(person, base string) string {
	name := base
	for n := 2; ; n++ {
		taken := false
		for i := range s.passkeys {
			if passkeyNameTaken(s.passkeys[i], person, name) {
				taken = true
				break
			}
		}
		if !taken {
			return name
		}
		name = fmt.Sprintf("%s (%d)", base, n)
	}
}

// lastSeenPersistInterval is how often an agent's last-seen time is written
// to the state file by its calls.
const lastSeenPersistInterval = time.Minute

// shutdownTimeout is how long ServeContext lets requests in flight finish
// after its context is done.
const shutdownTimeout = 10 * time.Second

// The HTTP server's timeouts. The write timeout covers the longest legitimate
// response: an approval that issues a Kubernetes token (several cluster calls,
// up to ~210 s) and the streamed audit export; there is no long-poll or
// event-stream endpoint.
const (
	httpReadTimeout  = 30 * time.Second
	httpWriteTimeout = 5 * time.Minute
	httpIdleTimeout  = 2 * time.Minute
)

// newHTTPServer wraps the handler in an http.Server with the timeouts above
// (a client that stalls its request body cannot hold a handler, or s.mu in
// one that reads the body under it, for ever).
func newHTTPServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       httpReadTimeout,
		WriteTimeout:      httpWriteTimeout,
		IdleTimeout:       httpIdleTimeout,
	}
}

// Serve runs the HTTP server on the given listener until it fails.
func (s *Server) Serve(ln net.Listener) error {
	return s.ServeContext(context.Background(), ln)
}

// ServeContext runs the HTTP server on the given listener until it fails or
// ctx is done. When ctx is done the server stops accepting connections and
// gives the requests in flight up to 10 s to finish; it then returns nil
// (or the error of a shutdown that ran out of time).
func (s *Server) ServeContext(ctx context.Context, ln net.Listener) error {
	srv := newHTTPServer(s.Routes())
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	err := srv.Shutdown(shutdownCtx)
	<-errc // Serve returns http.ErrServerClosed as soon as Shutdown starts
	return err
}

// migrateLegacyConfigInstLocked is the one-time migration of state from before
// 0.3.12. It also gives charters and standing approvals (which had no
// incarnation) the current one of their agent, and revokes the charter of a
// supervisor that is gone. Requests and standing approvals stored "config" as the
// incarnation of every config agent. A
// request or standing approval with it, whose name is a config agent now, is
// stamped with the incarnation that agent has now, so a later token change
// does not leave the old records to the new incarnation. The state is written
// once, at start (or kept dirty for the sweep when the write fails). Records
// of a name that is not a config agent any more stay "config". Caller holds
// s.mu (or runs before the server is shared).
func (s *Server) migrateLegacyConfigInstLocked() {
	changed := false
	// A charter from before 0.3.12 has no supervisor incarnation: a live
	// one gets the one its supervisor has now. When the supervisor is gone
	// (dropped from the config before this start) nobody may inherit the
	// charter: it is revoked, with its workers.
	for _, ch := range s.charters {
		if ch.SupervisorInst != "" {
			continue
		}
		if inst := s.agentIdentityLocked(ch.Supervisor); inst != "" {
			ch.SupervisorInst = inst
			changed = true
			continue
		}
		if ch.State != charterPending && ch.State != charterActive {
			continue
		}
		ch.State = charterRevoked
		by := "supervisor_gone"
		ch.RevokedBy = &by
		s.endCharterLocked(ch, "charter_revoked")
		s.auditWorkersRevokedLocked(ch)
		_ = s.audit.Append(AuditEvent{Event: "charter_revoked", ID: ch.ID, Agent: ch.Supervisor, AgentInst: ch.SupervisorInst, CredentialName: strPtr(by)})
		changed = true
	}
	for _, rec := range s.requests {
		if rec.agentInst == legacyConfigInst {
			if _, ok := s.cfg.Agents[rec.agentName]; ok {
				rec.agentInst = s.agentIdentityLocked(rec.agentName)
				changed = true
			}
		}
	}
	for id, st := range s.standings {
		// A standing approval from before 0.3.12 has no incarnation (the
		// field is new): it gets the one its agent has now, so a later token
		// change or re-enrolment does not inherit it.
		if st.AgentInst == "" || st.AgentInst == legacyConfigInst {
			if inst := s.agentIdentityLocked(st.Agent); inst != "" {
				st.AgentInst = inst
				changed = true
				continue
			}
			// The agent is gone: nobody may inherit the standing approval
			// (it would match by name alone, so a config agent dropped and
			// added again under the name would use it). It is revoked, as a
			// charter of a gone supervisor is.
			st.revoked = true
			delete(s.standings, id)
			ev := s.standingAuditEvent("standing_revoked", st)
			ev.Error = strPtr("agent_gone")
			_ = s.audit.Append(ev)
			changed = true
		}
	}
	if !changed {
		return
	}
	if err := s.writeState(); err != nil {
		s.stateDirty = true
		s.logger().Error("legacy config incarnations stamped in memory but not saved; retrying on the next sweep", "err", err)
	}
}
