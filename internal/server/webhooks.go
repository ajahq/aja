// Outgoing webhooks: every audit event is delivered to the
// configured destinations, asynchronously, without ever blocking or failing
// the request path. Delivery is best-effort: a slow or down destination only
// drops its own events (counted in a per-minute log line), never the audit
// append or the request that produced it.
package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ajahq/aja/internal/config"
)

// webhookTimeout is the HTTP client timeout for one delivery attempt. It is a
// variable only so a test can shorten it.
var webhookTimeout = 5 * time.Second

const (
	// webhookQueueCapacity is the buffered channel capacity per hook.
	webhookQueueCapacity = 1000
	// webhookMaxAttempts is the total number of attempts per event
	// (retry up to 5 attempts in total).
	webhookMaxAttempts = 5
	// webhookDropLogInterval is the per-minute throttle for full-queue drop
	// log lines (the drop is logged once per minute per hook with a
	// count).
	webhookDropLogInterval = time.Minute
	// webhookBackoffs are the sleeps between attempts 1..4 (backoff
	// 1 s, 2 s, 4 s, 8 s).
	webhookBackoff1 = 1 * time.Second
	webhookBackoff2 = 2 * time.Second
	webhookBackoff3 = 4 * time.Second
	webhookBackoff4 = 8 * time.Second
)

// webhookBackoffs are the sleeps between attempts 1..4 (1 s, 2 s, 4 s, 8 s).
// Tests replace it with short pauses.
var webhookBackoffs = []time.Duration{webhookBackoff1, webhookBackoff2, webhookBackoff3, webhookBackoff4}

// dispatcher delivers audit events to the configured webhook destinations.
// It never sends audit events about webhooks themselves: delivery failures
// are only logged, never re-published (no recursion).
type dispatcher struct {
	hooks []*webhookDelivery
	// client is shared by all hooks; it has the 5 s timeout.
	client *http.Client
	// log receives the delivery and drop log lines; its contents never
	// include secret or token material.
	log atomic.Pointer[slog.Logger]
	// ctx ends when the dispatcher stops, which aborts the requests on the
	// wire; cancel ends it.
	ctx    context.Context
	cancel context.CancelFunc
	// done closes when the dispatcher stops; stop then waits for the workers.
	done chan struct{}
	// stopped guards against double stop.
	stopped chan struct{}
	// wait is set once the workers have stopped.
	wait sync.WaitGroup
	// onResult, when set, is told the final outcome of each delivery to a
	// hook set in the web UI (siteID is its id): ok, or a short error code.
	// It is called from the worker goroutines and must not block for long
	// or take a lock that publish callers hold.
	onResult func(siteID string, ok bool, code string)
	// onDone, when set, is told the outcome of every delivery that ended
	// (the metrics counter).
	onDone func(ok bool)
	// sendMu orders publish against stop and against replaceSite: publish sends under the read
	// lock, stop closes the queues under the write lock and sets closed, so
	// an event published after stop is dropped instead of sent on a closed
	// channel.
	sendMu sync.RWMutex
	closed bool
	// ob, when set, keeps the deliveries that have not ended, so they
	// survive a restart.
	ob *outbox
}

// webhookDelivery is one hook: its config, the resolved delivery URL and the
// secret/token read once at startup, its own queue and its drop counter.
type webhookDelivery struct {
	hook config.Webhook
	// url is the resolved delivery URL (h.URL, or the trimmed contents of
	// h.URLFile); it is never logged.
	url    string
	secret []byte // json format only; never logged
	token  string // TokenFile, when set; never logged
	// events, when non-empty, limits delivery to the listed event names.
	events map[string]bool
	ch     chan webhookEvent
	// client, when set, is used instead of the dispatcher's client (the
	// hooks set in the web UI use a client that refuses private addresses).
	client *http.Client
	// siteID is the id of the web UI webhook this delivery serves ("" for a
	// hook of the config file) and siteKey is its id and version: a hook
	// that did not change keeps its queue and its worker when the web UI
	// webhooks are replaced.
	siteID  string
	siteKey string
	// siteName is the current name of a web UI hook. A rename keeps the
	// running hook (see replaceSite), so the name is read atomically.
	siteName atomic.Pointer[string]
	// retired is set when the hook was removed or changed: its worker skips
	// the events still queued and does not retry, but a request already on
	// the wire finishes.
	retired atomic.Bool
	// drops counts events dropped because the queue was full.
	drops uint64
	// lastLog is when the drop count was last logged (per-minute throttle).
	lastLog time.Time
	// mu guards drops and lastLog; publish runs concurrently from many
	// request goroutines.
	mu sync.Mutex
}

// webhookEvent is one queued event with its delivery id: the id is
// derived once, when the event is queued, so every retry of that delivery
// carries the same id and a receiver can drop the duplicates it sees.
type webhookEvent struct {
	ev AuditEvent
	id string
	// obID is the id of the outbox entry of this delivery ("" when it is
	// not queued in the file).
	obID string
}

// eventIDCounter counts the published events; it keeps the delivery id
// unique even if the random source fails (it never does in practice).
var eventIDCounter atomic.Uint64

// newEventID returns the delivery id of one published event: 16
// random bytes in hex. The id is unique per audit event and identical on
// every retry of that event's delivery.
func newEventID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// The random source never fails in practice; the counter keeps the
		// id unique anyway.
		return fmt.Sprintf("%d-%d", time.Now().UnixNano(), eventIDCounter.Add(1))
	}
	return hex.EncodeToString(b[:])
}

// newDispatcher builds a dispatcher for the given hooks, reading the secret
// and token files once (whitespace trimmed). It never logs their contents.
// logger returns the dispatcher's logger; SetLogger may replace it while
// the workers run.
func (d *dispatcher) logger() *slog.Logger {
	if l := d.log.Load(); l != nil {
		return l
	}
	return fallbackLogger
}

func newDispatcher(hooks []config.Webhook, logger *slog.Logger) (*dispatcher, error) {
	if logger == nil {
		logger = fallbackLogger
	}
	ctx, cancel := context.WithCancel(context.Background())
	d := &dispatcher{
		ctx:     ctx,
		cancel:  cancel,
		client:  &http.Client{Timeout: webhookTimeout},
		done:    make(chan struct{}),
		stopped: make(chan struct{}),
	}
	d.log.Store(logger)
	for _, h := range hooks {
		// The URL is resolved once at startup: h.URL, or the trimmed contents
		// of h.URLFile (secret Slack URLs never in the config). The
		// config validation already checked the file mode; the file contents
		// never appear in an error, only the webhook name and the file path do.
		u, err := parseWebhookURL(h)
		if err != nil {
			return nil, err
		}
		secret, err := readOptionalFile(h.SecretFile)
		if err != nil {
			return nil, fmt.Errorf("webhooks[%s].secret_file: %w", h.Name, err)
		}
		token, err := readOptionalFile(h.TokenFile)
		if err != nil {
			return nil, fmt.Errorf("webhooks[%s].token_file: %w", h.Name, err)
		}
		dl := &webhookDelivery{
			hook:   h,
			url:    u.String(),
			secret: []byte(secret),
			token:  token,
			ch:     make(chan webhookEvent, webhookQueueCapacity),
		}
		if len(h.Events) > 0 {
			dl.events = make(map[string]bool, len(h.Events))
			for _, e := range h.Events {
				dl.events[e] = true
			}
		}
		d.hooks = append(d.hooks, dl)
	}
	for _, dl := range d.hooks {
		d.wait.Add(1)
		go d.work(dl)
	}
	return d, nil
}

// readOptionalFile reads path and trims whitespace; the empty path yields an
// empty string.
func readOptionalFile(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

// alwaysDelivered reports whether an event goes to every webhook, whatever
// its events list says: a pause or a resume of aja is something every
// receiver must hear about, and a list made before they existed cannot name
// them.
func alwaysDelivered(event string) bool {
	return event == "site_paused" || event == "site_resumed"
}

// optInEvent reports whether an event goes only to the webhooks whose events
// list names it (auth_failed, and the summary that counts it).
func optInEvent(ev AuditEvent) bool {
	if ev.Event == AuditEventAuthFailed {
		return true
	}
	return ev.Event == AuditEventRefusalsCoalesced && ev.Reason != nil && *ev.Reason == AuditEventAuthFailed
}

// publish does a non-blocking send of ev to every hook whose Events is empty
// or contains ev.Event. A full queue drops the event for that hook only; the
// drop is counted and logged once per minute per hook with a count (the very
// first drop is logged immediately). publish never blocks and never fails
// the caller. Every hook gets the same delivery id for the same event, so a
// receiver can drop the duplicates of an at-least-once queue.
func (d *dispatcher) publish(ev AuditEvent) {
	d.sendMu.RLock()
	defer d.sendMu.RUnlock()
	if d.closed {
		return
	}
	now := time.Now()
	id := newEventID()
	// The deliveries are queued in the file first (one write for all the
	// hooks), so a crash after this point still sends them after the
	// restart.
	var wanted []*webhookDelivery
	var entries []*outboxEntry
	for _, dl := range d.hooks {
		if dl.events != nil && !dl.events[ev.Event] && !alwaysDelivered(ev.Event) {
			continue
		}
		// A failed token is noise any caller can make: it is in the audit
		// log, and a webhook gets it only when its events list names it.
		if dl.events == nil && optInEvent(ev) {
			continue
		}
		if !dl.wantsEvent(ev) {
			continue
		}
		wanted = append(wanted, dl)
		if d.ob != nil {
			evCopy := ev
			entries = append(entries, &outboxEntry{
				ID: id + ":" + dl.outboxKey(), Kind: "webhook", At: now.Unix(),
				Hook: dl.outboxKey(), EventID: id, Event: &evCopy,
			})
		}
	}
	if err := d.ob.add(entries...); err != nil {
		d.logger().Warn("webhooks: deliveries not saved for a restart", "err", err)
		entries = nil
	}
	for i, dl := range wanted {
		we := webhookEvent{ev: ev, id: id}
		if entries != nil {
			we.obID = entries[i].ID
		}
		select {
		case dl.ch <- we:
		default:
			d.ob.done(we.obID)
			dl.mu.Lock()
			dl.drops++
			if now.Sub(dl.lastLog) >= webhookDropLogInterval {
				dl.lastLog = now
				d.logger().Warn("webhooks: queue full, events dropped in the last minute", "webhook", dl.name(), "dropped", dl.drops)
				dl.drops = 0
			}
			dl.mu.Unlock()
		}
	}
}

// name returns the hook's name for log lines.
func (dl *webhookDelivery) name() string {
	if p := dl.siteName.Load(); p != nil {
		return *p
	}
	return dl.hook.Name
}

// wantsEvent reports whether the hook wants this event. A hook
// with approver_agents gets a "requested" event only when the request's
// approval names one of them as an approver: the event is the nudge that
// wakes the approver agent. Every other event type is not affected by the
// filter. A "requested" event without an approval summary is never
// delivered to such a hook (it fails closed).
func (dl *webhookDelivery) wantsEvent(ev AuditEvent) bool {
	if len(dl.hook.ApproverAgents) == 0 {
		return true
	}
	if ev.Event != "requested" {
		return true
	}
	if ev.Approval == nil {
		return false
	}
	for _, want := range dl.hook.ApproverAgents {
		for _, got := range ev.Approval.ApproverAgents {
			if got == want {
				return true
			}
		}
	}
	return false
}

// stop terminates the workers promptly; it is safe to call more than once.
// If a worker is mid-request, the channel is closed and the pending HTTP call
// is aborted, so stop never waits on a hung destination. Events left in a
// queue are not delivered (delivery is best-effort).
func (d *dispatcher) stop() {
	d.sendMu.Lock()
	if d.closed {
		d.sendMu.Unlock()
		return
	}
	d.closed = true
	close(d.done)
	close(d.stopped)
	d.cancel()
	for _, dl := range d.hooks {
		close(dl.ch)
	}
	d.sendMu.Unlock()
	d.wait.Wait()
}

// work drains one hook's queue until it is closed, delivering each event.
// Delivery is the slow path: while one request hangs until the client's 5 s
// timeout, the queue buffer absorbs the burst and publish keeps dropping
// (never blocking), so the request path is never held up.
func (d *dispatcher) work(dl *webhookDelivery) {
	defer d.wait.Done()
	ctx := d.ctx
	for we := range dl.ch {
		if dl.retired.Load() {
			d.ob.done(we.obID)
			continue
		}
		d.deliver(ctx, dl, we)
		// A delivery cut short by the stop stays in the file; every other
		// end (sent, refused, given up) is final.
		if ctx.Err() == nil {
			d.ob.done(we.obID)
		}
	}
}

// outboxKey names the hook in the outbox: the id of a hook set in the web UI,
// or the name of a hook of the config file. It holds no URL and no secret.
func (dl *webhookDelivery) outboxKey() string {
	if dl.siteID != "" {
		return "site:" + dl.siteID
	}
	return "cfg:" + dl.hook.Name
}

// replay queues the pending webhook deliveries of the outbox on their hooks
// again (after a start). A delivery of a hook that is gone, or older than
// outboxMaxAge, is dropped with a log line.
func (d *dispatcher) replay() {
	if d.ob == nil {
		return
	}
	now := time.Now()
	d.sendMu.RLock()
	defer d.sendMu.RUnlock()
	if d.closed {
		return
	}
	for _, e := range d.ob.list() {
		if e.Kind != "webhook" || e.Event == nil {
			continue
		}
		if e.expired(now) {
			d.logger().Warn("webhooks: dropping a delivery older than 24 hours", "hook", e.Hook, "event", e.Event.Event, "event_id", e.EventID)
			d.ob.done(e.ID)
			continue
		}
		var target *webhookDelivery
		for _, dl := range d.hooks {
			if dl.outboxKey() == e.Hook {
				target = dl
				break
			}
		}
		if target == nil {
			d.logger().Warn("webhooks: dropping a delivery of a hook that no longer exists", "hook", e.Hook, "event", e.Event.Event, "event_id", e.EventID)
			d.ob.done(e.ID)
			continue
		}
		// The hook may have been narrowed since the delivery was queued.
		if (target.events != nil && !target.events[e.Event.Event] && !alwaysDelivered(e.Event.Event)) || !target.wantsEvent(*e.Event) {
			d.logger().Warn("webhooks: dropping a delivery the hook no longer wants", "hook", e.Hook, "event", e.Event.Event, "event_id", e.EventID)
			d.ob.done(e.ID)
			continue
		}
		select {
		case target.ch <- webhookEvent{ev: *e.Event, id: e.EventID, obID: e.ID}:
		default:
			// The queue is full: like a full queue at run time, the
			// delivery is dropped (and logged).
			d.logger().Warn("webhooks: queue full at restart, delivery dropped", "hook", e.Hook, "event", e.Event.Event, "event_id", e.EventID)
			d.ob.done(e.ID)
		}
	}
}

// deliver POSTs one event to the hook, retrying on network error or a
// 5xx/429 response up to 5 attempts in total, with backoff 1 s, 2 s, 4 s,
// 8 s. Any other 4xx is not retried and is logged. All failures are logged
// (host only, never secrets) and swallowed: they never produce audit events.
func (d *dispatcher) deliver(ctx context.Context, dl *webhookDelivery, we webhookEvent) {
	body, err := d.bodyFor(dl, we.ev)
	if err != nil {
		d.logger().Error("webhooks: cannot build the body", "webhook", dl.name(), "request_id", we.ev.ID, "err", err)
		d.report(dl, false, "internal")
		return
	}
	for attempt := 1; attempt <= webhookMaxAttempts; attempt++ {
		retriable, code := d.attempt(ctx, dl, we, body)
		if !retriable {
			if code != "stopped" {
				d.report(dl, code == "", code)
			}
			return
		}
		if attempt == webhookMaxAttempts {
			d.logger().Error("webhooks: giving up", "webhook", dl.name(), "attempts", webhookMaxAttempts)
			d.report(dl, false, code)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(webhookBackoffs[attempt-1]):
		}
		if dl.retired.Load() {
			return
		}
	}
}

// report tells onResult the outcome of one delivery of a web UI hook.
func (d *dispatcher) report(dl *webhookDelivery, ok bool, code string) {
	if d.onDone != nil {
		d.onDone(ok)
	}
	if dl.siteID != "" && d.onResult != nil {
		d.onResult(dl.siteID, ok, code)
	}
}

// stripURLFromError removes a *url.Error wrapper (whose text contains the
// full request URL, which may be a secret read from url_file) so the
// remaining error never carries the delivery URL.
func stripURLFromError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// attempt performs one POST. It reports whether the failure is retriable
// (network error, 5xx or 429). A success or a non-retriable 4xx returns
// false. The code is empty on success. Otherwise it is a short error code
// that never holds a response body or the URL (see errorCode); "stopped"
// means the dispatcher stopped during the attempt.
func (d *dispatcher) attempt(ctx context.Context, dl *webhookDelivery, we webhookEvent, body []byte) (retriable bool, code string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, dl.url, strings.NewReader(string(body)))
	if err != nil {
		d.logger().Error("webhooks: cannot build the request", "webhook", dl.name(), "request_id", we.ev.ID, "err", stripURLFromError(err))
		return false, "internal"
	}
	d.setHeaders(dl, req, we, body)
	client := d.client
	if dl.client != nil {
		client = dl.client
	}
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return false, "stopped" // dispatcher stopped; do not keep retrying
		}
		// A *url.Error's text contains the full request URL, which may be a
		// secret (url_file). Never log it: strip the URL and log only the
		// underlying cause.
		d.logger().Warn("webhooks: delivery failed", "webhook", dl.name(), "request_id", we.ev.ID, "err", stripURLFromError(err))
		code = errorCode(err)
		// A refused address stays refused: do not retry it.
		return code != "blocked_address", code
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return false, ""
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		d.logger().Warn("webhooks: delivery failed", "webhook", dl.name(), "request_id", we.ev.ID, "status", resp.StatusCode)
		return true, statusCode(resp.StatusCode)
	default:
		d.logger().Error("webhooks: delivery refused", "webhook", dl.name(), "request_id", we.ev.ID, "status", resp.StatusCode)
		return false, statusCode(resp.StatusCode)
	}
}

// setHeaders sets the per-format request headers. The json format carries
// the delivery id of the event (X-Aja-Event-Id): it is unique per
// audit event and identical on every retry of that delivery.
func (d *dispatcher) setHeaders(dl *webhookDelivery, req *http.Request, we webhookEvent, body []byte) {
	switch dl.hook.Format {
	case "json":
		ts := fmt.Sprintf("%d", we.ev.Time.Unix())
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Aja-Timestamp", ts)
		req.Header.Set("X-Aja-Event-Id", we.id)
		req.Header.Set("X-Aja-Signature", "sha256="+hmacSHA256Hex(dl.secret, ts+"."+string(body)))
	case "slack":
		req.Header.Set("Content-Type", "application/json")
	case "loki":
		req.Header.Set("Content-Type", "application/json")
	}
	if dl.token != "" {
		req.Header.Set("Authorization", "Bearer "+dl.token)
	}
}

// bodyFor renders the event in the hook's format (one event per request).
func (d *dispatcher) bodyFor(dl *webhookDelivery, ev AuditEvent) ([]byte, error) {
	if len(dl.hook.ApproverAgents) > 0 {
		// A hook for approver agents goes to an agent, not to an admin:
		// the source IP, peer and client are for admins and stay out.
		ev.IP, ev.Peer, ev.Client = nil, nil, ""
		// Who has which label is for admins and policy approvers too.
		ev.Labels, ev.LabelsOld = nil, nil
	}
	switch dl.hook.Format {
	case "json":
		b, err := json.Marshal(ev)
		if err != nil {
			return nil, err
		}
		return b, nil
	case "slack":
		b, err := json.Marshal(map[string]string{"text": slackSummary(ev)})
		if err != nil {
			return nil, err
		}
		return b, nil
	case "loki":
		evJSON, err := json.Marshal(ev)
		if err != nil {
			return nil, err
		}
		labels := map[string]string{"app": "aja", "event": ev.Event}
		if ev.Kind != "" {
			labels["kind"] = ev.Kind
		}
		for k, v := range dl.hook.Labels {
			labels[k] = v
		}
		b, err := json.Marshal(map[string]any{
			"streams": []map[string]any{
				{
					"stream": labels,
					"values": [][]string{
						{fmt.Sprintf("%d", ev.Time.UnixNano()), string(evJSON)},
					},
				},
			},
		})
		if err != nil {
			return nil, err
		}
		return b, nil
	}
	return nil, fmt.Errorf("unknown format %q", dl.hook.Format)
}

// slackEventNames holds the plain-English name of every audit event the
// server can write: the auditEventLabel entries of
// static/audit.js plus the enrollment events. An event not in the map is
// shown with "_" replaced by spaces and the first letter upper-cased.
var slackEventNames = map[string]string{
	"requested":                  "Agent asked",
	"approved":                   "Approved",
	"denied":                     "Denied",
	"expired":                    "Expired",
	"cancelled":                  "Cancelled",
	"auto_approved":              "Approved automatically",
	"issue_failed":               "Could not issue access",
	"issued":                     "Access issued",
	"cleaned":                    "Cleaned up",
	"revoked":                    "Revoked",
	"approve_failed":             "Approval failed",
	"approval_recorded":          "Approval recorded",
	"policy_applied":             "Policy changed",
	"model_migrated":             "Policy and targets moved to the 0.4 model",
	"proposal_denied":            "Policy change denied",
	"proposal_approval_recorded": "Policy change approval recorded",
	"charter_requested":          "Team-lead permission requested",
	"refusals_coalesced":         "Refusals counted, not listed",
	"agent_decision_refused":     "An agent decision was refused",
	"charter_refused":            "A team-lead permission request was refused",
	"worker_refused":             "A helper agent request was refused",
	"auth_failed":                "An agent token was refused",
	"charter_approved":           "Team-lead permission approved",
	"charter_denied":             "Team-lead permission denied",
	"charter_revoked":            "Team-lead permission revoked",
	"charter_expired":            "Team-lead permission expired",
	"worker_created":             "Helper agent created",
	"workers_revoked":            "Helper agents stopped",
	"standing_used":              "Automatic approval used",
	"standing_revoked":           "Automatic approval revoked",
	"standing_expired":           "Automatic approval expired",
	"invite_created":             "Invite sent",
	"invite_cancelled":           "Invite cancelled",
	"invite_redeemed":            "Invite used",
	"passkey_registered":         "Passkey added",
	"passkey_added":              "Passkey added",
	"passkey_removed":            "Passkey removed",
	"passkey_addition_requested": "Passkey addition requested",
	"passkey_addition_cancelled": "Passkey addition cancelled",
	"person_rekeyed":             "Person re-keyed",
	"rekey_requested":            "Re-key requested",
	"rekey_cancelled":            "Re-key cancelled",
	"sessions_ended":             "Sessions ended",
	"pause_flag_cleared":         "Pause flag cleared",
	"site_pause_refused":         "Pause refused",
	"signed_in":                  "Signed in",
	"key_generated":              "Key generated",
	"ca_pinned":                  "SSH CA pinned",
	"saml_pinned":                "SAML certificate pinned",
	"key_repinned":               "Key pinned again",
	"ca_rotation_staged":         "SSH CA rotation staged",
	"ca_rotation_switched":       "SSH CA switched to the new key",
	"ca_rotation_cancelled":      "SSH CA rotation cancelled",
	"ca_rotation_completed":      "SSH CA rotation completed",
	"sessions_restored":          "Sessions restored",
	"sessions_dropped":           "Sessions dropped",
	"notify_set":                 "Notifications set",
	"notify_cleared":             "Notifications cleared",
	"agent_suspended":            "Agent suspended",
	"agent_resumed":              "Agent resumed",
	"agent_removed":              "Agent removed",
	"site_paused":                "aja paused: no new requests",
	"site_resumed":               "aja resumed",
	"agent_renamed":              "Agent renamed",
	"agent_labels_changed":       "Agent labels changed",
	"enrollment_requested":       "Agent asked to join",
	"agent_enrolled":             "Agent approved to join",
	"enrollment_denied":          "Agent refused",
	"enrollment_expired":         "Join request expired",
	"pool_created":               "Agent pool created",
	"pool_updated":               "Agent pool changed",
	"pool_key_exported":          "Pool key exported",
	"pool_key_rotated":           "Pool key replaced",
	"pool_revoked":               "Agent pool revoked",
	"pool_deleted":               "Agent pool deleted",
	"pool_agents_removed":        "Pool agents removed",
	"webhook_test":               "Test message, no action needed",
	"site_webhook_added":         "Webhook added",
	"site_webhook_changed":       "Webhook changed",
	"site_webhook_removed":       "Webhook removed",
	"site_webhook_tested":        "Webhook tested",
	"slack_channel_added":        "Slack channel added",
	"slack_channel_changed":      "Slack channel changed",
	"slack_channel_removed":      "Slack channel removed",
	"slack_linked":               "Slack account linked",
	"slack_unlinked":             "Slack account unlinked",
}

// slackEventName returns the plain-English name of an audit event: the
// slackEventNames entry when present, otherwise the name with "_" replaced
// by spaces and the first letter upper-cased.
func slackEventName(ev string) string {
	if name, ok := slackEventNames[ev]; ok {
		return name
	}
	s := strings.ReplaceAll(ev, "_", " ")
	if s != "" {
		s = strings.ToUpper(s[:1]) + s[1:]
	}
	return s
}

// requestWhat is the "what" of a request event for a Slack message: for ssh
// "<login>@<host>" and the command in a code span, for k8s the verbs, the
// resource, the namespace and the cluster, for aws the account and role.
// Requester fields are slackClean-ed here (aja's own code span is kept); the
// caller still escapes & < > (slackEntities or slackEscape).
func requestWhat(ev AuditEvent) string {
	var b strings.Builder
	if ev.Kind == "aws" {
		if ev.AWS != nil {
			b.WriteString("AWS " + slackClean(ev.AWS.Account+"/"+ev.AWS.Role))
		} else {
			b.WriteString("AWS")
		}
	} else if ev.Kind == "k8s" {
		if len(ev.Rules) == 0 && ev.Cluster == "" && ev.Namespace == "" {
			return ""
		}
		verbs := ""
		resource := ""
		if len(ev.Rules) > 0 {
			verbs = slackClean(strings.Join(ev.Rules[0].Verbs, ","))
			resource = slackClean(ev.Rules[0].Resource)
		}
		b.WriteString(fmt.Sprintf("%s %s in %s on %s", verbs, resource, slackClean(ev.Namespace), slackClean(ev.Cluster)))
	} else if ev.Kind == "ssh" {
		if ev.Login == "" && ev.Host == "" {
			return ""
		}
		b.WriteString(slackClean(ev.Login) + "@" + slackClean(ev.Host))
		if ev.Command != "" {
			// aja's own code span around the cleaned command.
			b.WriteString(" `" + slackClean(ev.Command) + "`")
		}
	}
	return b.String()
}

// slackSummary renders the one-line Slack summary:
// "aja: <Name>" for the event, then, for a request event (Kind "ssh" or
// "k8s"), ": <agent> — <what>" (ssh: "<login>@<host>" plus " `<command>`" if
// a command is set; k8s: "<verbs joined by ,> <resource> in <namespace> on
// <cluster>"), and for any other event " — agent <agent>" when the agent is
// set; then " (by <person>)" (request events) or " (<person>)" (other events)
// when the person is set, and " — failed: <error>" when the error is set.
// An event with no agent (e.g. signed_in) is simply "aja: <Name>". It never
// prints ev.ID, credential ids or empty fields. The whole summary is
// made safe for Slack: event fields go
// through slackClean (no formatting, no line breaks) and the whole summary
// through slackEntities (& < >), so they cannot inject Slack markup or links.
func slackSummary(ev AuditEvent) string {
	var b strings.Builder
	b.WriteString("aja: " + slackEventName(ev.Event))
	if ev.Kind == "ssh" || ev.Kind == "k8s" || ev.Kind == "aws" {
		b.WriteString(": " + slackClean(agentWithTag(ev.Agent, ev.AgentInst)) + " — ")
		b.WriteString(requestWhat(ev))
		if ev.Person != nil && *ev.Person != "" {
			b.WriteString(" (by " + slackClean(*ev.Person) + ")")
		}
	} else {
		if ev.Agent != "" {
			b.WriteString(" — agent " + slackClean(agentWithTag(ev.Agent, ev.AgentInst)))
		}
		if ev.Person != nil && *ev.Person != "" {
			b.WriteString(" (" + slackClean(*ev.Person) + ")")
		}
	}
	if ev.Error != nil && *ev.Error != "" {
		b.WriteString(" — failed: " + slackClean(*ev.Error))
	}
	return slackEntities(b.String())
}

// hmacSHA256Hex returns the hex HMAC-SHA256 of msg under key.
func hmacSHA256Hex(key []byte, msg string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(msg))
	return hex.EncodeToString(mac.Sum(nil))
}

// replaceSite makes the hooks set in the web UI exactly want, without
// stopping the dispatcher and without a restart. Hooks of the config file are
// not touched. A hook in want that is already running (same siteKey: id,
// format and URL) keeps its queue and its worker, so a rename or an event edit
// loses nothing. Turning a hook off removes it from want, which retires it and
// drops what is still queued. A new one gets a worker. One that is no longer
// wanted is retired: its queue is closed, its worker skips what is still
// queued and sends no retry, and a request already on the wire finishes.
//
// It holds the write lock of sendMu, which publish holds for reading while it
// sends to the queues: a queue is closed only when no publish is using it,
// and nothing is sent on a closed queue. After stop it does nothing. It never
// waits for a worker, so a slow destination can not hold it up.
func (d *dispatcher) replaceSite(want []*webhookDelivery) {
	d.sendMu.Lock()
	defer d.sendMu.Unlock()
	if d.closed {
		return
	}
	running := map[string]*webhookDelivery{}
	kept := make([]*webhookDelivery, 0, len(d.hooks)+len(want))
	for _, dl := range d.hooks {
		if dl.siteID == "" {
			kept = append(kept, dl)
		} else {
			running[dl.siteKey] = dl
		}
	}
	for _, dl := range want {
		if ex, ok := running[dl.siteKey]; ok {
			// Same id, format and URL: the queue and worker stay. A rename
			// or an event-list edit is applied in place (publish reads the
			// events under the read lock, which this write lock excludes).
			ex.events = dl.events
			ex.siteName.Store(dl.siteName.Load())
			kept = append(kept, ex)
			delete(running, dl.siteKey)
			continue
		}
		kept = append(kept, dl)
		d.wait.Add(1)
		go d.work(dl)
	}
	for _, dl := range running {
		dl.retired.Store(true)
		close(dl.ch)
	}
	d.hooks = kept
}

// sendTest sends one event to the hook now, once, and reports whether the
// destination accepted it and the error code if not. The hook need not be
// running. It is used for the test button: the same client, and so the same
// address guard, as a real delivery.
func (d *dispatcher) sendTest(dl *webhookDelivery, ev AuditEvent) (bool, string) {
	we := webhookEvent{ev: ev, id: newEventID()}
	body, err := d.bodyFor(dl, ev)
	if err != nil {
		return false, "internal"
	}
	ctx, cancel := context.WithTimeout(d.ctx, webhookTimeout+time.Second)
	defer cancel()
	_, code := d.attempt(ctx, dl, we, body)
	return code == "", code
}
