package server

// The Slack app (0.5.3). One Slack app per aja install, with a bot token.
//
//   - An admin adds Slack channels in Site settings and chooses, for each, the
//     groups of notifications that go there. A request is ONE message per
//     channel: aja posts it when the request is made and updates the same
//     message as the request moves (approved, denied, issued, revoked,
//     expired). The channel and the message time stamp of each request are
//     kept in slack.json, so the update still works after a restart. Every
//     other event is a plain post.
//   - A person may link their Slack account (verified with a one-time code
//     sent to that Slack user) and then gets direct messages for what they
//     would get on ntfy.
//
// Slack never approves anything: the messages carry a link button, no
// interactive buttons. aja is not reachable from the internet, and an
// approval is always a passkey on aja's page.
//
// The bot token is in the file slack.bot_token_file. It is read at each call.
// It is never logged, never in an error, never in the API. The API host is
// fixed to https://slack.com/api; only a test changes it.
//
// Sends go through the outbox (kind "slack"), so a restart does not lose
// them. One worker sends them in order, so the messages of one request are
// posted and updated in the order of the events. A 429 answer is retried
// after the Retry-After time.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/secretfile"
)

const (
	// slackAPIBase is the Slack API. It is a constant: no config or API
	// changes it.
	slackAPIBase = "https://slack.com/api"
	// slackChannelMax is the number of Slack channels an admin may add.
	slackChannelMax = 20
	// slackMsgMax is the number of request messages that are remembered.
	slackMsgMax = 5000
	// slackCodeTTL is how long a link code is valid.
	slackCodeTTL = 10 * time.Minute
	// slackCodeTries is the number of wrong codes after which the code is void.
	slackCodeTries = 5
	// slackLinkPerHour is the number of link codes one person may ask for in
	// an hour; slackLinkPerUserHour is the same for one Slack user, whoever
	// asks.
	slackLinkPerHour     = 5
	slackLinkPerUserHour = 3
	// slackQueueCap is the size of the send queue.
	slackQueueCap = 1024
	// slackRetryAfterMax is the longest wait for a Retry-After header.
	slackRetryAfterMax = 60 * time.Second
	// slackTimeout is the time limit of one Slack call.
	slackTimeout = 10 * time.Second
	// slackCooldown is how long a person may not link a Slack account after
	// an owner removed their link.
	slackCooldown = 24 * time.Hour
	// slackKeepMessages is how long a message of a request that is gone stays
	// in the file even when its last update is not a final one.
	slackKeepMessages = 7 * 24 * time.Hour
)

var (
	slackChannelPattern = regexp.MustCompile(`^[CG][A-Z0-9]{8,20}$`)
	slackUserPattern    = regexp.MustCompile(`^[UW][A-Z0-9]{8,20}$`)
)

// slackGroup is a kind of notification an admin can send to a channel.
type slackGroup struct {
	ID     string   `json:"id"`
	Label  string   `json:"label"`
	Hint   string   `json:"hint"`
	Events []string `json:"-"`
	Page   string   `json:"-"` // the aja page a plain message links to
}

// slackGroups are the groups, in the order the page shows them.
var slackGroups = []slackGroup{
	{ID: "requests", Label: "Requests", Hint: "Each request is one message. It changes when the request is waiting, approved, denied, issued, revoked or expired.",
		Events: []string{"requested", "auto_approved", "approval_recorded", "approved", "denied", "issued", "issue_failed", "revoked", "cleaned", "expired", "cancelled"}, Page: "/"},
	{ID: "agents", Label: "Agents", Hint: "An agent asks to join, joins, is refused, suspended, resumed or removed. A team-lead permission is asked for, revoked or expires.",
		Events: []string{"agent_enroll_requested", "enrollment_requested", "agent_enrolled", "agent_enroll_denied", "enrollment_denied", "agent_suspended", "agent_resumed", "agent_removed", "charter_requested", "charter_revoked", "charter_expired"}, Page: "/agents"},
	{ID: "policy", Label: "Policy changes", Hint: "A policy change is approved or denied.",
		Events: []string{"policy_applied", "proposal_denied", "proposal_approval_recorded"}, Page: "/rules"},
	{ID: "pause", Label: "Pause and resume", Hint: "aja is paused or resumed.",
		Events: []string{"site_paused", "site_resumed"}, Page: "/teams"},
	{ID: "keys", Label: "Keys and CA rotation", Hint: "A key is made or pinned, or the SSH CA is rotated.",
		Events: []string{"key_generated", "key_repinned", "ca_pinned", "saml_pinned", "ca_rotation_staged", "ca_rotation_switched", "ca_rotation_cancelled", "ca_rotation_completed"}, Page: "/site"},
	{ID: "refusals", Label: "Refusals summary", Hint: "A count of the requests that the policy refused. Single refusals are not posted.",
		Events: []string{AuditEventRefusalsCoalesced}, Page: "/history"},
	{ID: "report", Label: "Weekly report", Hint: "The weekly summary, when the weekly push is on.", Page: "/report"},
}

// slackGroupOf returns the group of an audit event ("" for none).
func slackGroupOf(ev AuditEvent) string {
	if ev.Event == AuditEventRefusalsCoalesced && ev.Reason != nil && *ev.Reason == AuditEventAuthFailed {
		return ""
	}
	for _, g := range slackGroups {
		if slices.Contains(g.Events, ev.Event) {
			return g.ID
		}
	}
	return ""
}

func slackGroupKnown(id string) bool {
	return slices.ContainsFunc(slackGroups, func(g slackGroup) bool { return g.ID == id })
}

// slackPageOf is the aja page a message of the group links to: a request's
// own page for a request event.
func (s *Server) slackPageOf(group string, ev *AuditEvent) string {
	base := strings.TrimRight(s.cfg.PublicURL, "/")
	if group == "requests" && ev != nil && ev.ID != "" {
		return base + "/r/" + ev.ID
	}
	for _, g := range slackGroups {
		if g.ID == group {
			return base + g.Page
		}
	}
	return base + "/"
}

// slackChannel is one Slack channel set in Site settings.
type slackChannel struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Channel   string   `json:"channel"` // the Slack channel id (C... or G...)
	Groups    []string `json:"groups"`
	Enabled   bool     `json:"enabled"`
	CreatedBy string   `json:"created_by"`
	CreatedAt int64    `json:"created_at"`
	UpdatedBy string   `json:"updated_by"`
	UpdatedAt int64    `json:"updated_at"`
}

// slackLink is a person's linked Slack account.
type slackLink struct {
	UserID   string `json:"user_id"`
	Mode     string `json:"mode"` // "both" (ntfy too) or "slack_only"
	LinkedAt int64  `json:"linked_at"`
}

// slackMsg is the Slack message of one request in one channel.
type slackMsg struct {
	Channel string `json:"channel"` // the Slack channel id it was posted in
	TS      string `json:"ts"`
	Rank    int    `json:"rank"`
	Summary string `json:"summary,omitempty"`
	At      int64  `json:"at"`
}

// slackFile is the content of slack.json.
type slackFile struct {
	Version  int                             `json:"version"`
	Channels []*slackChannel                 `json:"channels"`
	Links    map[string]*slackLink           `json:"links"`
	Messages map[string]map[string]*slackMsg `json:"messages"` // request id, then our channel id
	// Cooldowns holds, by person, the time (unix seconds) until which the
	// person may not link a Slack account: an owner removed the link.
	Cooldowns map[string]int64 `json:"cooldowns,omitempty"`
}

// blockedLocked reports whether the person may not link now. Caller holds sv.mu.
func (sv *slackSvc) blockedLocked(person string, now time.Time) bool {
	until, ok := sv.data.Cooldowns[person]
	if !ok {
		return false
	}
	if now.Unix() >= until {
		delete(sv.data.Cooldowns, person)
		return false
	}
	return true
}

// slackHealth is the last result of a channel (in memory).
type slackHealth struct {
	OK   bool
	At   int64
	Code string
}

// slackPending is a link code that was sent and not yet entered.
type slackPending struct {
	userID  string
	hash    [32]byte
	expires time.Time
	tries   int
}

// slackSvc is the Slack app of one server. Its mutex is a leaf: nothing that
// holds it takes Server.mu or the audit lock.
type slackSvc struct {
	s      *Server
	path   string
	base   string
	client *http.Client
	// retryUnit is the time of one second of a Retry-After header (tests
	// shorten it).
	retryUnit time.Duration

	mu      sync.Mutex
	data    slackFile
	health  map[string]slackHealth
	pending map[string]*slackPending
	// asked holds the times of the link codes sent, by person and by Slack
	// user, for the limits.
	askedBy   map[string][]time.Time
	askedUser map[string][]time.Time

	q  chan *outboxEntry
	wg sync.WaitGroup
}

func (s *Server) slackStorePath() string {
	return filepath.Join(filepath.Dir(s.cfg.StateFile), "slack.json")
}

// initSlack loads slack.json and builds the service. It runs once in New.
func (s *Server) initSlack() error {
	sv := &slackSvc{
		s: s, path: s.slackStorePath(), base: slackAPIBase, retryUnit: time.Second,
		health: map[string]slackHealth{}, pending: map[string]*slackPending{},
		askedBy: map[string][]time.Time{}, askedUser: map[string][]time.Time{},
		q: make(chan *outboxEntry, slackQueueCap),
		client: &http.Client{
			Timeout: slackTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	raw, err := os.ReadFile(sv.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil {
		if err := json.Unmarshal(raw, &sv.data); err != nil {
			return fmt.Errorf("slack.json: %w", err)
		}
	}
	if sv.data.Links == nil {
		sv.data.Links = map[string]*slackLink{}
	}
	if sv.data.Messages == nil {
		sv.data.Messages = map[string]map[string]*slackMsg{}
	}
	s.slack = sv
	return nil
}

// start runs the worker. The worker ends with ctx. The first prune needs
// Server.mu, so it runs here and not in the worker: a worker that starts late
// could wait for a lock that a stopping server never gives back, and Stop waits
// for the worker. The caller does not hold Server.mu.
func (sv *slackSvc) start(ctx context.Context) {
	if sv == nil {
		return
	}
	sv.prune()
	sv.wg.Add(1)
	go sv.run(ctx)
}

// stop waits for the worker (the caller has cancelled its context).
func (sv *slackSvc) stop() {
	if sv == nil {
		return
	}
	sv.wg.Wait()
}

// enabled reports whether a bot token file is configured.
func (sv *slackSvc) enabled() bool {
	return sv != nil && sv.s.cfg.SlackEnabled()
}

// saveLocked writes slack.json. Caller holds sv.mu.
func (sv *slackSvc) saveLocked() error {
	sv.s.checkFence()
	d := sv.data
	if d.Channels == nil {
		d.Channels = []*slackChannel{}
	}
	d.Version = 1
	return writeFileAtomic(sv.path, d)
}

// ---------------------------------------------------------------------------
// The Slack API client

// slackResult is the outcome of one call.
type slackResult struct {
	OK bool
	// Code is "" on success, else the Slack error code, "http_NNN" or a
	// network code (dns, timeout, connect, tls, redirect).
	Code       string
	Retriable  bool
	RetryAfter time.Duration
	TS         string
	Channel    string // the channel id of the answer
}

// slackResp is the part of an answer that aja reads.
type slackResp struct {
	OK      bool            `json:"ok"`
	Error   string          `json:"error"`
	TS      string          `json:"ts"`
	Channel json.RawMessage `json:"channel"`
}

// slackRetriableCodes are the Slack error codes that are worth another try.
var slackRetriableCodes = map[string]bool{
	"ratelimited": true, "internal_error": true, "fatal_error": true,
	"service_unavailable": true, "request_timeout": true,
}

// token reads the bot token. The error never holds it.
func (sv *slackSvc) token() (string, error) {
	path := sv.s.cfg.Slack.BotTokenFile
	if err := config.CheckSecretFile("slack.bot_token_file", path); err != nil {
		return "", err
	}
	b, err := secretfile.Read(path)
	if err != nil {
		return "", err
	}
	tok := strings.TrimSpace(string(b))
	if tok == "" || len(tok) > 512 || strings.ContainsAny(tok, " \t\r\n") {
		return "", errors.New("slack.bot_token_file does not hold a token")
	}
	return tok, nil
}

// call posts one Slack API method. payload is sent as JSON. The log line has
// the method and the error code only: never the token, the payload or the
// message text.
func (sv *slackSvc) call(ctx context.Context, method string, payload any) slackResult {
	tok, err := sv.token()
	if err != nil {
		sv.s.logger().Warn("slack: no usable bot token", "err", err)
		return slackResult{Code: "no_token"}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return slackResult{Code: "internal"}
	}
	sv.mu.Lock()
	base, unit := sv.base, sv.retryUnit
	sv.mu.Unlock()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/"+method, bytes.NewReader(body))
	if err != nil {
		return slackResult{Code: "internal"}
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := sv.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		code := errorCode(err)
		sv.s.logger().Warn("slack: call failed", "method", method, "error", code)
		return slackResult{Code: code, Retriable: ctx.Err() == nil}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	switch {
	case resp.StatusCode == http.StatusTooManyRequests:
		secs, _ := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After")))
		secs = max(secs, 0)
		wait := min(time.Duration(secs)*unit, slackRetryAfterMax)
		sv.s.logger().Warn("slack: call rate limited", "method", method, "error", "ratelimited", "retry_after_seconds", secs)
		return slackResult{Code: "ratelimited", Retriable: true, RetryAfter: wait}
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		sv.s.logger().Warn("slack: call failed", "method", method, "error", "redirect")
		return slackResult{Code: "redirect"}
	case resp.StatusCode >= 500:
		sv.s.logger().Warn("slack: call failed", "method", method, "status", resp.StatusCode)
		return slackResult{Code: "http_" + strconv.Itoa(resp.StatusCode), Retriable: true}
	case resp.StatusCode != http.StatusOK:
		sv.s.logger().Warn("slack: call failed", "method", method, "status", resp.StatusCode)
		return slackResult{Code: "http_" + strconv.Itoa(resp.StatusCode)}
	}
	var sr slackResp
	if json.Unmarshal(raw, &sr) != nil {
		sv.s.logger().Warn("slack: call failed", "method", method, "error", "bad_answer")
		return slackResult{Code: "bad_answer"}
	}
	if !sr.OK {
		code := sr.Error
		if code == "" || len(code) > 64 || strings.Trim(code, "abcdefghijklmnopqrstuvwxyz0123456789_") != "" {
			code = "error"
		}
		sv.s.logger().Warn("slack: call failed", "method", method, "error", code)
		return slackResult{Code: code, Retriable: slackRetriableCodes[code]}
	}
	return slackResult{OK: true, TS: sr.TS, Channel: slackChannelID(sr.Channel)}
}

// slackChannelID reads the channel of an answer: a string (chat.*) or an
// object with an id (conversations.open).
func slackChannelID(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var o struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(raw, &o) == nil {
		return o.ID
	}
	return ""
}

// ---------------------------------------------------------------------------
// Messages

// slackClean makes requester-controlled text inert in Slack mrkdwn: every
// control character, line break, invisible format character (bidi overrides,
// zero-width) and non-plain space becomes a space (so it cannot start a "> "
// quote line, a fake list or reorder what is shown) and each of * _ ~ ` becomes a space (so it cannot
// add bold, italic, strike or code, or end a code span). Blunt on purpose:
// the text is for a human to read, not to be exact. It does not escape & < >.
func slackClean(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '*', r == '_', r == '~', r == '`', unicode.IsControl(r),
			unicode.Is(unicode.Cf, r), unicode.Is(unicode.Z, r):
			return ' '
		}
		return r
	}, s)
}

// slackEntities escapes the three characters that Slack treats as markup.
func slackEntities(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	return strings.ReplaceAll(s, ">", "&gt;")
}

// slackEscape is the one way requester text goes into Slack mrkdwn, for the
// Slack app and the webhook alike: slackClean, then slackEntities.
func slackEscape(s string) string {
	return slackEntities(slackClean(s))
}

// slackBlocks builds a message: a text section, an optional context line and
// a link button. The button opens a page of aja. It does not call Slack
// back.
func slackBlocks(text, context, link string) []map[string]any {
	blocks := []map[string]any{
		{"type": "section", "text": map[string]any{"type": "mrkdwn", "text": text}},
	}
	if context != "" {
		blocks = append(blocks, map[string]any{"type": "context", "elements": []map[string]any{{"type": "mrkdwn", "text": context}}})
	}
	return slackButton(blocks, link)
}

// slackPlainBlocks builds a message whose text Slack shows exactly as given:
// a header and a plain_text section, so agent-controlled text cannot become
// markup and nothing has to be stripped (db_admin stays db_admin).
func slackPlainBlocks(title, body, link string) []map[string]any {
	title = slackClip(title, 150)
	blocks := []map[string]any{
		{"type": "header", "text": map[string]any{"type": "plain_text", "text": title}},
	}
	if body != "" {
		blocks = append(blocks, map[string]any{"type": "section", "text": map[string]any{"type": "plain_text", "text": slackClip(body, 3000)}})
	}
	return slackButton(blocks, link)
}

// slackButton adds the "Open in aja" link button when link is a web URL.
func slackButton(blocks []map[string]any, link string) []map[string]any {
	if strings.HasPrefix(link, "https://") || strings.HasPrefix(link, "http://") {
		blocks = append(blocks, map[string]any{"type": "actions", "elements": []map[string]any{
			{"type": "button", "text": map[string]any{"type": "plain_text", "text": "Open in aja"}, "url": link},
		}})
	}
	return blocks
}

// slackClip cuts s to at most n runes, the limit Slack sets for a block.
func slackClip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// slackRankFinal is the lowest rank of a final state: a message there is
// never replaced by another final state, and prune may drop it once its
// request is gone.
const slackRankFinal = 4

// slackRequestState is the label and the rank of the state a request event
// puts the request in. A message is only moved to a higher rank (a later
// state), and a final state is never replaced by another of the same rank.
func slackRequestState(ev AuditEvent) (label string, rank int) {
	by := ""
	if ev.Person != nil && *ev.Person != "" {
		by = " by " + slackEscape(*ev.Person)
	}
	switch ev.Event {
	case "requested":
		return "Waiting for approval", 0
	case "approval_recorded":
		return "Waiting: approval recorded" + by, 1
	case "auto_approved":
		l := "Approved automatically"
		if ev.Rule != nil && *ev.Rule != "" {
			l += " (rule " + slackEscape(*ev.Rule) + ")"
		}
		return l, 2
	case "approved":
		return "Approved" + by, 2
	case "issued":
		return "Access issued", 3
	case "denied":
		return "Denied" + by, slackRankFinal
	case "issue_failed":
		return "Could not issue access", slackRankFinal
	case "cancelled":
		return "Cancelled", slackRankFinal
	case "cleaned", "expired":
		return "Expired", slackRankFinal
	case "revoked":
		return "Revoked" + by, slackRankFinal + 1
	}
	return slackEventName(ev.Event), 0
}

func slackRankOK(cur, next int) bool {
	return next > cur || (next == cur && next < slackRankFinal)
}

// requestMessage builds the text and blocks of the message of a request. what
// must come from requestWhat (its requester fields are already cleaned).
func (s *Server) requestMessage(ev AuditEvent, what string) (string, []map[string]any) {
	label, _ := slackRequestState(ev)
	text := "*" + label + "*"
	line := ""
	if ev.Agent != "" {
		line = slackEscape(agentWithTag(ev.Agent, ev.AgentInst))
	}
	if what != "" {
		if line != "" {
			line += " — "
		}
		line += slackEntities(what) // what is requestWhat: already slackClean-ed, keeps aja's code span
	}
	if line != "" {
		text += "\n" + line
	}
	if ev.Event == "requested" && ev.Approval != nil && ev.Approval.ExpiresAt != "" {
		if t, err := time.Parse(time.RFC3339, ev.Approval.ExpiresAt); err == nil {
			text += fmt.Sprintf("\nDecide before <!date^%d^{time}|%s>", t.Unix(), t.UTC().Format("15:04 UTC"))
		}
	}
	ctx := ""
	if ev.ID != "" {
		ctx = "Request " + slackEscape(ev.ID)
	}
	fallback := "aja: " + strings.NewReplacer("*", "").Replace(label)
	if line != "" {
		fallback += ": " + strings.NewReplacer("`", "").Replace(line)
	}
	return fallback, slackBlocks(text, ctx, s.slackPageOf("requests", &ev))
}

// ---------------------------------------------------------------------------
// Publish and the worker

// publish queues the Slack messages of one audit event: one for each
// enabled channel whose groups include the event. It never blocks and never
// fails the caller (it runs from the audit writer).
func (sv *slackSvc) publish(ev AuditEvent) {
	if !sv.enabled() {
		return
	}
	group := slackGroupOf(ev)
	if group == "" {
		return
	}
	evCopy := ev
	sv.queueFor(group, func(ch *slackChannel) *outboxEntry {
		return &outboxEntry{Event: &evCopy, EventID: newEventID()}
	})
}

// postPlain queues a plain message (no audit event) of a group, for example
// the weekly report.
func (sv *slackSvc) postPlain(group, title, click, body string) {
	if !sv.enabled() {
		return
	}
	sv.queueFor(group, func(ch *slackChannel) *outboxEntry {
		return &outboxEntry{Title: title, Click: click, Body: body}
	})
}

// queueFor makes one outbox entry for each enabled channel with the group,
// saves them in the outbox in one write, and queues them for the worker.
func (sv *slackSvc) queueFor(group string, mk func(ch *slackChannel) *outboxEntry) {
	sv.mu.Lock()
	var entries []*outboxEntry
	now := time.Now().Unix()
	for _, ch := range sv.data.Channels {
		if !ch.Enabled || !slices.Contains(ch.Groups, group) {
			continue
		}
		e := mk(ch)
		e.ID = newEventID() + ":slack:" + ch.ID
		e.Kind = "slack"
		e.At = now
		e.Hook = "ch:" + ch.ID
		// Priority holds the group of a message: a slack entry has no use
		// for the ntfy priority.
		e.Priority = group
		entries = append(entries, e)
	}
	sv.mu.Unlock()
	sv.enqueue(entries...)
}

// enqueueDM queues a direct message to a person who linked a Slack account.
func (sv *slackSvc) enqueueDM(person, title, click, body string) {
	if !sv.enabled() {
		return
	}
	sv.enqueue(&outboxEntry{
		ID: newEventID() + ":slack:dm", Kind: "slack", At: time.Now().Unix(),
		Hook: "dm:" + person, Person: person, Title: title, Click: click, Body: body,
	})
}

func (sv *slackSvc) enqueue(entries ...*outboxEntry) {
	if len(entries) == 0 {
		return
	}
	if err := sv.s.outbox.add(entries...); err != nil {
		sv.s.logger().Warn("slack: messages not saved for a restart", "err", err)
	}
	for _, e := range entries {
		select {
		case sv.q <- e:
		default:
			sv.s.logger().Warn("slack: queue full, a message was dropped")
			sv.s.outbox.done(e.ID)
		}
	}
}

// replay queues the Slack messages that the outbox still holds (after a
// start). One that is too old is dropped.
func (sv *slackSvc) replay() {
	if sv == nil || sv.s.outbox == nil {
		return
	}
	now := sv.s.Now()
	for _, e := range sv.s.outbox.list() {
		if e.Kind != "slack" {
			continue
		}
		e := e
		if e.expired(now) || !sv.enabled() {
			sv.s.logger().Warn("slack: dropping a message that is too old or has no bot token", "hook", e.Hook)
			sv.s.outbox.done(e.ID)
			continue
		}
		select {
		case sv.q <- &e:
		default:
			sv.s.outbox.done(e.ID)
		}
	}
}

// run is the worker: it sends the queue in order, and now and then removes
// the messages of requests that are gone.
func (sv *slackSvc) run(ctx context.Context) {
	defer sv.wg.Done()
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			sv.prune()
		case e := <-sv.q:
			if sv.send(ctx, e) {
				sv.s.outbox.done(e.ID)
			}
		}
	}
}

// send delivers one queued message, with retries. It returns false when the
// stop cut it short (the entry stays in the outbox).
func (sv *slackSvc) send(ctx context.Context, e *outboxEntry) bool {
	for attempt := 1; attempt <= webhookMaxAttempts; attempt++ {
		res, dropped := sv.attempt(ctx, e)
		if dropped {
			return true
		}
		if strings.HasPrefix(e.Hook, "ch:") {
			sv.setHealth(strings.TrimPrefix(e.Hook, "ch:"), res)
		}
		if res.OK || !res.Retriable {
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		if attempt == webhookMaxAttempts {
			sv.s.logger().Warn("slack: giving up", "attempts", webhookMaxAttempts, "hook", e.Hook)
			return true
		}
		wait := max(webhookBackoffs[attempt-1], res.RetryAfter)
		select {
		case <-ctx.Done():
			return false
		case <-time.After(wait):
		}
	}
	return true
}

func (sv *slackSvc) setHealth(chID string, res slackResult) {
	sv.mu.Lock()
	sv.health[chID] = slackHealth{OK: res.OK, At: time.Now().Unix(), Code: res.Code}
	sv.mu.Unlock()
}

// channelByID returns a copy of the channel, or nil.
func (sv *slackSvc) channelByID(id string) *slackChannel {
	sv.mu.Lock()
	defer sv.mu.Unlock()
	if i := sv.channelIndexLocked(id); i >= 0 {
		cp := *sv.data.Channels[i]
		return &cp
	}
	return nil
}

// channelIndexLocked returns the index of the channel, or -1. Caller holds
// sv.mu.
func (sv *slackSvc) channelIndexLocked(id string) int {
	return slices.IndexFunc(sv.data.Channels, func(c *slackChannel) bool { return c.ID == id })
}

// nameTakenLocked reports whether a channel other than except has the name
// (case-insensitive). Caller holds sv.mu.
func (sv *slackSvc) nameTakenLocked(name, except string) bool {
	return slices.ContainsFunc(sv.data.Channels, func(c *slackChannel) bool {
		return c.ID != except && strings.EqualFold(c.Name, name)
	})
}

// withoutChannel returns a copy of msgs without the messages of one channel
// (a request left with none is dropped).
func withoutChannel(msgs map[string]map[string]*slackMsg, chID string) map[string]map[string]*slackMsg {
	out := make(map[string]map[string]*slackMsg, len(msgs))
	for req, byCh := range msgs {
		cp := maps.Clone(byCh)
		delete(cp, chID)
		if len(cp) > 0 {
			out[req] = cp
		}
	}
	return out
}

// attempt makes one try. dropped is true when there is nothing to send any
// more (the channel was removed or turned off, the person unlinked).
func (sv *slackSvc) attempt(ctx context.Context, e *outboxEntry) (res slackResult, dropped bool) {
	if strings.HasPrefix(e.Hook, "dm:") {
		sv.mu.Lock()
		link := sv.data.Links[e.Person]
		var userID string
		if link != nil {
			userID = link.UserID
		}
		sv.mu.Unlock()
		if userID == "" {
			return slackResult{}, true
		}
		return sv.sendDM(ctx, userID, e.Title, e.Click, e.Body), false
	}
	ch := sv.channelByID(strings.TrimPrefix(e.Hook, "ch:"))
	if ch == nil || !ch.Enabled {
		return slackResult{}, true
	}
	if e.Event != nil {
		group := slackGroupOf(*e.Event)
		if group == "requests" {
			return sv.sendRequest(ctx, ch, *e.Event), false
		}
		text := slackSummary(*e.Event)
		return sv.post(ctx, ch.Channel, text, slackBlocks(text, "", sv.s.slackPageOf(group, e.Event))), false
	}
	return sv.post(ctx, ch.Channel, slackEscape(e.Title), slackPlainBlocks(e.Title, e.Body, e.Click)), false
}

func (sv *slackSvc) post(ctx context.Context, channel, fallback string, blocks []map[string]any) slackResult {
	return sv.call(ctx, "chat.postMessage", map[string]any{
		"channel": channel, "text": fallback, "blocks": blocks, "unfurl_links": false, "unfurl_media": false,
	})
}

// sendRequest posts the message of a request, or updates it in place when
// the channel has one.
func (sv *slackSvc) sendRequest(ctx context.Context, ch *slackChannel, ev AuditEvent) slackResult {
	_, rank := slackRequestState(ev)
	what := requestWhat(ev)
	sv.mu.Lock()
	var ref slackMsg
	have := false
	if m := sv.data.Messages[ev.ID][ch.ID]; m != nil && ev.ID != "" {
		ref, have = *m, true
	}
	sv.mu.Unlock()
	if have {
		if !slackRankOK(ref.Rank, rank) {
			return slackResult{OK: true} // a late event of an earlier state
		}
		if what == "" {
			what = ref.Summary
		}
	}
	fallback, blocks := sv.s.requestMessage(ev, what)
	if have {
		res := sv.call(ctx, "chat.update", map[string]any{
			"channel": ref.Channel, "ts": ref.TS, "text": fallback, "blocks": blocks,
		})
		if res.OK {
			sv.setMsg(ev.ID, ch.ID, slackMsg{Channel: ref.Channel, TS: ref.TS, Rank: rank, Summary: what, At: time.Now().Unix()})
			return res
		}
		switch res.Code {
		case "message_not_found", "cant_update_message", "edit_window_closed", "channel_not_found":
			// The old message is gone: post a new one.
		default:
			return res
		}
	}
	res := sv.post(ctx, ch.Channel, fallback, blocks)
	if res.OK && ev.ID != "" && res.TS != "" {
		c := res.Channel
		if c == "" {
			c = ch.Channel
		}
		sv.setMsg(ev.ID, ch.ID, slackMsg{Channel: c, TS: res.TS, Rank: rank, Summary: what, At: time.Now().Unix()})
	}
	return res
}

// setMsg remembers the message of a request in a channel, and keeps the file
// to slackMsgMax messages.
func (sv *slackSvc) setMsg(reqID, chID string, m slackMsg) {
	sv.mu.Lock()
	defer sv.mu.Unlock()
	if sv.data.Messages[reqID] == nil {
		sv.data.Messages[reqID] = map[string]*slackMsg{}
	}
	sv.data.Messages[reqID][chID] = &m
	sv.trimLocked()
	if err := sv.saveLocked(); err != nil {
		sv.s.logger().Warn("slack: could not save slack.json", "err", err)
	}
}

// trimLocked drops the oldest messages above slackMsgMax.
func (sv *slackSvc) trimLocked() {
	n := 0
	for _, m := range sv.data.Messages {
		n += len(m)
	}
	if n <= slackMsgMax {
		return
	}
	type ent struct {
		req, ch string
		at      int64
	}
	var all []ent
	for r, m := range sv.data.Messages {
		for c, v := range m {
			all = append(all, ent{r, c, v.At})
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].at < all[j].at })
	for _, e := range all[:n-slackMsgMax] {
		delete(sv.data.Messages[e.req], e.ch)
		if len(sv.data.Messages[e.req]) == 0 {
			delete(sv.data.Messages, e.req)
		}
	}
}

// prune removes the messages of the requests that are gone: a message whose
// request no longer exists and whose last update was a final one (or is old).
func (sv *slackSvc) prune() {
	if sv == nil {
		return
	}
	// Server.mu first, then the Slack lock: the order of the whole server.
	sv.s.mu.Lock()
	live := make(map[string]bool, len(sv.s.requests))
	for id := range sv.s.requests {
		live[id] = true
	}
	sv.s.mu.Unlock()
	sv.mu.Lock()
	defer sv.mu.Unlock()
	changed := false
	old := time.Now().Add(-slackKeepMessages).Unix()
	for req, byCh := range sv.data.Messages {
		if live[req] {
			continue
		}
		for chID, m := range byCh {
			if m.Rank >= slackRankFinal || m.At < old {
				delete(byCh, chID)
				changed = true
			}
		}
		if len(byCh) == 0 {
			delete(sv.data.Messages, req)
		}
	}
	if changed {
		if err := sv.saveLocked(); err != nil {
			sv.s.logger().Warn("slack: could not save slack.json", "err", err)
		}
	}
}

// sendDM sends a direct message to a Slack user: it opens the conversation
// and posts in it.
func (sv *slackSvc) sendDM(ctx context.Context, userID, title, click, body string) slackResult {
	open := sv.call(ctx, "conversations.open", map[string]any{"users": userID})
	if !open.OK {
		return open
	}
	if open.Channel == "" {
		return slackResult{Code: "bad_answer"}
	}
	return sv.post(ctx, open.Channel, slackEscape(title), slackPlainBlocks(title, body, click))
}

// ---------------------------------------------------------------------------
// Links of persons (used by the ntfy sender)

// linkOf returns the person's link, or nil (also nil when the Slack app is off).
func (sv *slackSvc) linkOf(person string) *slackLink {
	if !sv.enabled() {
		return nil
	}
	sv.mu.Lock()
	defer sv.mu.Unlock()
	if l := sv.data.Links[person]; l != nil {
		cp := *l
		return &cp
	}
	return nil
}

// ---------------------------------------------------------------------------
// API of a person: link, confirm, mode, unlink

type slackMeView struct {
	Enabled bool   `json:"enabled"`
	Linked  bool   `json:"linked"`
	UserID  string `json:"user_id,omitempty"`
	Mode    string `json:"mode,omitempty"`
	Pending bool   `json:"pending"`
}

func (sv *slackSvc) meView(person string) slackMeView {
	v := slackMeView{Enabled: sv.enabled()}
	sv.mu.Lock()
	defer sv.mu.Unlock()
	if l := sv.data.Links[person]; l != nil {
		v.Linked, v.UserID, v.Mode = true, l.UserID, l.Mode
	}
	if p := sv.pending[person]; p != nil && sv.s.Now().Before(p.expires) {
		v.Pending = true
	}
	return v
}

// slackSession checks the session, X-Aja (the POST and DELETE rule) and a
// recent sign-in, and that the Slack app is on when on is set.
func (s *Server) slackSession(w http.ResponseWriter, r *http.Request, needOn bool) (string, bool) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return "", false
	}
	if r.Method != http.MethodGet {
		if !s.requireRecentSignin(w, r) {
			return "", false
		}
	}
	if needOn && !s.slack.enabled() {
		writeError(w, http.StatusConflict, "slack_off")
		return "", false
	}
	return person, true
}

// linkedToOtherLocked reports whether a person other than person linked the
// Slack user. Caller holds sv.mu.
func (sv *slackSvc) linkedToOtherLocked(userID, person string) bool {
	for p, l := range sv.data.Links {
		if l.UserID == userID && p != person {
			return true
		}
	}
	return false
}

// handleSlackMeGet: GET /api/me/slack.
func (s *Server) handleSlackMeGet(w http.ResponseWriter, r *http.Request) {
	person, ok := s.slackSession(w, r, false)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, s.slack.meView(person))
}

// allowedNow records a request of the limit and reports whether it is
// within max in the last hour. Caller holds sv.mu.
func allowedNow(m map[string][]time.Time, key string, max int, now time.Time) bool {
	keep := m[key][:0:0]
	for _, t := range m[key] {
		if now.Sub(t) < time.Hour {
			keep = append(keep, t)
		}
	}
	if len(keep) >= max {
		m[key] = keep
		return false
	}
	m[key] = append(keep, now)
	return true
}

// handleSlackMeLink: POST /api/me/slack/link {slack_user_id}. aja sends a
// one-time code to that Slack user.
func (s *Server) handleSlackMeLink(w http.ResponseWriter, r *http.Request) {
	person, ok := s.slackSession(w, r, true)
	if !ok {
		return
	}
	var b struct {
		UserID string `json:"slack_user_id"`
	}
	if !readSiteBody(w, r, &b) {
		return
	}
	uid := strings.ToUpper(strings.TrimSpace(b.UserID))
	if !slackUserPattern.MatchString(uid) {
		writeError(w, http.StatusBadRequest, "invalid_slack_user")
		return
	}
	sv := s.slack
	now := s.Now()
	sv.mu.Lock()
	if sv.blockedLocked(person, now) {
		sv.mu.Unlock()
		writeError(w, http.StatusForbidden, "link_blocked")
		return
	}
	inUse := sv.linkedToOtherLocked(uid, person)
	if !allowedNow(sv.askedBy, person, slackLinkPerHour, now) || !allowedNow(sv.askedUser, uid, slackLinkPerUserHour, now) {
		sv.mu.Unlock()
		writeError(w, http.StatusTooManyRequests, "too_many_requests")
		return
	}
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		sv.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	code := fmt.Sprintf("%06d", n.Int64())
	if inUse {
		// A Slack account that somebody linked: answer as for any other, send
		// nothing. No code can match, so the confirm gives the usual refusal
		// and this answer is no test of who is linked.
		var junk [32]byte
		_, _ = rand.Read(junk[:])
		sv.pending[person] = &slackPending{userID: uid, hash: junk, expires: now.Add(slackCodeTTL)}
		sv.mu.Unlock()
		writeJSON(w, http.StatusOK, sv.meView(person))
		return
	}
	sv.mu.Unlock()

	ctx, cancel := context.WithTimeout(r.Context(), 2*slackTimeout)
	defer cancel()
	res := sv.sendDM(ctx, uid, "aja: link this Slack account", "",
		fmt.Sprintf("%s asked to link this Slack account to aja. The code is %s. It works for 10 minutes. If you did not ask for this, ignore this message.", person, code))
	if !res.OK {
		status, out := http.StatusBadGateway, "slack_failed"
		if res.Code == "user_not_found" || res.Code == "users_not_found" || res.Code == "user_disabled" || res.Code == "cannot_dm_bot" {
			status, out = http.StatusBadRequest, "slack_user_not_found"
		}
		writeJSON(w, status, map[string]any{"error": out, "slack_code": res.Code})
		return
	}
	sv.mu.Lock()
	sv.pending[person] = &slackPending{userID: uid, hash: sha256.Sum256([]byte(code)), expires: now.Add(slackCodeTTL)}
	sv.mu.Unlock()
	writeJSON(w, http.StatusOK, sv.meView(person))
}

// handleSlackMeConfirm: POST /api/me/slack/confirm {code}. Only the code that
// was sent to the Slack user, entered by the person it was made for, saves the
// link.
func (s *Server) handleSlackMeConfirm(w http.ResponseWriter, r *http.Request) {
	person, ok := s.slackSession(w, r, true)
	if !ok {
		return
	}
	var b struct {
		Code string `json:"code"`
	}
	if !readSiteBody(w, r, &b) {
		return
	}
	code := strings.TrimSpace(b.Code)
	sv := s.slack
	sv.mu.Lock()
	p := sv.pending[person]
	if p == nil {
		sv.mu.Unlock()
		writeError(w, http.StatusBadRequest, "no_pending_code")
		return
	}
	if !s.Now().Before(p.expires) {
		delete(sv.pending, person)
		sv.mu.Unlock()
		writeError(w, http.StatusBadRequest, "code_expired")
		return
	}
	got := sha256.Sum256([]byte(code))
	if subtle.ConstantTimeCompare(got[:], p.hash[:]) != 1 {
		p.tries++
		if p.tries >= slackCodeTries {
			delete(sv.pending, person)
			sv.mu.Unlock()
			writeError(w, http.StatusBadRequest, "too_many_tries")
			return
		}
		sv.mu.Unlock()
		writeError(w, http.StatusBadRequest, "wrong_code")
		return
	}
	if sv.blockedLocked(person, s.Now()) {
		delete(sv.pending, person)
		sv.mu.Unlock()
		writeError(w, http.StatusForbidden, "link_blocked")
		return
	}
	if sv.linkedToOtherLocked(p.userID, person) {
		// The same refusal as for a wrong code: it is no test of who is linked.
		delete(sv.pending, person)
		sv.mu.Unlock()
		writeError(w, http.StatusBadRequest, "wrong_code")
		return
	}
	prev, had := sv.data.Links[person]
	sv.data.Links[person] = &slackLink{UserID: p.userID, Mode: "both", LinkedAt: s.Now().Unix()}
	if err := sv.saveLocked(); err != nil {
		if had {
			sv.data.Links[person] = prev
		} else {
			delete(sv.data.Links, person)
		}
		sv.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	delete(sv.pending, person)
	sv.mu.Unlock()
	_ = s.audit.Append(AuditEvent{Event: "slack_linked", Person: strPtr(person), SlackUser: p.userID})
	writeJSON(w, http.StatusOK, sv.meView(person))
}

// handleSlackMeMode: POST /api/me/slack/mode {mode: both|slack_only}.
func (s *Server) handleSlackMeMode(w http.ResponseWriter, r *http.Request) {
	person, ok := s.slackSession(w, r, true)
	if !ok {
		return
	}
	var b struct {
		Mode string `json:"mode"`
	}
	if !readSiteBody(w, r, &b) {
		return
	}
	if b.Mode != "both" && b.Mode != "slack_only" {
		writeError(w, http.StatusBadRequest, "invalid_mode")
		return
	}
	sv := s.slack
	sv.mu.Lock()
	l := sv.data.Links[person]
	if l == nil {
		sv.mu.Unlock()
		writeError(w, http.StatusConflict, "not_linked")
		return
	}
	prev := l.Mode
	l.Mode = b.Mode
	if err := sv.saveLocked(); err != nil {
		l.Mode = prev
		sv.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	sv.mu.Unlock()
	writeJSON(w, http.StatusOK, sv.meView(person))
}

// handleSlackMeUnlink: DELETE /api/me/slack.
func (s *Server) handleSlackMeUnlink(w http.ResponseWriter, r *http.Request) {
	person, ok := s.slackSession(w, r, false)
	if !ok {
		return
	}
	if !s.removeSlackLink(person, "self") {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	writeJSON(w, http.StatusOK, s.slack.meView(person))
}

// removeSlackLink removes the link and a pending code of the person and
// audits it. It reports false when slack.json could not be written.
func (s *Server) removeSlackLink(person, via string) bool {
	sv := s.slack
	sv.mu.Lock()
	prev, had := sv.data.Links[person]
	delete(sv.data.Links, person)
	delete(sv.pending, person)
	// An owner's removal also blocks a new link of that person for 24 hours,
	// as for the passkey additions.
	ownerCut := had && strings.HasPrefix(via, "owner:")
	if ownerCut {
		if sv.data.Cooldowns == nil {
			sv.data.Cooldowns = map[string]int64{}
		}
		sv.data.Cooldowns[person] = s.Now().Add(slackCooldown).Unix()
	}
	if had {
		if err := sv.saveLocked(); err != nil {
			sv.data.Links[person] = prev
			if ownerCut {
				delete(sv.data.Cooldowns, person)
			}
			sv.mu.Unlock()
			return false
		}
	}
	sv.mu.Unlock()
	if had {
		_ = s.audit.Append(AuditEvent{Event: "slack_unlinked", Person: strPtr(person), Via: via, SlackUser: prev.UserID})
	}
	return true
}

// ---------------------------------------------------------------------------
// API of the site: channels and links (admin; the links are for an owner)

type slackChannelView struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Channel   string   `json:"channel"`
	Groups    []string `json:"groups"`
	Enabled   bool     `json:"enabled"`
	Status    string   `json:"status"` // ok | failing | untested
	LastCode  string   `json:"last_code,omitempty"`
	LastAt    int64    `json:"last_at,omitempty"`
	CreatedBy string   `json:"created_by"`
	UpdatedBy string   `json:"updated_by"`
	UpdatedAt int64    `json:"updated_at"`
}

type slackLinkView struct {
	Person   string `json:"person"`
	UserID   string `json:"user_id"`
	Mode     string `json:"mode"`
	LinkedAt int64  `json:"linked_at"`
}

func (sv *slackSvc) channelViewLocked(c *slackChannel) slackChannelView {
	h, seen := sv.health[c.ID]
	status := "untested"
	if seen {
		status = "failing"
		if h.OK {
			status = "ok"
		}
	}
	return slackChannelView{ID: c.ID, Name: c.Name, Channel: c.Channel, Groups: orEmpty(c.Groups), Enabled: c.Enabled,
		Status: status, LastCode: h.Code, LastAt: h.At, CreatedBy: c.CreatedBy, UpdatedBy: c.UpdatedBy, UpdatedAt: c.UpdatedAt}
}

// slackAdmin is the check of every site call: a session, an admin or an
// owner, and for a change X-Aja and a recent sign-in.
func (s *Server) slackAdmin(w http.ResponseWriter, r *http.Request) (string, bool) {
	person, ok := s.slackSession(w, r, false)
	if !ok {
		return "", false
	}
	s.mu.Lock()
	allowed := s.canSiteLocked(person)
	s.mu.Unlock()
	if !allowed {
		writeError(w, http.StatusForbidden, "not_an_admin")
		return "", false
	}
	return person, true
}

// handleSlackSiteGet: GET /api/site/slack.
func (s *Server) handleSlackSiteGet(w http.ResponseWriter, r *http.Request) {
	person, ok := s.slackAdmin(w, r)
	if !ok {
		return
	}
	s.mu.Lock()
	owner := s.isOwner(person)
	s.mu.Unlock()
	sv := s.slack
	sv.mu.Lock()
	chans := make([]slackChannelView, 0, len(sv.data.Channels))
	for _, c := range sv.data.Channels {
		chans = append(chans, sv.channelViewLocked(c))
	}
	links := []slackLinkView{}
	if owner {
		for p, l := range sv.data.Links {
			links = append(links, slackLinkView{Person: p, UserID: l.UserID, Mode: l.Mode, LinkedAt: l.LinkedAt})
		}
		sort.Slice(links, func(i, j int) bool { return links[i].Person < links[j].Person })
	}
	sv.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled": sv.enabled(), "groups": slackGroups, "channels": chans,
		"links": links, "is_owner": owner, "max": slackChannelMax, "name_max": siteWebhookNameMax,
	})
}

// slackChannelBody is the body of an add and a change. Every change carries
// the passkey assertion of its decision document.
type slackChannelBody struct {
	Name      *string        `json:"name"`
	Channel   *string        `json:"channel"`
	Groups    *[]string      `json:"groups"`
	Enabled   *bool          `json:"enabled"`
	Assertion *siteAssertion `json:"assertion"`
}

func cleanSlackGroups(in []string) ([]string, bool) {
	out := []string{}
	for _, g := range in {
		if !slackGroupKnown(g) {
			return nil, false
		}
		if !slices.Contains(out, g) {
			out = append(out, g)
		}
	}
	return out, true
}

func (s *Server) slackChannelAudit(event, person string, c *slackChannel) {
	_ = s.audit.Append(AuditEvent{Event: event, Person: strPtr(person), Webhook: &auditWebhook{Name: c.Name, Format: "slack_app"}})
}

// slackDoc is the document the passkey of an admin signs for a change of a
// Slack channel, as the document of a site webhook is: it binds the action,
// the channel's id, name, Slack channel and groups, and whether it is on. The
// nonce is single use and issued for this action. Compact JSON, keys in this
// order. Nothing in it is secret.
type slackDoc struct {
	Action  string    `json:"action"`
	ID      string    `json:"id,omitempty"`
	Name    string    `json:"name"`
	Channel string    `json:"channel"`
	Groups  *[]string `json:"groups,omitempty"`
	Enabled *bool     `json:"enabled,omitempty"`
	Nonce   string    `json:"nonce"`
}

// slackIntent works out the document of a change from the action, the id and
// the fields given. A field that is absent keeps the stored value (change),
// or takes the default (add). It returns the stored channel for change,
// remove and test, and an error code. Caller holds s.mu.
func (s *Server) slackIntentLocked(action, id string, in slackChannelBody) (slackDoc, *slackChannel, int, string) {
	d := slackDoc{Action: "slack_" + action}
	if action == "add" {
		d.Name = ""
		if in.Name != nil {
			d.Name = strings.TrimSpace(*in.Name)
		}
		if !validSiteName(d.Name) {
			return d, nil, http.StatusBadRequest, "invalid_name"
		}
		if in.Channel == nil || !slackChannelPattern.MatchString(strings.TrimSpace(*in.Channel)) {
			return d, nil, http.StatusBadRequest, "invalid_channel"
		}
		d.Channel = strings.TrimSpace(*in.Channel)
		groups := []string{}
		if in.Groups != nil {
			var ok bool
			if groups, ok = cleanSlackGroups(*in.Groups); !ok {
				return d, nil, http.StatusBadRequest, "invalid_groups"
			}
		}
		en := in.Enabled == nil || *in.Enabled
		d.Groups, d.Enabled = &groups, &en
		return d, nil, 0, ""
	}
	if action != "change" && action != "remove" && action != "test" {
		return d, nil, http.StatusBadRequest, "bad_request"
	}
	rec := s.slack.channelByID(id)
	if rec == nil {
		return d, nil, http.StatusNotFound, "not_found"
	}
	d.ID, d.Name, d.Channel = rec.ID, rec.Name, rec.Channel
	if action != "change" {
		return d, rec, 0, ""
	}
	groups, en := orEmpty(rec.Groups), rec.Enabled
	if in.Name != nil {
		d.Name = strings.TrimSpace(*in.Name)
		if !validSiteName(d.Name) {
			return d, rec, http.StatusBadRequest, "invalid_name"
		}
	}
	if in.Channel != nil {
		d.Channel = strings.TrimSpace(*in.Channel)
		if !slackChannelPattern.MatchString(d.Channel) {
			return d, rec, http.StatusBadRequest, "invalid_channel"
		}
	}
	if in.Groups != nil {
		var ok bool
		if groups, ok = cleanSlackGroups(*in.Groups); !ok {
			return d, rec, http.StatusBadRequest, "invalid_groups"
		}
	}
	if in.Enabled != nil {
		en = *in.Enabled
	}
	d.Groups, d.Enabled = &groups, &en
	return d, rec, 0, ""
}

// slackVerifyLocked spends the nonce and verifies the passkey over the
// document. It returns the decider, or "document_expired" or "passkey".
// Caller holds s.mu.
func (s *Server) slackVerifyLocked(person string, d slackDoc, sa *siteAssertion) (string, string) {
	if sa == nil {
		return "", "passkey"
	}
	n, ok := s.site.nonces[sa.Nonce]
	delete(s.site.nonces, sa.Nonce)
	if !ok || s.Now().After(n.expires) || n.person != person || n.action != d.Action {
		return "", "document_expired"
	}
	d.Nonce = sa.Nonce
	doc, _ := json.Marshal(d)
	return s.verifyPasskeyDocLocked(person, doc, &sa.stateAssertion)
}

// handleSlackDocument: GET /api/site/slack/decision-document. It serves the
// exact bytes the passkey signs (admin and above), with a new nonce.
//
//	?action=add&name=&channel=&groups=a,b&enabled=
//	?action=change&id=[&name=&channel=&groups=&enabled=]
//	?action=remove|test&id=
func (s *Server) handleSlackDocument(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	var in slackChannelBody
	if q.Has("name") {
		v := q.Get("name")
		in.Name = &v
	}
	if q.Has("channel") {
		v := q.Get("channel")
		in.Channel = &v
	}
	if q.Has("groups") {
		g := []string{}
		for _, x := range strings.Split(q.Get("groups"), ",") {
			if x = strings.TrimSpace(x); x != "" {
				g = append(g, x)
			}
		}
		in.Groups = &g
	}
	if q.Has("enabled") {
		v := q.Get("enabled") != "false"
		in.Enabled = &v
	}
	s.mu.Lock()
	if !s.siteAdminLocked(w, r, person) {
		return
	}
	d, _, status, code := s.slackIntentLocked(q.Get("action"), q.Get("id"), in)
	if code != "" {
		s.mu.Unlock()
		writeError(w, status, code)
		return
	}
	nonce, err := s.issueSiteNonceLocked(person, d.Action)
	s.mu.Unlock()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	d.Nonce = nonce
	doc, _ := json.Marshal(d)
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(doc)
}

// slackChange is the start of every change of a channel: the session, the
// admin check, the body, the document rebuilt from the request and the passkey
// over it. It returns with s.mu held, or with the answer written and s.mu
// released (ok false).
func (s *Server) slackChange(w http.ResponseWriter, r *http.Request, action string) (person string, d slackDoc, rec *slackChannel, in slackChannelBody, ok bool) {
	person, ok = s.requireSession(w, r)
	if !ok {
		return
	}
	ok = false
	if !readSiteBody(w, r, &in) {
		return
	}
	s.mu.Lock()
	if !s.siteAdminLocked(w, r, person) {
		return
	}
	if action != "remove" && !s.slack.enabled() {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "slack_off")
		return
	}
	var status int
	var code string
	d, rec, status, code = s.slackIntentLocked(action, r.PathValue("id"), in)
	if code != "" {
		s.mu.Unlock()
		writeError(w, status, code)
		return
	}
	ok = true
	return
}

// slackFinish verifies the passkey. On a failure it releases s.mu and writes
// the answer.
func (s *Server) slackFinishLocked(w http.ResponseWriter, person string, d slackDoc, in slackChannelBody) (string, bool) {
	decider, code := s.slackVerifyLocked(person, d, in.Assertion)
	if code != "" {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, code)
		return "", false
	}
	return decider, true
}

// handleSlackChannelAdd: POST /api/site/slack/channels (admin, passkey).
func (s *Server) handleSlackChannelAdd(w http.ResponseWriter, r *http.Request) {
	person, d, _, in, ok := s.slackChange(w, r, "add")
	if !ok {
		return
	}
	sv := s.slack
	sv.mu.Lock()
	if len(sv.data.Channels) >= slackChannelMax {
		sv.mu.Unlock()
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "too_many_channels")
		return
	}
	if sv.nameTakenLocked(d.Name, "") {
		sv.mu.Unlock()
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "name_taken")
		return
	}
	sv.mu.Unlock()
	decider, ok := s.slackFinishLocked(w, person, d, in)
	if !ok {
		return
	}
	now := s.Now().Unix()
	rec := &slackChannel{
		ID: "sc_" + randomHex(8), Name: d.Name, Channel: d.Channel, Groups: *d.Groups,
		Enabled: *d.Enabled, CreatedBy: decider, CreatedAt: now, UpdatedBy: decider, UpdatedAt: now,
	}
	sv.mu.Lock()
	sv.data.Channels = append(sv.data.Channels, rec)
	if err := sv.saveLocked(); err != nil {
		sv.data.Channels = sv.data.Channels[:len(sv.data.Channels)-1]
		sv.mu.Unlock()
		s.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	view := sv.channelViewLocked(rec)
	sv.mu.Unlock()
	s.slackChannelAudit("slack_channel_added", decider, rec)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"channel": view})
}

// handleSlackChannelChange: POST /api/site/slack/channels/{id} (admin,
// passkey). A field that is absent keeps its value.
func (s *Server) handleSlackChannelChange(w http.ResponseWriter, r *http.Request) {
	person, d, old, in, ok := s.slackChange(w, r, "change")
	if !ok {
		return
	}
	sv := s.slack
	sv.mu.Lock()
	taken := sv.nameTakenLocked(d.Name, old.ID)
	sv.mu.Unlock()
	if taken {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "name_taken")
		return
	}
	decider, ok := s.slackFinishLocked(w, person, d, in)
	if !ok {
		return
	}
	sv.mu.Lock()
	i := sv.channelIndexLocked(old.ID)
	if i < 0 {
		sv.mu.Unlock()
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	rec := sv.data.Channels[i]
	prev := *rec
	rec.Name, rec.Channel, rec.Groups, rec.Enabled = d.Name, d.Channel, *d.Groups, *d.Enabled
	rec.UpdatedBy, rec.UpdatedAt = decider, s.Now().Unix()
	if err := sv.saveLocked(); err != nil {
		*rec = prev
		sv.mu.Unlock()
		s.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	// The Slack channel changed: the old messages are in the old channel.
	if rec.Channel != prev.Channel {
		sv.data.Messages = withoutChannel(sv.data.Messages, rec.ID)
		_ = sv.saveLocked()
	}
	view := sv.channelViewLocked(rec)
	cp := *rec
	sv.mu.Unlock()
	s.slackChannelAudit("slack_channel_changed", decider, &cp)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"channel": view})
}

// handleSlackChannelRemove: DELETE /api/site/slack/channels/{id} (admin,
// passkey in the body).
func (s *Server) handleSlackChannelRemove(w http.ResponseWriter, r *http.Request) {
	person, d, old, in, ok := s.slackChange(w, r, "remove")
	if !ok {
		return
	}
	decider, ok := s.slackFinishLocked(w, person, d, in)
	if !ok {
		return
	}
	sv := s.slack
	sv.mu.Lock()
	idx := sv.channelIndexLocked(old.ID)
	if idx < 0 {
		sv.mu.Unlock()
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	prevChans, prevMsgs := sv.data.Channels, sv.data.Messages
	sv.data.Channels = slices.Delete(slices.Clone(prevChans), idx, idx+1)
	sv.data.Messages = withoutChannel(prevMsgs, old.ID)
	if err := sv.saveLocked(); err != nil {
		sv.data.Channels, sv.data.Messages = prevChans, prevMsgs
		sv.mu.Unlock()
		s.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	delete(sv.health, old.ID)
	sv.mu.Unlock()
	s.slackChannelAudit("slack_channel_removed", decider, old)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"removed": true})
}

// handleSlackChannelTest: POST /api/site/slack/channels/{id}/test (admin,
// passkey). It posts one test message and reports the Slack answer.
func (s *Server) handleSlackChannelTest(w http.ResponseWriter, r *http.Request) {
	person, d, ch, in, ok := s.slackChange(w, r, "test")
	if !ok {
		return
	}
	decider, ok := s.slackFinishLocked(w, person, d, in)
	if !ok {
		return
	}
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 2*slackTimeout)
	defer cancel()
	text := "*Test message*\n" + slackEscape(decider) + " tested this channel. No action is needed."
	res := s.slack.post(ctx, ch.Channel, "aja: test message", slackBlocks(text, "", strings.TrimRight(s.cfg.PublicURL, "/")+"/site"))
	s.slack.setHealth(ch.ID, res)
	writeJSON(w, http.StatusOK, map[string]any{"ok": res.OK, "code": res.Code})
}

// handleSlackLinkRemove: DELETE /api/site/slack/links/{person} (owner).
func (s *Server) handleSlackLinkRemove(w http.ResponseWriter, r *http.Request) {
	actor, ok := s.slackAdmin(w, r)
	if !ok {
		return
	}
	s.mu.Lock()
	owner := s.isOwner(actor)
	s.mu.Unlock()
	if !owner {
		writeError(w, http.StatusForbidden, "not_an_owner")
		return
	}
	if !s.removeSlackLink(r.PathValue("person"), "owner:"+actor) {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"removed": true})
}

// slackRoutes registers the Slack calls.
func (s *Server) slackRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/me/slack", s.handleSlackMeGet)
	mux.HandleFunc("POST /api/me/slack/link", s.handleSlackMeLink)
	mux.HandleFunc("POST /api/me/slack/confirm", s.handleSlackMeConfirm)
	mux.HandleFunc("POST /api/me/slack/mode", s.handleSlackMeMode)
	mux.HandleFunc("DELETE /api/me/slack", s.handleSlackMeUnlink)
	mux.HandleFunc("GET /api/site/slack", s.handleSlackSiteGet)
	mux.HandleFunc("GET /api/site/slack/decision-document", s.handleSlackDocument)
	mux.HandleFunc("POST /api/site/slack/channels", s.handleSlackChannelAdd)
	mux.HandleFunc("POST /api/site/slack/channels/{id}", s.handleSlackChannelChange)
	mux.HandleFunc("DELETE /api/site/slack/channels/{id}", s.handleSlackChannelRemove)
	mux.HandleFunc("POST /api/site/slack/channels/{id}/test", s.handleSlackChannelTest)
	mux.HandleFunc("DELETE /api/site/slack/links/{person}", s.handleSlackLinkRemove)
}
