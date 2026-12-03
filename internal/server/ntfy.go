package server

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/par"
)

// notifyRequest sends an ntfy push notification for a new request that needs
// approval: the personal channel of every person eligible to approve it.
// The targets are computed synchronously
// (from the current state, via a brief s.mu hold) and only the POSTs run in
// the goroutine.
func (s *Server) notifyRequest(g *grant.Grant, agent, host, login, command string) {
	s.mu.Lock()
	var persons []string
	if rec := s.requests[g.ID]; rec != nil {
		persons = s.eligibleApproverPersonsLocked(rec)
	}
	targets := s.ntfyRecipients("approval_needed", persons)
	s.mu.Unlock()
	if len(targets) == 0 {
		return
	}
	go s.sendNTFY(targets, g, agent, host, login, command)
}

// k8sSentence builds the one-sentence ntfy notification body for a K8s
// request: "<agent> wants to <verbs> <resource> in <namespace> on <cluster>
// for <n> min", with the first rule named (verbs in the order stored, joined
// with ", ") and " (+N more rules)" appended before " for" when there is
// more than one rule. The validated scope comes first; the names, which the
// requesting agent typed, follow as "; names: "a" "b"" (each quoted and cut
// to 60 characters) so they cannot push the scope out of a push preview.
// verbPhrase is "wants to" for requests and "was allowed to" for
// the pre-approved FYI. reason is appended on its own line
// ("\nReason: <reason>") when non-empty.
func k8sSentence(agent, verbPhrase string, rules []grant.K8sRule, namespace, cluster string, ttlMin int, reason string) string {
	s := agent + " " + verbPhrase + " "
	var names []string
	if len(rules) > 0 {
		first := rules[0]
		s += strings.Join(first.Verbs, ", ") + " " + first.Resource
		names = first.Names
	}
	s += " in " + namespace + " on " + cluster
	if len(rules) > 1 {
		s += fmt.Sprintf(" (+%d more rules)", len(rules)-1)
	}
	s += fmt.Sprintf(" for %d min", ttlMin)
	if len(names) > 0 {
		s += "; names:"
		for _, n := range names {
			s += fmt.Sprintf(" %q", truncateRunes(n, 60))
		}
	}
	if reason != "" {
		s += "\nReason: " + reason
	}
	return s
}

// sshSentence builds the one-sentence ntfy notification body for an SSH
// request: "<agent> wants to run a command on <host> as <login> for <n> min:
// "<command>"" or "<agent> wants a full shell on <host> as <login> for <n>
// min" (empty command). The validated scope comes first and the command,
// which the requesting agent typed, comes last, quoted with %q and cut to 80
// characters, so it cannot fake a scope in a push preview. verbPhrase
// is "wants to" for requests and "was allowed to" for the pre-approved FYI
// (the shell form then reads "was allowed a full shell"). reason is appended
// on its own line ("\nReason: <reason>") when non-empty.
func sshSentence(agent, verbPhrase, host, login string, command string, ttlMin int, reason string) string {
	s := agent + " "
	if command == "" {
		s += strings.Replace(verbPhrase, " to", "", 1) + " a full shell on " + host + " as " + login
	} else {
		s += verbPhrase + " run a command on " + host + " as " + login
	}
	s += fmt.Sprintf(" for %d min", ttlMin)
	if command != "" {
		s += fmt.Sprintf(": %q", truncateRunes(command, 80))
	}
	if reason != "" {
		s += "\nReason: " + reason
	}
	return s
}

// truncateRunes cuts s to at most n runes, ending in "…" when it was cut.
func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// ntfyTarget is one person's ntfy channel to POST to.
type ntfyTarget struct {
	// URL is the ntfy topic URL; it is empty for a person who gets the
	// message on Slack only.
	URL   string
	Token string
	// Slack is true when the person has a linked Slack account: the message
	// goes to their direct messages too (or instead of ntfy).
	Slack bool
	// Person is the person the channel belongs to (for the log of a refused
	// post; the topic and the token are never logged).
	Person string
}

// ntfyTargets returns the channels a notification goes to: the
// personal channels of the given persons (sorted, deduplicated) that have a
// pref on an allowed host. There is no shared channel: a person who has set
// no topic is not notified. Personal channels whose host is no longer in
// NTFYAllowedHosts() are skipped; the result is deduplicated by URL (first
// wins). Caller holds s.mu.
func (s *Server) ntfyTargets(persons []string) []ntfyTarget {
	out, _, _ := s.ntfyTargetsCounted(persons)
	return out
}

// ntfyTargetsCounted is ntfyTargets plus why some persons have no target:
// the number of persons with no saved channel and the number whose channel
// is on a server that is not allowed.
func (s *Server) ntfyTargetsCounted(persons []string) (out []ntfyTarget, noChannel, hostNotAllowed int) {
	seen := map[string]bool{}
	sorted := append([]string(nil), persons...)
	sort.Strings(sorted)
	for i, person := range sorted {
		if i > 0 && sorted[i] == sorted[i-1] {
			continue
		}
		// A person who linked a Slack account (and only while the Slack app
		// is on) is also told in Slack. With slack_only, ntfy is not used.
		link := s.slack.linkOf(person)
		t := ntfyTarget{Person: person, Slack: link != nil}
		p, ok := s.notify[person]
		switch {
		case !ok || p == nil:
			if link == nil {
				noChannel++
				continue
			}
		case !s.ntfyChannelAllowed(p):
			if link == nil {
				hostNotAllowed++
				continue
			}
		case link != nil && link.Mode == "slack_only":
		default:
			full := p.Server + "/" + p.Topic
			if seen[full] {
				// The topic is shared with an earlier person; only Slack
				// remains for this one.
				if link == nil {
					continue
				}
			} else {
				seen[full] = true
				t.URL, t.Token = full, p.Token
			}
		}
		out = append(out, t)
	}
	return out, noChannel, hostNotAllowed
}

// preApprovedPersonsLocked is who hears of a pre-approved request: the
// persons eligible to approve it, and, when the allow rule names no approver
// (so nobody is eligible), the owners. Caller holds s.mu.
func (s *Server) preApprovedPersonsLocked(rec *request) []string {
	if rec != nil {
		if persons := s.eligibleApproverPersonsLocked(rec); len(persons) > 0 {
			return persons
		}
	}
	return s.ownerPersonsLocked()
}

// ntfyRecipients is ntfyTargets for a named event: when nobody has a channel
// it logs "ntfy: nobody to notify" once with the event kind, so a missing
// push is explainable. Caller holds s.mu.
func (s *Server) ntfyRecipients(kind string, persons []string) []ntfyTarget {
	targets, noChannel, hostNotAllowed := s.ntfyTargetsCounted(persons)
	if len(targets) == 0 {
		s.logger().Info("ntfy: nobody to notify", "event", kind, "persons", len(persons),
			"no_channel", noChannel, "host_not_allowed", hostNotAllowed)
	}
	return targets
}

// ntfyPost performs one ntfy POST per target (5 s timeout each) and logs any
// failure per target (the target URL's host only, never the token); one
// target's failure never affects the others. Empty title/click/priority means
// that header is not sent (the standing sender has always been
// header-less).
//
// A failure never carries the target URL: the ntfy topic is a shared
// secret, and the error of a failed POST is a *url.Error whose text is the
// full URL. The error is therefore stripped of its URL (stripURLFromError,
// the same helper the webhook dispatcher uses) and only the cause is logged.
func (s *Server) ntfyPost(targets []ntfyTarget, title, click, priority, body string) {
	timeout := s.ntfyTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	client := &http.Client{Timeout: timeout}
	// The targets are independent channels, and each can take its full
	// timeout, so they are posted together: the last person notified does
	// not wait for the ones before.
	par.Each(len(targets), ntfyParallel, func(i int) {
		t := targets[i]
		if t.Slack {
			// The direct message goes through the outbox of the Slack app.
			s.slack.enqueueDM(t.Person, title, click, body)
		}
		if t.URL == "" {
			return
		}
		// The push is queued in the outbox file first (the person, never the
		// topic or the token), so a restart still sends it.
		var e *outboxEntry
		if t.Person != "" && s.outbox != nil {
			e = &outboxEntry{
				ID: newEventID(), Kind: "ntfy", At: s.Now().Unix(), Person: t.Person,
				Title: title, Click: click, Priority: priority, Body: body,
			}
			if err := s.outbox.add(e); err != nil {
				s.logger().Warn("ntfy: push not saved for a restart", "err", err)
				e = nil
			}
		}
		code, ok := s.ntfyPostOne(client, t, title, click, priority, body)
		if e == nil {
			return
		}
		if ok || !ntfyRetriable(code) {
			s.outbox.done(e.ID)
			return
		}
		go s.ntfyResume(*e, 2)
	})
}

// ntfyRetriable reports whether a failed push is worth another try: no
// answer, a 429 or a 5xx.
func ntfyRetriable(code int) bool {
	return code == 0 || code == http.StatusTooManyRequests || code >= 500
}

// ntfyResume sends the queued push e, from attempt number attempt (1 is a
// send at once, later ones wait the webhook backoff first), up to the
// webhook limit of attempts. The target is read from the person's preferences
// now. It marks the entry done when the push ends; a stop leaves it queued.
func (s *Server) ntfyResume(e outboxEntry, attempt int) {
	timeout := s.ntfyTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	client := &http.Client{Timeout: timeout}
	ctx := s.baseCtx
	for ; attempt <= webhookMaxAttempts; attempt++ {
		if attempt > 1 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(webhookBackoffs[attempt-2]):
			}
		}
		if ctx.Err() != nil {
			return
		}
		s.mu.Lock()
		targets := s.ntfyTargets([]string{e.Person})
		s.mu.Unlock()
		if len(targets) == 0 || targets[0].URL == "" {
			// The person has no channel any more.
			s.outbox.done(e.ID)
			return
		}
		code, ok := s.ntfyPostOne(client, targets[0], e.Title, e.Click, e.Priority, e.Body)
		if ok || !ntfyRetriable(code) {
			s.outbox.done(e.ID)
			return
		}
	}
	s.logger().Warn("ntfy: giving up", "attempts", webhookMaxAttempts, "person", e.Person)
	s.outbox.done(e.ID)
}

// replayOutbox sends again the pushes and webhook deliveries that were queued
// when the last run ended. An entry older than 24 hours is dropped with a
// log line.
func (s *Server) replayOutbox() {
	if s.outbox == nil {
		return
	}
	now := s.Now()
	for _, e := range s.outbox.list() {
		if e.Kind != "ntfy" {
			continue
		}
		if e.expired(now) {
			s.logger().Warn("ntfy: dropping a push older than 24 hours", "person", e.Person)
			s.outbox.done(e.ID)
			continue
		}
		go s.ntfyResume(e, 1)
	}
	if s.hooks != nil {
		s.hooks.replay()
	}
	s.slack.replay()
}

// ntfyParallel bounds the ntfy POSTs of one notification in flight.
const ntfyParallel = 8

// ntfyPostOne performs the POST to one target and logs a failure to build or
// send it (host only, never the token). It returns the status code of the
// answer, or 0 when there was no answer, and whether the answer was a 2xx.
// The caller decides what a non-2xx answer is worth.
func (s *Server) ntfyPostOne(client *http.Client, t ntfyTarget, title, click, priority, body string) (code int, ok bool) {
	req, err := http.NewRequest(http.MethodPost, t.URL, strings.NewReader(body))
	if err != nil {
		s.logger().Warn("ntfy: cannot build the request", "err", stripURLFromError(err))
		return 0, false
	}
	if title != "" {
		req.Header.Set("Title", title)
	}
	if click != "" {
		req.Header.Set("Click", click)
	}
	if priority != "" {
		req.Header.Set("Priority", priority)
	}
	req.Header.Set("Tags", "key")
	if t.Token != "" {
		req.Header.Set("Authorization", "Bearer "+t.Token)
	}
	resp, err := client.Do(req)
	if err != nil {
		var host string
		if u, uerr := url.Parse(t.URL); uerr == nil {
			host = u.Host
		}
		s.logger().Warn("ntfy: post failed", "host", host, "err", stripURLFromError(err))
		return 0, false
	}
	code = resp.StatusCode
	resp.Body.Close()
	if code < 200 || code >= 300 {
		var host string
		if u, uerr := url.Parse(t.URL); uerr == nil {
			host = u.Host
		}
		s.logger().Warn("ntfy: post refused", "host", host, "status", code, "person", t.Person)
	}
	return code, code >= 200 && code < 300
}

// sendNTFY performs the ntfy POSTs for a new request and logs any failure.
func (s *Server) sendNTFY(targets []ntfyTarget, g *grant.Grant, agent, host, login, command string) {
	ttlMin := (g.TTL + 59) / 60
	if ttlMin < 1 {
		ttlMin = 1
	}
	s.ntfyPost(targets, "aja: approval needed", s.cfg.PublicURL+"/r/"+g.ID, "high",
		sshSentence(agent, "wants to", host, login, command, ttlMin, g.Reason))
}

// notifyPreApproved sends the FYI push notification for a pre-approved
// request: title "aja: pre-approved", body the request
// sentence with "was allowed to" ("was allowed a full shell" for a full
// shell) plus " (rule <rule>)". It is sent only
// when the matching allow rule has notify set (default true). The targets
// are computed synchronously under the lock; only the POSTs run in the
// goroutine: failures are logged and ignored and never affect the response.
func (s *Server) notifyPreApproved(g *grant.Grant, agent, host, login, command, rule string) {
	s.mu.Lock()
	// Send only when the rule's notify is not explicitly false (default
	// true). The rule is looked up in the current policy by name.
	notify := true
	for _, r := range s.ps.model.Rules {
		if r.Name == rule {
			notify = r.Notify == nil || *r.Notify
			break
		}
	}
	persons := s.preApprovedPersonsLocked(s.requests[g.ID])
	var targets []ntfyTarget
	if notify {
		targets = s.ntfyRecipients("pre_approved", persons)
	}
	s.mu.Unlock()
	if !notify || len(targets) == 0 {
		return
	}
	go s.sendNTFYPreApproved(targets, g, agent, host, login, command, rule)
}

// sendNTFYPreApproved performs the ntfy POSTs for a pre-approved request.
func (s *Server) sendNTFYPreApproved(targets []ntfyTarget, g *grant.Grant, agent, host, login, command, rule string) {
	ttlMin := (g.TTL + 59) / 60
	if ttlMin < 1 {
		ttlMin = 1
	}
	s.ntfyPost(targets, "aja: pre-approved", s.cfg.PublicURL+"/r/"+g.ID, "low",
		sshSentence(agent, "was allowed to", host, login, command, ttlMin, "")+" (rule "+rule+")")
}

// validatorHostsOf is validatorHosts for one view of the targets.
func validatorHostsOf(tv *targetsView) grant.HostMap {
	m := make(grant.HostMap, len(tv.Hosts))
	for name, h := range tv.Hosts {
		logins := make(map[string]bool, len(h.Logins))
		for _, l := range h.Logins {
			logins[l] = true
		}
		m[name] = grant.HostInfo{Address: h.Address, Logins: logins}
	}
	return m
}
