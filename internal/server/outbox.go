// The outbox (0.4.0): the ntfy pushes and the webhook deliveries that have
// not finished are kept in a file in the state directory, so a restart or a
// crash does not lose them. The file is JSON lines: an "add" line when a
// delivery is queued and a "done" line when it has ended (sent, refused for
// good, given up or dropped). After a start the pending ones are sent again,
// with the usual backoff, and anything older than outboxMaxAge is dropped
// with a log line. The file is compacted at start and when it has grown.
//
// The file holds no secret. A push names the person (the topic and the
// token are read from the person's preferences when it is sent) and a webhook
// delivery names the hook (its URL, secret and token are the ones the hook
// has now). Delivery is at least once: a delivery that was sent but not yet
// marked done when the process ended is sent again with the same delivery id.
package server

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"sort"
	"sync"
	"time"
)

// outboxFileName is the name of the outbox file in the state directory.
const outboxFileName = "outbox.jsonl"

// outboxMaxAge is how long a delivery stays worth sending: an older one is
// dropped, with a log line, when it is found after a start.
const outboxMaxAge = 24 * time.Hour

// outboxCompactAfter is the number of "done" lines after which the file is
// rewritten at run time (it is also rewritten at every start).
const outboxCompactAfter = 500

// outboxEntry is one queued delivery.
type outboxEntry struct {
	ID   string `json:"id"`
	Kind string `json:"kind"` // "ntfy" or "webhook"
	At   int64  `json:"at"`   // unix seconds when it was queued

	// ntfy: who is notified (never the topic URL or the token) and what.
	Person   string `json:"person,omitempty"`
	Title    string `json:"title,omitempty"`
	Click    string `json:"click,omitempty"`
	Priority string `json:"priority,omitempty"`
	Body     string `json:"body,omitempty"`

	// webhook: which hook (never its URL or secret), the delivery id and
	// the audit event.
	Hook    string      `json:"hook,omitempty"`
	EventID string      `json:"event_id,omitempty"`
	Event   *AuditEvent `json:"event,omitempty"`
}

// outboxLine is one line of the file.
type outboxLine struct {
	Op    string       `json:"op"` // "add" or "done"
	ID    string       `json:"id,omitempty"`
	Entry *outboxEntry `json:"entry,omitempty"`
}

// outbox is the file and the set of pending entries it holds.
type outbox struct {
	mu        sync.Mutex
	path      string
	f         *os.File
	pending   map[string]*outboxEntry
	doneLines int
	log       *slog.Logger
	// fence, when set, is called before each append (see Server.checkFence).
	fence func()
}

// openOutbox reads the file at path (a missing file is an empty outbox, a
// torn last line is ignored), compacts it and opens it for appending.
func openOutbox(path string, log *slog.Logger) (*outbox, error) {
	if log == nil {
		log = fallbackLogger
	}
	ob := &outbox{path: path, pending: map[string]*outboxEntry{}, log: log}
	raw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	lines := 0
	rd := bufio.NewReader(bytes.NewReader(raw))
	for {
		// ReadBytes has no line length limit: a long line is not the end of
		// the file.
		line, rerr := rd.ReadBytes('\n')
		if len(line) == 0 && rerr != nil {
			break
		}
		lines++
		var l outboxLine
		if json.Unmarshal(line, &l) != nil {
			if rerr != nil {
				break
			}
			continue
		}
		switch l.Op {
		case "add":
			if l.Entry != nil && l.Entry.ID != "" {
				ob.pending[l.Entry.ID] = l.Entry
			}
		case "done":
			delete(ob.pending, l.ID)
		}
	}
	// Rewrite when the file holds more than the pending adds (done lines,
	// torn or unknown lines), or does not end in a newline.
	if lines != len(ob.pending) || (len(raw) > 0 && raw[len(raw)-1] != '\n') {
		if err := ob.rewriteLocked(); err != nil {
			return nil, err
		}
	}
	if err := ob.openLocked(); err != nil {
		return nil, err
	}
	return ob, nil
}

func (ob *outbox) openLocked() error {
	f, err := os.OpenFile(ob.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0600)
	if err != nil {
		return err
	}
	ob.f = f
	return nil
}

// rewriteLocked replaces the file with the pending adds (temp file, fsync,
// rename, directory fsync) and closes the append handle; the caller opens it
// again. Caller holds ob.mu or is the constructor.
func (ob *outbox) rewriteLocked() error {
	var buf bytes.Buffer
	for _, e := range ob.sortedLocked() {
		b, err := json.Marshal(outboxLine{Op: "add", Entry: e})
		if err != nil {
			return err
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	if ob.f != nil {
		ob.f.Close()
		ob.f = nil
	}
	if err := writeBytesAtomic(ob.path, buf.Bytes()); err != nil {
		return err
	}
	ob.doneLines = 0
	return nil
}

func (ob *outbox) sortedLocked() []*outboxEntry {
	out := make([]*outboxEntry, 0, len(ob.pending))
	for _, e := range ob.pending {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].At != out[j].At {
			return out[i].At < out[j].At
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// appendLocked writes the lines and fsyncs them. Caller holds ob.mu.
func (ob *outbox) appendLocked(lines ...outboxLine) error {
	if ob.f == nil {
		return errors.New("outbox is closed")
	}
	if ob.fence != nil {
		ob.fence()
	}
	var buf bytes.Buffer
	for _, l := range lines {
		b, err := json.Marshal(l)
		if err != nil {
			return err
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	if _, err := ob.f.Write(buf.Bytes()); err != nil {
		return err
	}
	return ob.f.Sync()
}

// add queues the entries, durably, before the caller sends them. An error is
// returned and logged by the caller; the delivery is then only in memory.
func (ob *outbox) add(entries ...*outboxEntry) error {
	if ob == nil || len(entries) == 0 {
		return nil
	}
	ob.mu.Lock()
	defer ob.mu.Unlock()
	lines := make([]outboxLine, 0, len(entries))
	for _, e := range entries {
		lines = append(lines, outboxLine{Op: "add", Entry: e})
	}
	if err := ob.appendLocked(lines...); err != nil {
		return err
	}
	for _, e := range entries {
		ob.pending[e.ID] = e
	}
	return nil
}

// done marks the delivery ended. It never fails the caller: a lost "done"
// line only means one more send after a restart.
func (ob *outbox) done(id string) {
	if ob == nil || id == "" {
		return
	}
	ob.mu.Lock()
	defer ob.mu.Unlock()
	if _, ok := ob.pending[id]; !ok {
		return
	}
	delete(ob.pending, id)
	if err := ob.appendLocked(outboxLine{Op: "done", ID: id}); err != nil {
		ob.log.Warn("outbox: could not record a finished delivery", "err", err)
		return
	}
	ob.doneLines++
	if ob.doneLines >= outboxCompactAfter && ob.doneLines > len(ob.pending) {
		err := ob.rewriteLocked()
		if err == nil {
			err = ob.openLocked()
		}
		if err != nil {
			if ob.f == nil {
				_ = ob.openLocked()
			}
			ob.log.Warn("outbox: could not compact the file", "err", err)
		}
	}
}

// list returns the pending entries, oldest first.
func (ob *outbox) list() []outboxEntry {
	if ob == nil {
		return nil
	}
	ob.mu.Lock()
	defer ob.mu.Unlock()
	var out []outboxEntry
	for _, e := range ob.sortedLocked() {
		out = append(out, *e)
	}
	return out
}

// close closes the file; later calls do nothing harmful.
func (ob *outbox) close() {
	if ob == nil {
		return
	}
	ob.mu.Lock()
	defer ob.mu.Unlock()
	if ob.f != nil {
		ob.f.Close()
		ob.f = nil
	}
}

// expired reports whether the entry is too old to send.
func (e *outboxEntry) expired(now time.Time) bool {
	return now.Sub(time.Unix(e.At, 0)) > outboxMaxAge
}
