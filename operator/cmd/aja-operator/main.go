// Command aja-operator is the AccessGrant operator process:
// it reconciles AccessGrants against the trust configuration on an interval
// until SIGTERM, serves /healthz on :8081 and logs one JSON line per event
// to stdout.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ajahq/aja/operator/internal/controller"
	"github.com/ajahq/aja/operator/internal/kube"
	"github.com/ajahq/aja/operator/internal/passkey"
	"github.com/ajahq/aja/operator/internal/trust"
)

// logf emits one JSON line to stdout.
func logf(v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		raw = []byte(`{"event":"log_error"}`)
	}
	fmt.Fprintln(os.Stdout, string(raw))
}

// goodCfg holds the latest valid trust configuration. It is swapped
// atomically; a failed reload never overwrites it.
type goodCfg struct {
	cfg atomic.Pointer[trust.Config]
	// namespace is the operator's own namespace, when known: the trust
	// configuration may not grant a ceiling there.
	namespace string
	// log writes one log event; nil means logf. A test sets it.
	log func(v any)
	// approvers is the set of approvers that the last reload logged (name and
	// fingerprint of each), so that a reload that changes nothing stays quiet.
	approvers string
}

// logApprovers logs one line for each approver of cfg: the name and the
// fingerprint of the public key. The line shows which keys the cluster trusts,
// independent of aja: each approver can check that their name is there once for
// each passkey that they own. The fingerprint is the one on the Passkeys page
// in aja, which catches mistakes but not a compromised aja. It logs only
// when the set of approvers differs from the last one logged: at start and
// when a reload changes the approvers, not at every reconcile.
func (g *goodCfg) logApprovers(cfg *trust.Config, reason string) {
	lines := make([]map[string]any, 0, len(cfg.Approvers))
	var key strings.Builder
	for _, a := range cfg.Approvers {
		fp, err := passkey.Fingerprint(a.PublicKeySPKI)
		if err != nil {
			// Validate parsed the key, so this does not happen; say so
			// instead of printing a fingerprint of nothing.
			fp = "unreadable"
		}
		lines = append(lines, map[string]any{
			"event": "approver_loaded", "reason": reason,
			"name": a.Name, "fingerprint": fp, "credential_id": a.CredentialID,
		})
		key.WriteString(a.Name + "\x00" + fp + "\x00" + a.CredentialID + "\n")
	}
	if key.String() == g.approvers && g.approvers != "" {
		return
	}
	g.approvers = key.String()
	emit := g.log
	if emit == nil {
		emit = logf
	}
	for _, l := range lines {
		emit(l)
	}
}

// reload re-reads the trust file at path. On success it stores the new
// config and returns it; on any error (missing file, bad JSON, validation
// failure) it keeps the last good config and returns the error.
func (g *goodCfg) reload(path string) (*trust.Config, error) {
	cfg, err := trust.LoadFor(path, g.namespace)
	if err != nil {
		return nil, err
	}
	reason := "reload"
	if g.cfg.Load() == nil {
		reason = "start"
	}
	g.cfg.Store(cfg)
	g.logApprovers(cfg, reason)
	return cfg, nil
}

// current returns the last good config; it is non-nil once a load has
// succeeded.
func (g *goodCfg) current() *trust.Config {
	return g.cfg.Load()
}

// health records when the loop last reconciled (listed and walked every
// AccessGrant). /healthz fails once that is older than staleAfter, so a loop
// that cannot list (and so neither issues nor expires) is restarted instead
// of running on forever.
type health struct {
	lastOK     atomic.Int64 // UnixNano of the last successful ReconcileAll
	staleAfter time.Duration
	now        func() time.Time
}

func newHealth(interval time.Duration, now func() time.Time) *health {
	h := &health{staleAfter: 3 * interval, now: now}
	h.ok()
	return h
}

func (h *health) ok() { h.lastOK.Store(h.now().UnixNano()) }

// stale reports whether the last successful reconcile is too old.
func (h *health) stale() bool {
	return h.now().Sub(time.Unix(0, h.lastOK.Load())) > h.staleAfter
}

func (h *health) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.stale() {
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprint(w, "stale")
		return
	}
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, "ok")
}

// runLoop re-reads the trust file and, when it is valid, reconciles all
// AccessGrants once per tick until ctx is done. An invalid trust file keeps
// the last good config and logs a trust_invalid event without reconciling.
// h (which may be nil) is told of every reconcile that listed the grants.
func runLoop(ctx context.Context, g *goodCfg, path string, interval time.Duration,
	cluster controller.Cluster, now func() time.Time, h *health,
) {
	ctl := &controller.Controller{
		Cluster: cluster,
		Trust:   g.current,
		Now:     now,
		Log:     func(e map[string]any) { logf(e) },
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		if _, err := g.reload(path); err != nil {
			logf(map[string]any{"event": "trust_invalid", "error": err.Error()})
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				continue
			}
		}
		err := ctl.ReconcileAll(ctx)
		if err != nil {
			logf(map[string]any{"event": "reconcile_error", "error": err.Error()})
		}
		// One grant failing is not the loop failing; not listing is.
		var le *controller.ListError
		if h != nil && !errors.As(err, &le) {
			h.ok()
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// healthServer serves /healthz on addr with timeouts, so a slow or idle
// client cannot hold a connection open indefinitely.
func healthServer(addr string, h *health) *http.Server {
	mux := http.NewServeMux()
	mux.Handle("/healthz", h)
	return &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

func main() {
	trustPath := flag.String("trust", "", "path to the trust configuration JSON")
	interval := flag.Duration("interval", 10*time.Second, "reconcile interval")
	flag.Parse()

	if *trustPath == "" {
		logf(map[string]any{"event": "startup", "error": "--trust is required"})
		os.Exit(1)
	}

	// Startup: the operator's own namespace (also required by InCluster).
	podNS, err := kube.PodNamespace()
	if err != nil {
		logf(map[string]any{"event": "startup", "error": err.Error()})
		os.Exit(1)
	}

	// Startup: load and validate the trust config (exit non-zero on error).
	g := goodCfg{namespace: podNS}
	if _, err := g.reload(*trustPath); err != nil {
		logf(map[string]any{"event": "startup", "error": err.Error()})
		os.Exit(1)
	}

	// Startup: build the in-cluster connection.
	conn, err := kube.InCluster("")
	if err != nil {
		logf(map[string]any{"event": "startup", "error": err.Error()})
		os.Exit(1)
	}
	conn.Log = func(e map[string]any) { logf(e) }
	// The controller refuses to issue without the issued-grant record.
	var _ controller.ConfigMapCluster = conn

	logf(map[string]any{"event": "started", "trust": *trustPath, "interval": interval.String()})

	// Health: /healthz on :8081 only.
	h := newHealth(*interval, time.Now)
	srv := healthServer(":8081", h)
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe()
	}()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()

	go runLoop(ctx, &g, *trustPath, *interval, conn, time.Now, h)

	select {
	case <-ctx.Done():
		_ = srv.Shutdown(context.Background())
		return
	case err := <-errCh:
		if err != nil {
			logf(map[string]any{"event": "health_error", "error": err.Error()})
		}
		os.Exit(1)
	}
}
