// Tests of the address guard and of the dispatcher hot swap, inside the
// package.

package server

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/config"
)

// TestBlockedAddress: every range a web UI webhook may not reach.
func TestBlockedAddress(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "127.255.255.254", "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.0.1",
		"169.254.169.254", "169.254.0.1", "100.64.0.1", "100.127.255.255", "0.0.0.0", "0.1.2.3",
		"224.0.0.1", "255.255.255.255", "240.0.0.1", "198.18.0.1", "192.0.0.8",
		"::1", "::", "fe80::1", "fd00::1", "fc00::1", "fd00:ec2::254", "ff02::1",
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254",
		"64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::1", "64:ff9b:1:ffff::8.8.8.8",
		"2001:0:4136:e378:8000:63bf:3fff:fdd2", "2001::1", "::7f00:1", "::a00:1", "::808:808", "::a9fe:a9fe", "2002:7f00:1::1", "2002:a9fe:a9fe::1",
	}
	for _, s := range blocked {
		if !blockedAddress(netip.MustParseAddr(s)) {
			t.Errorf("%s is allowed, want blocked", s)
		}
	}
	allowed := []string{"8.8.8.8", "1.1.1.1", "93.184.216.34", "172.32.0.1", "100.128.0.1", "2606:4700:4700::1111", "::ffff:8.8.8.8", "64:ff9b::808:808"}
	for _, s := range allowed {
		if blockedAddress(netip.MustParseAddr(s)) {
			t.Errorf("%s is blocked, want allowed", s)
		}
	}
	if !blockedAddress(netip.Addr{}) {
		t.Error("the zero address is allowed")
	}
}

// TestGuardControl: the Control function judges the address that is dialed.
func TestGuardControl(t *testing.T) {
	for _, a := range []string{"127.0.0.1:443", "[::1]:443", "169.254.169.254:80", "10.1.1.1:443", "not-an-address"} {
		if err := guardControl("tcp", a, nil); err == nil {
			t.Errorf("guardControl(%q) = nil, want an error", a)
		}
	}
	if err := guardControl("tcp", "8.8.8.8:443", nil); err != nil {
		t.Errorf("guardControl(public) = %v", err)
	}
}

// TestGuardedClientRefusesAtDial: the guarded client refuses a private
// address that a name resolves to, an address literal, and does not need
// the name to look private. The open client (an allowed host) connects.
func TestGuardedClientRefusesAtDial(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())

	var calls atomic.Int32
	lookup := func() siteLookupFunc {
		return func(ctx context.Context, host string) ([]netip.Addr, error) {
			calls.Add(1)
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
	}
	guarded := newSiteClient(true, lookup)
	for _, u := range []string{"http://innocent.example.test:" + port + "/", "http://127.0.0.1:" + port + "/", "http://[::ffff:127.0.0.1]:" + port + "/"} {
		resp, err := guarded.Get(u)
		if err == nil {
			resp.Body.Close()
			t.Errorf("GET %s succeeded through the guard", u)
			continue
		}
		if errorCode(err) != "blocked_address" {
			t.Errorf("GET %s: code %q (%v), want blocked_address", u, errorCode(err), err)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("the destination got %d requests, want 0", hits.Load())
	}
	if calls.Load() != 1 {
		t.Errorf("resolver calls = %d, want 1 (the literals need none)", calls.Load())
	}

	open := newSiteClient(false, lookup)
	resp, err := open.Get("http://innocent.example.test:" + port + "/")
	if err != nil {
		t.Fatalf("open client: %v", err)
	}
	resp.Body.Close()
	if hits.Load() != 1 {
		t.Errorf("open client hits = %d, want 1", hits.Load())
	}
}

// TestGuardedClientRebinding: the answer of the resolver is used at every
// connection. A name that was fine once is refused when it later resolves
// to a private address: the check is on the dialed address, not on the name
// or on an earlier lookup.
func TestGuardedClientRebinding(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())

	answers := make(chan []netip.Addr, 4)
	lookup := func() siteLookupFunc {
		return func(ctx context.Context, host string) ([]netip.Addr, error) {
			return <-answers, nil
		}
	}
	guarded := newSiteClient(true, lookup)
	// First answer: an empty list stands for "nothing usable yet"; second:
	// the private address. The guard sees the second at dial time.
	answers <- nil
	if _, err := guarded.Get("http://rebind.example.test:" + port + "/"); err == nil {
		t.Fatal("an empty answer must fail")
	}
	answers <- []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	_, err := guarded.Get("http://rebind.example.test:" + port + "/")
	if err == nil || errorCode(err) != "blocked_address" {
		t.Fatalf("second answer: err = %v, want blocked_address", err)
	}
	if hits.Load() != 0 {
		t.Error("the private destination was reached")
	}
}

// TestGuardedClientNoRedirectNoProxy: a redirect is returned, not followed,
// and the environment proxy is not used.
func TestGuardedClientNoRedirectNoProxy(t *testing.T) {
	var landed atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { landed.Add(1) }))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redir.Close()
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("http_proxy", "http://127.0.0.1:1")
	c := newSiteClient(false, func() siteLookupFunc { return defaultSiteLookup })
	resp, err := c.Get(redir.URL)
	if err != nil {
		t.Fatalf("get: %v (the proxy must not be used)", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Errorf("status = %d, want 302 returned as it is", resp.StatusCode)
	}
	if landed.Load() != 0 {
		t.Error("the redirect was followed")
	}
}

// slowTarget answers only when released, so a request stays on the wire.
type slowTarget struct {
	*httptest.Server
	in      chan struct{}
	release chan struct{}
	hits    atomic.Int32
}

func newSlowTarget() *slowTarget {
	s := &slowTarget{in: make(chan struct{}, 16), release: make(chan struct{})}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		s.in <- struct{}{}
		<-s.release
	}))
	return s
}

func siteDeliveryFor(id, key, url string) *webhookDelivery {
	return &webhookDelivery{
		hook:    config.Webhook{Name: id, Format: "slack"},
		url:     url,
		ch:      make(chan webhookEvent, webhookQueueCapacity),
		siteID:  id,
		siteKey: key,
	}
}

// TestReplaceSiteKeepsInFlightAndDropsQueued: a request on the wire when its
// hook is retired finishes; what was still queued is not sent; a hook that
// did not change keeps its worker; a new one starts.
func TestReplaceSiteKeepsInFlightAndDropsQueued(t *testing.T) {
	slow := newSlowTarget()
	defer slow.Close()
	var okIDs sync.Map
	d, err := newDispatcher(nil, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	d.onResult = func(id string, ok bool, code string) { okIDs.Store(id, ok) }
	defer d.stop()

	a := siteDeliveryFor("a", "a/1", slow.URL)
	d.replaceSite([]*webhookDelivery{a})
	d.publish(AuditEvent{Event: "approved", Agent: "one"})
	<-slow.in // the first request is on the wire
	d.publish(AuditEvent{Event: "approved", Agent: "two"})
	d.publish(AuditEvent{Event: "approved", Agent: "three"})

	// Same key: the running hook is kept (the new object is not used).
	dup := siteDeliveryFor("a", "a/1", slow.URL)
	d.replaceSite([]*webhookDelivery{dup})
	if d.hooks[0] != a {
		t.Fatal("an unchanged hook was replaced")
	}

	// Retire it while the request is in flight.
	d.replaceSite(nil)
	if !a.retired.Load() {
		t.Fatal("the removed hook is not retired")
	}
	close(slow.release)
	waitFor(t, func() bool {
		v, ok := okIDs.Load("a")
		return ok && v.(bool)
	})
	time.Sleep(100 * time.Millisecond)
	if n := slow.hits.Load(); n != 1 {
		t.Errorf("target got %d requests, want 1 (the queued ones are dropped)", n)
	}
	if len(d.hooks) != 0 {
		t.Errorf("hooks = %d, want 0", len(d.hooks))
	}
}

// TestReplaceSiteKeepsConfigHooks: the hooks of the config file are not
// touched by a swap.
func TestReplaceSiteKeepsConfigHooks(t *testing.T) {
	var got atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got.Add(1) }))
	defer srv.Close()
	d, err := newDispatcher([]config.Webhook{{Name: "cfg", URL: srv.URL, Format: "slack", Insecure: true}}, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer d.stop()
	cfgHook := d.hooks[0]
	d.replaceSite([]*webhookDelivery{siteDeliveryFor("x", "x/1", srv.URL)})
	d.replaceSite(nil)
	d.replaceSite([]*webhookDelivery{siteDeliveryFor("y", "y/1", srv.URL)})
	if len(d.hooks) != 2 || d.hooks[0] != cfgHook {
		t.Fatalf("hooks after the swaps: %d, config hook first = %v", len(d.hooks), d.hooks[0] == cfgHook)
	}
	d.publish(AuditEvent{Event: "approved"})
	waitFor(t, func() bool { return got.Load() >= 2 })
}

// TestReplaceSiteAfterStop: a swap after stop does nothing and starts no
// worker.
func TestReplaceSiteAfterStop(t *testing.T) {
	d, err := newDispatcher(nil, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	d.stop()
	d.replaceSite([]*webhookDelivery{siteDeliveryFor("a", "a/1", "http://127.0.0.1:1")})
	if len(d.hooks) != 0 {
		t.Error("a hook was added after stop")
	}
	d.publish(AuditEvent{Event: "approved"}) // must not panic
}

// TestReplaceSiteRace: publish, replaceSite and stop run together. Run with
// -race: no data race and no send on a closed channel.
func TestReplaceSiteRace(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	d, err := newDispatcher(nil, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					d.publish(AuditEvent{Event: "approved"})
				}
			}
		}()
	}
	for i := 0; i < 50; i++ {
		d.replaceSite([]*webhookDelivery{
			siteDeliveryFor("a", "a/"+string(rune('0'+i%3)), srv.URL),
			siteDeliveryFor("b", "b/1", srv.URL),
		})
		if i%7 == 0 {
			d.replaceSite(nil)
		}
	}
	d.stop()
	close(stop)
	wg.Wait()
	d.replaceSite([]*webhookDelivery{siteDeliveryFor("late", "late/1", srv.URL)})
}

// TestErrorCodes: the health codes are short and never carry a body or URL.
func TestErrorCodes(t *testing.T) {
	for status, want := range map[int]string{302: "redirect", 400: "http_400", 404: "http_404", 500: "http_500", 429: "http_429"} {
		if got := statusCode(status); got != want {
			t.Errorf("statusCode(%d) = %q, want %q", status, got, want)
		}
	}
	if got := errorCode(&net.DNSError{Err: "no such host", Name: "secret.example"}); got != "dns" {
		t.Errorf("dns code = %q", got)
	}
	if got := errorCode(context.DeadlineExceeded); got != "timeout" {
		t.Errorf("timeout code = %q", got)
	}
}

// TestReplaceSiteRenameInPlace: a hook with the same id, format and URL keeps
// its queue and worker, and takes the new name and event list.
func TestReplaceSiteRenameInPlace(t *testing.T) {
	d, err := newDispatcher(nil, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer d.stop()
	a := siteDeliveryFor("a", "a/slack/x", "http://127.0.0.1:1")
	a.siteName.Store(new(string))
	d.replaceSite([]*webhookDelivery{a})
	b := siteDeliveryFor("a", "a/slack/x", "http://127.0.0.1:1")
	nm := "renamed"
	b.siteName.Store(&nm)
	b.events = map[string]bool{"denied": true}
	d.replaceSite([]*webhookDelivery{b})
	if d.hooks[0] != a || a.retired.Load() {
		t.Fatal("a rename replaced the running hook")
	}
	if a.name() != "renamed" || !a.events["denied"] {
		t.Errorf("name %q events %v: the edit was not applied", a.name(), a.events)
	}
	// A new URL is a new hook.
	c := siteDeliveryFor("a", "a/slack/y", "http://127.0.0.1:1")
	d.replaceSite([]*webhookDelivery{c})
	if d.hooks[0] != c || !a.retired.Load() {
		t.Error("a new URL did not start a new hook")
	}
}
