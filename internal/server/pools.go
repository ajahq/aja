package server

// Agent pools (0.3.14): pre-approved joining.
//
// The way an agent joins stays as it was: it asks, a person approves with a
// passkey. A pool is an optional extra: an agent that holds the pool's fleet
// key joins without a person approving that join. The fleet key admits; it
// never identifies. Every agent still has its own identity:
//
//   - the agent makes its own ed25519 key pair and its own bearer token (the
//     same token model as an enrolled agent: it sends only its SHA256 hash);
//   - a join is signed twice over one canonical document (internal/poolproto),
//     once by the fleet key and once by the agent's key, over a single-use
//     server nonce that is spent before anything is verified;
//   - the agent's incarnation is "key:<id of its public key>", its name is
//     "<pool>-<random suffix>" chosen by the server, and from then on it
//     authenticates with its own token through authenticate(), like any
//     enrolled agent. The fleet key is accepted by the join endpoint only.
//
// A person with a passkey makes, changes, exports, rotates and revokes a
// pool, over canonical documents that bind the whole intent and a single-use
// nonce (the site-settings pattern). What a pool grants is its labels, and
// the policy rules still decide what a label allows.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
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

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/poolproto"

	"golang.org/x/time/rate"
)

// poolNonceMax caps the unspent join nonces (a var so a test can lower it).
var poolNonceMax = 65536

const (
	// poolNameMax leaves room for "-" and the suffix inside the 32
	// characters of an agent name.
	poolNameMax = 16
	// poolSuffixLen: pool agent names are not retired (they would grow the
	// retired list with pool churn), so the suffix must not repeat in
	// practice: 10 of 31 characters is about 2^49 names per pool.
	poolSuffixLen = 10
	// poolMax is the number of pools a server keeps.
	poolMax = 100

	poolDefaultMaxAgents    = 50
	poolMaxAgentsCeiling    = 1000
	poolDefaultJoinsPerHour = 30
	poolJoinsPerHourCeiling = 600
	poolLifetimeHoursMax    = 24 * 365
	poolInactiveDaysMax     = 365

	// poolChallengeTTL is how long a join nonce lives; poolNonceMax caps the
	// unspent ones (the oldest is dropped).
	poolChallengeTTL = 2 * time.Minute
	poolNoncePerIP   = 5
	poolNoncePerNet  = 50
	// poolIPLimit is the number of challenge and join requests one client IP
	// may make in a minute; poolIPMax the IPs the limiter remembers. This map
	// is the pools' own: nothing shares it with the enrol or sign-in maps.
	poolIPLimit = 20
	poolIPMax   = 2000
	// poolNotifyEvery is the digest window of the owner notice of joins.
	poolNotifyEvery = time.Minute

	// Pool agents are removed with these reasons.
	poolReasonLifetime = "pool_lifetime"
	poolReasonRevoked  = "pool_revoked"
)

// poolNameRe is the grammar of a pool name: lower-case letters and digits, no
// hyphen, so "<pool>-" can never be the start of another pool's names.
var poolNameRe = regexp.MustCompile(`^[a-z][a-z0-9]{1,15}$`)

// poolReservedNames are names of routes under /api/pools.
var poolReservedNames = map[string]bool{"document": true, "challenge": true, "join": true, "pools": true, "label-rules": true}

// statePool is one pool as stored in the state file. The private fleet key is
// not in it.
type statePool struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Labels        []string `json:"labels,omitempty"`
	AllowedLabels []string `json:"allowed_labels,omitempty"`
	MaxAgents     int      `json:"max_agents"`
	JoinsPerHour  int      `json:"joins_per_hour"`
	ExpiresAt     int64    `json:"expires_at,omitempty"`
	LifetimeHours int      `json:"lifetime_hours,omitempty"`
	InactiveDays  int      `json:"inactive_days,omitempty"`
	// KeyID and PublicKey are the current fleet key; KeySource says whether
	// aja made it ("generated", exportable) or a person registered the public
	// key of one made elsewhere ("external", nothing to export).
	KeyID        string `json:"key_id"`
	PublicKey    string `json:"public_key"`
	KeySource    string `json:"key_source"`
	KeyRotatedAt int64  `json:"key_rotated_at,omitempty"`
	// Rev counts the changes; every passkey document carries it.
	Rev        int     `json:"rev"`
	Revoked    bool    `json:"revoked,omitempty"`
	RevokedAt  int64   `json:"revoked_at,omitempty"`
	RevokedBy  string  `json:"revoked_by,omitempty"`
	CreatedBy  string  `json:"created_by"`
	CreatedAt  int64   `json:"created_at"`
	RecentJoin []int64 `json:"recent_joins,omitempty"`
}

// stateDeletedPool is the tombstone of a deleted pool. Only a revoked pool
// with no agents can be deleted; its name stays reserved for ever, so no new
// pool and no agent can take it. The fleet key is gone: the tombstone holds
// no key.
type stateDeletedPool struct {
	Name      string `json:"name"`
	ID        string `json:"id"`
	CreatedBy string `json:"created_by"`
	CreatedAt int64  `json:"created_at"`
	RevokedBy string `json:"revoked_by,omitempty"`
	RevokedAt int64  `json:"revoked_at,omitempty"`
	DeletedBy string `json:"deleted_by"`
	DeletedAt int64  `json:"deleted_at"`
}

// poolRuntime is the pools' in-memory state that is not under Server.mu: the
// join nonces, the per-IP limiter, the incarnation to pool map the audit log
// reads and the notice digest. mu is a leaf lock: nothing is called under it.
type poolRuntime struct {
	// mu guards the nonces and their counts, the per-IP limiter and the
	// digest. Join traffic takes it; the audit log never does.
	mu     sync.Mutex
	nonces map[string]poolNonce
	// ipCount and netCount are the unspent nonces of each address (an IPv4
	// address, an IPv6 /64) and of each network (a /24, a /48), kept in step
	// with nonces so issue does not scan them. order, byAddr and byNet are the
	// ids in the order they were issued (the expiry order, as the lifetime is
	// fixed); an id that was spent stays in them until it reaches the front,
	// where it is dropped (see liveFront).
	ipCount  map[string]int
	netCount map[string]int
	order    []string
	byAddr   map[string][]string
	byNet    map[string][]string
	ip       map[string]*poolIP
	lastMsg  map[string]time.Time
	pending  map[string]int

	// instMu guards inst alone: the audit log reads it on every append, under
	// the audit lock and often under Server.mu, so it must never wait for join
	// traffic.
	instMu sync.RWMutex
	inst   map[string]string
}

type poolNonce struct {
	pool    string
	addr    string
	net     string
	expires time.Time
}

type poolIP struct {
	lim  *rate.Limiter
	last time.Time
}

func newPoolRuntime() *poolRuntime {
	return &poolRuntime{
		nonces:   map[string]poolNonce{},
		ipCount:  map[string]int{},
		netCount: map[string]int{},
		byAddr:   map[string][]string{},
		byNet:    map[string][]string{},
		ip:       map[string]*poolIP{},
		inst:     map[string]string{},
		lastMsg:  map[string]time.Time{},
		pending:  map[string]int{},
	}
}

// lookup is the audit log's pool lookup: the pool of an incarnation.
func (rt *poolRuntime) lookup(inst string) string {
	rt.instMu.RLock()
	defer rt.instMu.RUnlock()
	return rt.inst[inst]
}

func (rt *poolRuntime) setInst(inst, pool string) {
	rt.instMu.Lock()
	rt.inst[inst] = pool
	rt.instMu.Unlock()
}

// allowIP applies the per-IP limit of the join endpoints.
func (rt *poolRuntime) allowIP(ip string, now time.Time) bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	e, ok := rt.ip[ip]
	if !ok {
		e = &poolIP{lim: rate.NewLimiter(rate.Every(time.Minute/poolIPLimit), poolIPLimit)}
		rt.ip[ip] = e
		if len(rt.ip) > poolIPMax {
			oldest, oldestAt := "", now
			for k, v := range rt.ip {
				if k != ip && (oldest == "" || v.last.Before(oldestAt)) {
					oldest, oldestAt = k, v.last
				}
			}
			delete(rt.ip, oldest)
		}
	}
	e.last = now
	return e.lim.AllowN(now, 1)
}

// errPoolNonceFull means the unspent nonces are at the cap and the caller has
// none of its own to give up: the challenge is refused, nobody else's nonce is
// evicted.
var errPoolNonceFull = errors.New("too many unspent join nonces")

// poolKeysOf returns what an address counts against: its own key (the address
// for IPv4, its /64 for IPv6, since one host holds a whole /64) and its
// network's (the /24 for IPv4, the /48 for IPv6, the unit a site or an
// attacker usually holds).
func poolKeysOf(ip string) (addr, net string) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip, ip
	}
	a = a.Unmap()
	if a.Is4() {
		p, _ := a.Prefix(24)
		return a.String(), p.String()
	}
	p64, err1 := a.Prefix(64)
	p48, err2 := a.Prefix(48)
	if err1 != nil || err2 != nil {
		return ip, ip
	}
	return p64.String(), p48.String()
}

// poolSweepPerCall bounds the expired nonces one issue removes, so the work of
// a call does not depend on the size of the map, and a steady stream of
// challenges still empties it as fast as it fills.
const poolSweepPerCall = 32

// dropLocked removes a nonce and its counts. Caller holds rt.mu.
func (rt *poolRuntime) dropLocked(id string) {
	n, ok := rt.nonces[id]
	if !ok {
		return
	}
	delete(rt.nonces, id)
	// A zero count means the queue holds no live id: drop the key too, or
	// every address that ever asked keeps an entry until restart.
	if rt.ipCount[n.addr]--; rt.ipCount[n.addr] <= 0 {
		delete(rt.ipCount, n.addr)
		delete(rt.byAddr, n.addr)
	}
	if rt.netCount[n.net]--; rt.netCount[n.net] <= 0 {
		delete(rt.netCount, n.net)
		delete(rt.byNet, n.net)
	}
}

// sweepLocked drops up to poolSweepPerCall expired nonces from the front of
// the issue order, and the ids of nonces that were spent. Caller holds rt.mu.
func (rt *poolRuntime) sweepLocked(now time.Time) {
	for i := 0; i < poolSweepPerCall && len(rt.order) > 0; i++ {
		id := rt.order[0]
		if n, ok := rt.nonces[id]; ok {
			if !now.After(n.expires) {
				return
			}
			rt.dropLocked(id)
		}
		rt.order = rt.order[1:]
	}
}

// liveFront returns the oldest unspent nonce of a queue (an address's or a
// network's), dropping the spent ids before it. Caller holds rt.mu.
func (rt *poolRuntime) liveFront(q map[string][]string, key string) string {
	l := q[key]
	for len(l) > 0 {
		if _, ok := rt.nonces[l[0]]; ok {
			break
		}
		l = l[1:]
	}
	if len(l) == 0 {
		delete(q, key)
		return ""
	}
	q[key] = l
	return l[0]
}

// pushLocked appends an id to a queue; a queue much longer than its cap holds
// spent ids in the middle, and is cleaned then (its length is small).
func (rt *poolRuntime) pushLocked(q map[string][]string, key, id string, limit int) {
	l := append(q[key], id)
	if len(l) > 3*limit {
		live := l[:0:0]
		for _, x := range l {
			if _, ok := rt.nonces[x]; ok {
				live = append(live, x)
			}
		}
		l = live
	}
	q[key] = l
}

// issue returns a fresh single-use nonce for a join to the named pool, asked
// by ip. An address (an IPv6 /64 counts as one) holds at most poolNoncePerIP
// unspent nonces and its whole network (/24 or /48) at most poolNoncePerNet;
// over either, the oldest nonce of that address or network is dropped for the
// new one. When the map is full an address with nonces of its own gives up its
// oldest, else the challenge is refused. So a crowd of addresses, even a whole
// network, cannot evict the nonce of an agent that is about to join.
//
// The work of a call does not depend on how many nonces are held: counts are
// kept, the oldest of an address or network is the front of its queue, and
// expired nonces are swept a few at a time. It runs under rt.mu, which join
// traffic shares, so it must stay short.
func (rt *poolRuntime) issue(pool, ip string, now time.Time) (string, error) {
	n := randomHex(16)
	addr, net := poolKeysOf(ip)
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.sweepLocked(now)
	mine, nets := rt.ipCount[addr], rt.netCount[net]
	switch {
	case mine >= poolNoncePerIP || (len(rt.nonces) >= poolNonceMax && mine > 0):
		rt.dropLocked(rt.liveFront(rt.byAddr, addr))
	case nets >= poolNoncePerNet:
		rt.dropLocked(rt.liveFront(rt.byNet, net))
	}
	if len(rt.nonces) >= poolNonceMax {
		return "", errPoolNonceFull
	}
	rt.nonces[n] = poolNonce{pool: pool, addr: addr, net: net, expires: now.Add(poolChallengeTTL)}
	rt.ipCount[addr]++
	rt.netCount[net]++
	rt.order = append(rt.order, n)
	rt.pushLocked(rt.byAddr, addr, n, poolNoncePerIP)
	rt.pushLocked(rt.byNet, net, n, poolNoncePerNet)
	return n, nil
}

// spend removes the nonce and reports whether it was a live one for the pool.
// It is called before anything of the join is verified, so a nonce is good for
// one attempt, successful or not.
func (rt *poolRuntime) spend(nonce, pool string, now time.Time) bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	n, ok := rt.nonces[nonce]
	rt.dropLocked(nonce)
	return ok && n.pool == pool && !now.After(n.expires)
}

// ---------------------------------------------------------------------------
// The fleet key files

// poolKeyPath is where the private part of a fleet key lives: a file named
// by the key id, next to the state file, mode 0600 in a 0700 directory.
func (s *Server) poolKeyPath(keyID string) string {
	return filepath.Join(filepath.Dir(s.cfg.StateFile), "pool-keys", keyID+".key")
}

func (s *Server) writePoolKey(keyID string, priv ed25519.PrivateKey) error {
	s.checkFence()
	path := s.poolKeyPath(keyID)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	// MkdirAll leaves an existing directory as it is: make it private.
	if err := os.Chmod(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".key-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(poolproto.EncodeKey(priv.Seed()) + "\n"); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	if err := os.Chmod(path, 0600); err != nil {
		return err
	}
	// The rename is in the directory: make it durable.
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// cleanPoolKeys removes the private key files that no live, generated pool
// uses: what a crash between the state write and the delete of a rotation, a
// revoke or a failed create leaves behind. It runs at start.
func (s *Server) cleanPoolKeys() {
	dir := filepath.Dir(s.poolKeyPath("x"))
	// A crash between the temporary file and the rename of a key leaves
	// ".key-*.tmp" behind: it holds a private key, so it goes too.
	if tmps, _ := filepath.Glob(filepath.Join(dir, ".key-*.tmp")); len(tmps) > 0 {
		for _, f := range tmps {
			if err := os.Remove(f); err != nil {
				s.logger().Error("a temporary pool key file could not be removed", "file", filepath.Base(f), "err", err)
				continue
			}
			s.logger().Warn("removed a temporary pool key file left by a crash", "file", filepath.Base(f))
		}
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.key"))
	if err != nil || len(files) == 0 {
		return
	}
	keep := map[string]bool{}
	for _, p := range s.pools {
		if !p.Revoked && p.KeySource == "generated" {
			keep[p.KeyID] = true
		}
	}
	for _, f := range files {
		id := strings.TrimSuffix(filepath.Base(f), ".key")
		if keep[id] {
			continue
		}
		if err := os.Remove(f); err != nil {
			s.logger().Error("pool key file of no live pool could not be removed", "key_id", id, "err", err)
			continue
		}
		s.logger().Warn("removed a pool key file that no live pool uses", "key_id", id)
	}
}

func (s *Server) readPoolKey(keyID string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(s.poolKeyPath(keyID))
	if err != nil {
		return nil, err
	}
	return poolproto.PrivateFromSeed(strings.TrimSpace(string(raw)))
}

// ---------------------------------------------------------------------------
// Lookup and names

func (s *Server) findPoolLocked(name string) *statePool {
	for _, p := range s.pools {
		if p.Name == name {
			return p
		}
	}
	return nil
}

// poolPrefixReservedLocked reports whether the name starts with "<pool>-" of
// an existing pool: a normal join, a config agent or a rename cannot take it.
func (s *Server) poolPrefixReservedLocked(name string) bool {
	l := strings.ToLower(name)
	for _, p := range s.pools {
		if strings.HasPrefix(l, p.Name+"-") {
			return true
		}
	}
	return s.deletedPoolReservedLocked(l)
}

// findDeletedPoolLocked returns the tombstone of a deleted pool.
func (s *Server) findDeletedPoolLocked(name string) *stateDeletedPool {
	for _, t := range s.deletedPools {
		if t.Name == name {
			return t
		}
	}
	return nil
}

// deletedPoolReservedLocked reports whether a lower-cased name is the name of
// a deleted pool or starts with "<pool>-": those names stay reserved for ever.
func (s *Server) deletedPoolReservedLocked(l string) bool {
	for _, t := range s.deletedPools {
		if l == t.Name || strings.HasPrefix(l, t.Name+"-") {
			return true
		}
	}
	return false
}

// poolNameCollidesLocked reports whether creating the pool would collide with
// an agent: one named like the pool, or starting with "<pool>-" (a config
// agent, an enrolled agent, a pending join, a removed agent still shown).
func (s *Server) poolNameCollidesLocked(pool string) bool {
	hit := func(n string) bool {
		l := strings.ToLower(n)
		return l == pool || strings.HasPrefix(l, pool+"-")
	}
	if s.findDeletedPoolLocked(pool) != nil {
		return true
	}
	for n := range s.cfg.Agents {
		if hit(n) {
			return true
		}
	}
	for n := range s.enrolledAgents {
		if hit(n) {
			return true
		}
	}
	for _, t := range s.removedAgents {
		if hit(t.Name) {
			return true
		}
	}
	for _, enr := range s.enrollments {
		if s.enrollmentState(enr) == enrollPending && hit(enr.Name) {
			return true
		}
	}
	return false
}

// warnPoolNameClashesLocked logs a config agent named under a pool's prefix
// (a config edited after the pool was made). Nothing is refused: the config is
// the owner's.
func (s *Server) warnPoolNameClashesLocked() {
	for _, p := range s.pools {
		for n := range s.cfg.Agents {
			if strings.HasPrefix(strings.ToLower(n), p.Name+"-") {
				s.logger().Warn("a configured agent has a name that belongs to a pool; rename the agent in the config (names that start with the pool name and a hyphen are for the pool's agents)", "agent", n, "pool", p.Name)
			}
		}
	}
}

// poolAgentsLocked lists the live agents of a pool, by name.
func (s *Server) poolAgentsLocked(pool string) []*enrolledAgent {
	var out []*enrolledAgent
	for _, ea := range s.enrolledAgentsLocked() {
		if ea.Pool == pool {
			out = append(out, ea)
		}
	}
	return out
}

const poolSuffixAlphabet = "abcdefghjkmnpqrstuvwxyz23456789"

func randomPoolSuffix() (string, error) {
	b := make([]byte, poolSuffixLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	out := make([]byte, poolSuffixLen)
	for i, x := range b {
		out[i] = poolSuffixAlphabet[int(x)%len(poolSuffixAlphabet)]
	}
	return string(out), nil
}

// nameInUseForPoolLocked is nameTaken without the pool prefix rule (the pool
// itself is the one that may use it), and it also refuses a name a removed
// agent still has in the tombstones: a pool never reuses a name.
func (s *Server) nameInUseForPoolLocked(name string) bool {
	if s.nameTakenRawLocked(name, "") {
		return true
	}
	for _, t := range s.removedAgents {
		if t.Name == name {
			return true
		}
	}
	return false
}

// instUsedLocked reports whether an incarnation belongs to a live agent or to
// a tombstone: a key is used for one agent only.
func (s *Server) instUsedLocked(inst string) bool {
	for _, ea := range s.enrolledAgents {
		if enrolledInst(ea) == inst {
			return true
		}
	}
	for _, t := range s.removedAgents {
		if t.AgentInst == inst {
			return true
		}
	}
	return false
}

// seedPoolInst rebuilds the incarnation to pool map from the live agents and
// the kept tombstones (at start, and after every removal, so the map is as
// bounded as they are: the tombstones are capped). An agent whose tombstone
// was dropped has no pool on events written after that; the events already
// written keep theirs. Caller holds s.mu, or runs before the server is shared.
func (s *Server) seedPoolInst() {
	m := map[string]string{}
	for _, ea := range s.enrolledAgents {
		if ea.Pool != "" {
			m[enrolledInst(ea)] = ea.Pool
		}
	}
	for _, t := range s.removedAgents {
		if t.Pool != "" {
			m[t.AgentInst] = t.Pool
		}
	}
	s.poolRT.instMu.Lock()
	s.poolRT.inst = m
	s.poolRT.instMu.Unlock()
}

// ---------------------------------------------------------------------------
// Parameters and documents

// poolReq is what a person asks for: the same fields in a query (document) and
// in a JSON body (change), so both build the same document.
type poolReq struct {
	Name          string   `json:"name"`
	Labels        []string `json:"labels"`
	AllowedLabels []string `json:"allowed_labels"`
	MaxAgents     int      `json:"max_agents"`
	JoinsPerHour  int      `json:"joins_per_hour"`
	ExpiresAt     int64    `json:"expires_at"`
	LifetimeHours int      `json:"lifetime_hours"`
	InactiveDays  int      `json:"inactive_days"`
	// Key is "generate" (aja makes the key pair) or "external" (PublicKey is
	// the base64 public key of a pair made elsewhere).
	Key       string         `json:"key"`
	PublicKey string         `json:"public_key"`
	Assertion *siteAssertion `json:"assertion"`
	// refusal is the plain-words reason of a refusal, set by the checks.
	refusal string
	// count is the number of agents that stop a delete (pool_has_agents).
	count int
}

// writePoolErr writes a refusal of a pool request: the code, with the reason
// the checks gave when they gave one, else the standard words of the code.
func writePoolErr(w http.ResponseWriter, status int, code string, rq *poolReq) {
	if rq != nil && rq.refusal != "" {
		writeErrorMsg(w, status, code, rq.refusal)
		return
	}
	if code == "name_taken" {
		writeErrorMsg(w, status, code, poolNameTaken)
		return
	}
	if code == "pool_has_agents" && rq != nil {
		writeJSON(w, status, map[string]any{"error": code, "count": rq.count,
			"message": "Remove the agents of the pool first, then delete it."})
		return
	}
	if code == "pool_not_revoked" {
		writeErrorMsg(w, status, code, "Only a revoked pool can be deleted. Revoke it first.")
		return
	}
	writeError(w, status, code)
}

func splitList(v string) []string {
	if v == "" {
		return nil
	}
	return strings.Split(v, ",")
}

func atoiQ(v string) int {
	n, _ := strconv.Atoi(v)
	return n
}

func poolReqFromQuery(q url.Values) poolReq {
	exp, _ := strconv.ParseInt(q.Get("expires_at"), 10, 64)
	return poolReq{
		Name: q.Get("name"), Labels: splitList(q.Get("labels")), AllowedLabels: splitList(q.Get("allowed_labels")),
		MaxAgents: atoiQ(q.Get("max_agents")), JoinsPerHour: atoiQ(q.Get("joins_per_hour")), ExpiresAt: exp,
		LifetimeHours: atoiQ(q.Get("lifetime_hours")), InactiveDays: atoiQ(q.Get("inactive_days")),
		Key: q.Get("key"), PublicKey: q.Get("public_key"),
	}
}

// poolDoc is the canonical document a pool change is signed over. It binds the
// whole intent: the action, the pool, its revision and key, the labels and
// limits, and which key is made. The nonce is issued by the server for this one
// document and spent by the first request that presents it. Compact JSON, keys
// in this order, never re-marshalled by the page.
type poolDoc struct {
	Action        string   `json:"action"`
	Pool          string   `json:"pool"`
	PoolID        string   `json:"pool_id"`
	Rev           int      `json:"rev"`
	KeyID         string   `json:"key_id"`
	Key           string   `json:"key"`
	Labels        []string `json:"labels"`
	AllowedLabels []string `json:"allowed_labels"`
	MaxAgents     int      `json:"max_agents"`
	JoinsPerHour  int      `json:"joins_per_hour"`
	ExpiresAt     int64    `json:"expires_at"`
	LifetimeHours int      `json:"lifetime_hours"`
	InactiveDays  int      `json:"inactive_days"`
	Nonce         string   `json:"nonce"`
}

func (d poolDoc) bytes(nonce string) []byte {
	d.Nonce = nonce
	b, _ := json.Marshal(d)
	return b
}

// poolParams validates and normalizes the labels and limits of a request. It
// returns an error code.
func (s *Server) poolParams(rq *poolReq, now time.Time) string {
	labels, err := joinLabels(rq.Labels)
	if err != nil {
		return "bad_labels"
	}
	allowed, err := joinLabels(rq.AllowedLabels)
	if err != nil {
		return "bad_labels"
	}
	// A label in both lists is a label the pool always gives.
	var extra []string
	for _, l := range allowed {
		if !slices.Contains(labels, l) {
			extra = append(extra, l)
		}
	}
	if len(labels)+len(extra) > config.MaxAgentLabels {
		return "bad_labels"
	}
	rq.Labels, rq.AllowedLabels = labelsOrEmpty(labels), labelsOrEmpty(extra)
	if rq.MaxAgents == 0 {
		rq.MaxAgents = poolDefaultMaxAgents
	}
	if rq.JoinsPerHour == 0 {
		rq.JoinsPerHour = poolDefaultJoinsPerHour
	}
	if rq.MaxAgents < 1 || rq.MaxAgents > poolMaxAgentsCeiling {
		return "bad_max_agents"
	}
	if rq.JoinsPerHour < 1 || rq.JoinsPerHour > poolJoinsPerHourCeiling {
		return "bad_joins_per_hour"
	}
	if rq.LifetimeHours < 0 || rq.LifetimeHours > poolLifetimeHoursMax {
		return "bad_lifetime"
	}
	if rq.InactiveDays < 0 || rq.InactiveDays > poolInactiveDaysMax {
		return "bad_inactive_days"
	}
	if rq.ExpiresAt < 0 || (rq.ExpiresAt != 0 && rq.ExpiresAt <= now.Unix()) {
		return "bad_expiry"
	}
	return ""
}

// starGrantRuleLocked names the first rule of the policy in force that is not a
// deny rule and covers every agent ("*"), or "".
func (s *Server) starGrantRuleLocked() string {
	for _, r := range s.currentPolicy().Rules {
		if ruleHasStar(r) && r.Decision != "deny" {
			return r.Name
		}
	}
	return ""
}

// poolOwnerReasonLocked says why the pool, with these labels, is an owner's to
// make, change, export or rotate; "" when it is not. Caller holds s.mu.
func (s *Server) poolOwnerReasonLocked(labels, allowed []string) string {
	var why []string
	if len(labels)+len(allowed) > 0 {
		why = append(why, "the pool gives labels, which can put its agents under rules that give access")
	}
	if name := s.starGrantRuleLocked(); name != "" {
		why = append(why, `the rule "`+name+`" (agents = *) gives access to every agent, including pool agents`)
	}
	if len(why) == 0 {
		return ""
	}
	return "Only an owner can make, change, export or rotate this pool: " + strings.Join(why, ", and ") + "."
}

// poolOwnerGateLocked is "" when the person may handle a pool with these
// labels, else the reason they may not.
func (s *Server) poolOwnerGateLocked(labels, allowed []string, person string) string {
	if s.enrollmentOwnerLocked(person) {
		return ""
	}
	return s.poolOwnerReasonLocked(labels, allowed)
}

// poolNeedsOwnerLocked reports whether the pool's key is a way to give access:
// the pool gives labels, or the policy in force has a rule that is not a deny
// rule and covers every agent ("*", pool agents included). Only an owner
// makes, changes, exports or rotates such a pool. It is judged against the
// policy in force each time, not stored with the pool. Caller holds s.mu.
func (s *Server) poolNeedsOwnerLocked(labels, allowed []string) bool {
	return len(labels)+len(allowed) > 0 || s.policyGrantsToStarLocked()
}

// buildPoolDocLocked checks a request and returns the pool it is about (nil
// for create) and the document it is signed over. code is "" or an error code;
// status is the HTTP status of the refusal.
func (s *Server) buildPoolDocLocked(action string, rq *poolReq, person string) (*statePool, poolDoc, int, string) {
	var d poolDoc
	d.Action = "pool_" + action
	now := s.Now()
	var p *statePool
	if action != "create" {
		if p = s.findPoolLocked(rq.Name); p == nil {
			return nil, d, http.StatusNotFound, "not_found"
		}
		d.Pool, d.PoolID, d.Rev, d.KeyID = p.Name, p.ID, p.Rev, p.KeyID
	}
	keyOf := func() (string, int, string) {
		switch rq.Key {
		case "generate":
			return "generate", 0, ""
		case "external":
			pub, err := poolproto.DecodePublic(rq.PublicKey)
			if err != nil {
				return "", http.StatusBadRequest, "bad_public_key"
			}
			return "external:" + poolproto.KeyID(pub), 0, ""
		}
		return "", http.StatusBadRequest, "bad_key"
	}
	fill := func() (int, string) {
		if code := s.poolParams(rq, now); code != "" {
			return http.StatusBadRequest, code
		}
		d.Labels, d.AllowedLabels, d.MaxAgents, d.JoinsPerHour = rq.Labels, rq.AllowedLabels, rq.MaxAgents, rq.JoinsPerHour
		d.ExpiresAt, d.LifetimeHours, d.InactiveDays = rq.ExpiresAt, rq.LifetimeHours, rq.InactiveDays
		if msg := s.poolOwnerGateLocked(d.Labels, d.AllowedLabels, person); msg != "" {
			rq.refusal = msg
			return http.StatusForbidden, "not_an_owner"
		}
		return 0, ""
	}
	switch action {
	case "create":
		if !poolNameRe.MatchString(rq.Name) || poolReservedNames[rq.Name] || config.ReservedAgentNames[rq.Name] {
			return nil, d, http.StatusBadRequest, "bad_name"
		}
		if len(s.pools) >= poolMax {
			return nil, d, http.StatusConflict, "too_many_pools"
		}
		if s.findPoolLocked(rq.Name) != nil || s.poolNameCollidesLocked(rq.Name) {
			return nil, d, http.StatusConflict, "name_taken"
		}
		d.Pool = rq.Name
		var st int
		var code string
		if d.Key, st, code = keyOf(); code != "" {
			return nil, d, st, code
		}
		if st, code = fill(); code != "" {
			return nil, d, st, code
		}
	case "update":
		if p.Revoked {
			return p, d, http.StatusConflict, "pool_revoked"
		}
		if st, code := fill(); code != "" {
			return p, d, st, code
		}
		// What a pool already gives is an owner's to keep as well.
		if msg := s.poolOwnerGateLocked(p.Labels, p.AllowedLabels, person); msg != "" {
			rq.refusal = msg
			return p, d, http.StatusForbidden, "not_an_owner"
		}
	case "rotate":
		if p.Revoked {
			return p, d, http.StatusConflict, "pool_revoked"
		}
		if msg := s.poolOwnerGateLocked(p.Labels, p.AllowedLabels, person); msg != "" {
			rq.refusal = msg
			return p, d, http.StatusForbidden, "not_an_owner"
		}
		var st int
		var code string
		if d.Key, st, code = keyOf(); code != "" {
			return p, d, st, code
		}
		d.Labels, d.AllowedLabels = labelsOrEmpty(p.Labels), labelsOrEmpty(p.AllowedLabels)
	case "export":
		if p.KeySource != "generated" {
			return p, d, http.StatusConflict, "no_private_key"
		}
		if msg := s.poolOwnerGateLocked(p.Labels, p.AllowedLabels, person); msg != "" {
			rq.refusal = msg
			return p, d, http.StatusForbidden, "not_an_owner"
		}
		d.Labels, d.AllowedLabels = labelsOrEmpty(p.Labels), labelsOrEmpty(p.AllowedLabels)
	case "delete":
		// Only a revoked pool with no agents (live or suspended) goes.
		if !p.Revoked {
			return p, d, http.StatusConflict, "pool_not_revoked"
		}
		if n := len(s.poolAgentsLocked(p.Name)); n > 0 {
			rq.count = n
			return p, d, http.StatusConflict, "pool_has_agents"
		}
		d.Labels, d.AllowedLabels = labelsOrEmpty(p.Labels), labelsOrEmpty(p.AllowedLabels)
	case "revoke", "remove_agents":
		d.Labels, d.AllowedLabels = labelsOrEmpty(p.Labels), labelsOrEmpty(p.AllowedLabels)
	default:
		return nil, d, http.StatusBadRequest, "bad_request"
	}
	if d.Labels == nil {
		d.Labels = []string{}
	}
	if d.AllowedLabels == nil {
		d.AllowedLabels = []string{}
	}
	return p, d, 0, ""
}

// verifyPoolLocked spends the nonce and verifies the passkey over the document
// rebuilt from the request. The nonce is spent even when the passkey fails.
func (s *Server) verifyPoolLocked(person string, d poolDoc, sa *siteAssertion) (string, string) {
	if sa == nil {
		return "", "passkey"
	}
	n, ok := s.site.nonces[sa.Nonce]
	delete(s.site.nonces, sa.Nonce)
	if !ok || s.Now().After(n.expires) || n.person != person || n.action != d.Action {
		return "", "document_expired"
	}
	return s.verifyPasskeyDocLocked(person, d.bytes(sa.Nonce), &sa.stateAssertion)
}

// poolAdminLocked checks the session and the role (admin or above, as for the
// site settings). It writes the refusal, and on a refusal has released s.mu.
func (s *Server) poolAdminLocked(w http.ResponseWriter, r *http.Request, person string) bool {
	return s.siteAdminLocked(w, r, person)
}

// ---------------------------------------------------------------------------
// Views

type poolKeyView struct {
	ID        string `json:"id"`
	Source    string `json:"source"`
	CanExport bool   `json:"can_export"`
	RotatedAt int64  `json:"rotated_at,omitempty"`
	PublicKey string `json:"public_key"`
}

type poolView struct {
	Name          string         `json:"name"`
	ID            string         `json:"id"`
	Labels        []string       `json:"labels"`
	AllowedLabels []string       `json:"allowed_labels"`
	Rules         []labelRuleRef `json:"rules"`
	MaxAgents     int            `json:"max_agents"`
	JoinsPerHour  int            `json:"joins_per_hour"`
	ExpiresAt     int64          `json:"expires_at"`
	LifetimeHours int            `json:"lifetime_hours"`
	InactiveDays  int            `json:"inactive_days"`
	Key           poolKeyView    `json:"key"`
	Rev           int            `json:"rev"`
	Revoked       bool           `json:"revoked"`
	RevokedAt     int64          `json:"revoked_at,omitempty"`
	RevokedBy     string         `json:"revoked_by,omitempty"`
	Expired       bool           `json:"expired"`
	CreatedBy     string         `json:"created_by"`
	CreatedAt     int64          `json:"created_at"`
	Live          int            `json:"live"`
	JoinsLastHour int            `json:"joins_last_hour"`
	// CanManage is false when the viewer is an admin but not an owner and the
	// pool's labels make it an owner's: the page hides what they cannot do.
	CanManage bool `json:"can_manage"`
	// OwnerReason says why the pool is an owner's to handle (when it is).
	OwnerReason string `json:"owner_reason,omitempty"`
}

func (s *Server) recentJoinsLocked(p *statePool) int {
	cut := s.Now().Unix() - 3600
	n := 0
	for _, t := range p.RecentJoin {
		if t > cut {
			n++
		}
	}
	return n
}

func (s *Server) poolViewLocked(p *statePool, person string) poolView {
	all := append(append([]string{}, p.Labels...), p.AllowedLabels...)
	return poolView{
		Name: p.Name, ID: p.ID, Labels: labelsOrEmpty(p.Labels), AllowedLabels: labelsOrEmpty(p.AllowedLabels),
		Rules:     s.rulesCoveringPoolLocked(all),
		MaxAgents: p.MaxAgents, JoinsPerHour: p.JoinsPerHour, ExpiresAt: p.ExpiresAt,
		LifetimeHours: p.LifetimeHours, InactiveDays: p.InactiveDays,
		Key: poolKeyView{ID: p.KeyID, Source: p.KeySource, CanExport: p.KeySource == "generated" && !p.Revoked,
			RotatedAt: p.KeyRotatedAt, PublicKey: p.PublicKey},
		Rev: p.Rev, Revoked: p.Revoked, RevokedAt: p.RevokedAt, RevokedBy: p.RevokedBy,
		Expired:   p.ExpiresAt != 0 && s.Now().Unix() >= p.ExpiresAt,
		CreatedBy: p.CreatedBy, CreatedAt: p.CreatedAt,
		Live: len(s.poolAgentsLocked(p.Name)), JoinsLastHour: s.recentJoinsLocked(p),
		CanManage:   !s.poolNeedsOwnerLocked(p.Labels, p.AllowedLabels) || s.enrollmentOwnerLocked(person),
		OwnerReason: s.poolOwnerReasonLocked(p.Labels, p.AllowedLabels),
	}
}

// handleListPools: GET /api/pools (admin and above).
func (s *Server) handleListPools(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	s.mu.Lock()
	if !s.poolAdminLocked(w, r, person) {
		return
	}
	out := make([]poolView, 0, len(s.pools))
	for _, p := range s.pools {
		out = append(out, s.poolViewLocked(p, person))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	owner := s.enrollmentOwnerLocked(person)
	deleted := len(s.deletedPools)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"pools": out, "can_label": owner, "name_max": poolNameMax, "deleted": deleted})
}

type poolAgentView struct {
	Name      string   `json:"name"`
	Display   string   `json:"display_name"`
	Inst      string   `json:"agent_inst"`
	JoinedAt  int64    `json:"joined_at"`
	LastSeen  string   `json:"last_seen,omitempty"`
	State     string   `json:"state"`
	ExpiresAt int64    `json:"expires_at,omitempty"`
	Labels    []string `json:"labels"`
	Href      string   `json:"href"`
}

type poolJoinView struct {
	Name     string `json:"name"`
	Inst     string `json:"agent_inst"`
	JoinedAt int64  `json:"joined_at"`
	State    string `json:"state"`
	Reason   string `json:"reason,omitempty"`
	Href     string `json:"href"`
}

// handleGetPool: GET /api/pools/{name} (admin and above).
func (s *Server) handleGetPool(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	s.mu.Lock()
	if !s.poolAdminLocked(w, r, person) {
		return
	}
	p := s.findPoolLocked(r.PathValue("name"))
	if p == nil {
		t := s.findDeletedPoolLocked(r.PathValue("name"))
		s.mu.Unlock()
		if t != nil {
			// The page shows a plain "this pool was deleted" note.
			writeJSON(w, http.StatusGone, map[string]any{"error": "pool_deleted", "message": "This pool was deleted.", "name": t.Name, "id": t.ID,
				"deleted_at": t.DeletedAt, "deleted_by": t.DeletedBy})
			return
		}
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	agents := []poolAgentView{}
	joins := []poolJoinView{}
	for _, ea := range s.poolAgentsLocked(p.Name) {
		v := poolAgentView{Name: ea.Name, Display: s.displayNameOf(ea), Inst: enrolledInst(ea), JoinedAt: ea.ApprovedAt,
			State: "active", ExpiresAt: ea.ExpiresAt, Labels: labelsOrEmpty(ea.Labels), Href: "/agents/" + url.PathEscape(ea.Name)}
		if ea.Suspended != nil {
			v.State = "suspended"
		}
		if t := s.agentLastSeen(ea.Name); t != nil {
			v.LastSeen = t.Format(time.RFC3339)
		}
		agents = append(agents, v)
		joins = append(joins, poolJoinView{Name: ea.Name, Inst: v.Inst, JoinedAt: ea.ApprovedAt, State: v.State, Href: v.Href})
	}
	for _, t := range s.removedAgents {
		if t.Pool == p.Name {
			joins = append(joins, poolJoinView{Name: t.Name, Inst: t.AgentInst, JoinedAt: t.JoinedAt, State: "removed", Reason: t.Reason,
				Href: "/agents/" + url.PathEscape(t.Name) + "?inst=" + url.QueryEscape(t.AgentInst)})
		}
	}
	sort.SliceStable(joins, func(i, j int) bool { return joins[i].JoinedAt > joins[j].JoinedAt })
	if len(joins) > 20 {
		joins = joins[:20]
	}
	view := s.poolViewLocked(p, person)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"pool": view, "agents": agents, "recent_joins": joins})
}

// handlePoolDocument: GET /api/pools/document?action=...&name=... (admin and
// above). Serves the exact bytes whose hash the passkey signs, with a fresh
// single-use nonce.
func (s *Server) handlePoolDocument(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	rq := poolReqFromQuery(q)
	s.mu.Lock()
	if !s.poolAdminLocked(w, r, person) {
		return
	}
	_, d, st, code := s.buildPoolDocLocked(q.Get("action"), &rq, person)
	if code != "" {
		s.mu.Unlock()
		writePoolErr(w, st, code, &rq)
		return
	}
	nonce, err := s.issueSiteNonceLocked(person, d.Action)
	if err != nil {
		s.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	doc := d.bytes(nonce)
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(doc)
}

// poolChange is the common start of the passkey-confirmed changes: session,
// CSRF header, body, role, then the document is rebuilt from the body and the
// assertion verified. It returns with s.mu held and the pool, the document and
// the decider, or nil after writing the refusal (s.mu released).
func (s *Server) poolChange(w http.ResponseWriter, r *http.Request, action string, nameFromPath bool) (*statePool, poolDoc, string, *poolReq, bool) {
	var none poolDoc
	person, ok := s.requireSession(w, r)
	if !ok {
		return nil, none, "", nil, false
	}
	if r.Header.Get("X-Aja") != "1" {
		writeError(w, http.StatusForbidden, "csrf")
		return nil, none, "", nil, false
	}
	var rq poolReq
	if !readSiteBody(w, r, &rq) {
		return nil, none, "", nil, false
	}
	if nameFromPath {
		rq.Name = r.PathValue("name")
	}
	s.mu.Lock()
	if !s.poolAdminLocked(w, r, person) {
		return nil, none, "", nil, false
	}
	p, d, st, code := s.buildPoolDocLocked(action, &rq, person)
	if code != "" {
		s.mu.Unlock()
		writePoolErr(w, st, code, &rq)
		return nil, none, "", nil, false
	}
	// A paused aja takes no new agents: a new key or limits change nothing
	// that matters while paused, but creating and handing out keys waits for
	// the resume like every addition does. Revoking and removing work.
	if action == "create" || action == "rotate" || action == "export" {
		if s.refusePausedLocked(w) {
			s.mu.Unlock()
			return nil, none, "", nil, false
		}
	}
	decider, vcode := s.verifyPoolLocked(person, d, rq.Assertion)
	if vcode != "" {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, vcode)
		return nil, none, "", nil, false
	}
	return p, d, decider, &rq, true
}

func (s *Server) poolAudit(event, person string, p *statePool) {
	ev := AuditEvent{Event: event, Pool: p.Name, ID: p.ID, Person: strPtr(person), FleetKey: p.KeyID}
	if len(p.Labels) > 0 {
		ev.Labels = labelsPtr(p.Labels)
	}
	_ = s.audit.Append(ev)
}

// makeFleetKey makes or reads the key of a create or rotate. For "generate" it
// writes the private file first; the caller removes it when the state write
// fails. It returns the key id, the base64 public key and the source.
func (s *Server) makeFleetKey(rq *poolReq) (id, pub, source string, err error) {
	if rq.Key == "external" {
		k, derr := poolproto.DecodePublic(rq.PublicKey)
		if derr != nil {
			return "", "", "", derr
		}
		return poolproto.KeyID(k), poolproto.EncodeKey(k), "external", nil
	}
	k, priv, gerr := ed25519.GenerateKey(rand.Reader)
	if gerr != nil {
		return "", "", "", gerr
	}
	id = poolproto.KeyID(k)
	if err := s.writePoolKey(id, priv); err != nil {
		return "", "", "", err
	}
	return id, poolproto.EncodeKey(k), "generated", nil
}

// handleCreatePool: POST /api/pools (admin and above, passkey).
func (s *Server) handleCreatePool(w http.ResponseWriter, r *http.Request) {
	_, d, decider, rq, ok := s.poolChange(w, r, "create", false)
	if !ok {
		return
	}
	defer s.mu.Unlock()
	rawID := grant.NewID("enr_")
	keyID, pub, source, err := s.makeFleetKey(rq)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	now := s.Now().Unix()
	p := &statePool{
		ID: "pool_" + strings.TrimPrefix(rawID, "enr_"), Name: d.Pool, Labels: d.Labels, AllowedLabels: d.AllowedLabels,
		MaxAgents: d.MaxAgents, JoinsPerHour: d.JoinsPerHour, ExpiresAt: d.ExpiresAt, LifetimeHours: d.LifetimeHours,
		InactiveDays: d.InactiveDays, KeyID: keyID, PublicKey: pub, KeySource: source, Rev: 1,
		CreatedBy: decider, CreatedAt: now,
	}
	prev := s.pools
	s.pools = append(append([]*statePool(nil), s.pools...), p)
	if err := s.writeState(); err != nil {
		s.pools = prev
		if source == "generated" {
			_ = os.Remove(s.poolKeyPath(keyID))
		}
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	s.poolAudit("pool_created", decider, p)
	writeJSON(w, http.StatusOK, map[string]any{"pool": s.poolViewLocked(p, decider)})
}

// handleUpdatePool: PUT /api/pools/{name} (labels and limits).
func (s *Server) handleUpdatePool(w http.ResponseWriter, r *http.Request) {
	p, d, decider, _, ok := s.poolChange(w, r, "update", true)
	if !ok {
		return
	}
	defer s.mu.Unlock()
	prev := *p
	p.Labels, p.AllowedLabels, p.MaxAgents, p.JoinsPerHour = d.Labels, d.AllowedLabels, d.MaxAgents, d.JoinsPerHour
	p.ExpiresAt, p.LifetimeHours, p.InactiveDays = d.ExpiresAt, d.LifetimeHours, d.InactiveDays
	p.Rev++
	if err := s.writeState(); err != nil {
		*p = prev
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	s.poolAudit("pool_updated", decider, p)
	writeJSON(w, http.StatusOK, map[string]any{"pool": s.poolViewLocked(p, decider)})
}

// handleRotatePoolKey: POST /api/pools/{name}/key (passkey). The new key
// replaces the old at once for new joins; the agents already in the pool are
// not touched.
func (s *Server) handleRotatePoolKey(w http.ResponseWriter, r *http.Request) {
	p, _, decider, rq, ok := s.poolChange(w, r, "rotate", true)
	if !ok {
		return
	}
	defer s.mu.Unlock()
	keyID, pub, source, err := s.makeFleetKey(rq)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	prev := *p
	p.KeyID, p.PublicKey, p.KeySource, p.KeyRotatedAt = keyID, pub, source, s.Now().Unix()
	p.Rev++
	if err := s.writeState(); err != nil {
		*p = prev
		if source == "generated" && keyID != prev.KeyID {
			_ = os.Remove(s.poolKeyPath(keyID))
		}
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	// The old private key is of no use any more.
	if prev.KeySource == "generated" && prev.KeyID != keyID {
		_ = os.Remove(s.poolKeyPath(prev.KeyID))
	}
	s.poolAudit("pool_key_rotated", decider, p)
	writeJSON(w, http.StatusOK, map[string]any{"pool": s.poolViewLocked(p, decider)})
}

// handleExportPoolKey: POST /api/pools/{name}/export (passkey, once per
// export). The answer is the key file as a download, the only place the
// private key leaves the server. The audit event names the person and the key
// id, never the key.
func (s *Server) handleExportPoolKey(w http.ResponseWriter, r *http.Request) {
	p, _, decider, _, ok := s.poolChange(w, r, "export", true)
	if !ok {
		return
	}
	if p.Revoked {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "pool_revoked")
		return
	}
	// The key file is read outside s.mu; the key id is checked again before
	// the export is recorded, so a rotation in between is not exported.
	name, id, keyID, url := p.Name, p.ID, p.KeyID, s.cfg.PublicURL
	s.mu.Unlock()
	priv, err := s.readPoolKey(keyID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	s.mu.Lock()
	cur := s.findPoolLocked(name)
	if cur == nil || cur.KeyID != keyID || cur.Revoked {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "pool_changed")
		return
	}
	file := poolproto.KeyFile{Format: poolproto.KeyFileFormat, Pool: name, PoolID: id, KeyID: keyID,
		URL: url, PrivateKey: poolproto.EncodeKey(priv.Seed())}
	body, _ := json.MarshalIndent(file, "", "  ")
	byOwner := s.enrollmentOwnerLocked(decider)
	_ = s.audit.Append(AuditEvent{Event: "pool_key_exported", Pool: cur.Name, ID: cur.ID, Person: strPtr(decider),
		FleetKey: cur.KeyID, ExportedByOwner: &byOwner, Labels: labelsPtr(cur.Labels)})
	s.mu.Unlock()
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Content-Disposition", `attachment; filename="`+name+`.aja-fleet-key.json"`)
	h.Set("Cache-Control", "no-store")
	_, _ = w.Write(append(body, '\n'))
}

// handleRevokePool: POST /api/pools/{name}/revoke (passkey). No new joins,
// for good; the agents stay until they are removed.
func (s *Server) handleRevokePool(w http.ResponseWriter, r *http.Request) {
	p, _, decider, _, ok := s.poolChange(w, r, "revoke", true)
	if !ok {
		return
	}
	defer s.mu.Unlock()
	if p.Revoked {
		writeError(w, http.StatusConflict, "pool_revoked")
		return
	}
	prev := *p
	p.Revoked, p.RevokedAt, p.RevokedBy = true, s.Now().Unix(), decider
	p.Rev++
	if err := s.writeState(); err != nil {
		*p = prev
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	// The private key is not needed again.
	if p.KeySource == "generated" {
		_ = os.Remove(s.poolKeyPath(p.KeyID))
	}
	s.poolAudit("pool_revoked", decider, p)
	writeJSON(w, http.StatusOK, map[string]any{"pool": s.poolViewLocked(p, decider)})
}

// handleDeletePool: POST /api/pools/{name}/delete (passkey). Deletes a revoked
// pool that has no agents. The pool leaves the state and the list, its key file
// goes, and a tombstone keeps the name reserved for ever.
func (s *Server) handleDeletePool(w http.ResponseWriter, r *http.Request) {
	p, _, decider, _, ok := s.poolChange(w, r, "delete", true)
	if !ok {
		return
	}
	defer s.mu.Unlock()
	prevPools, prevDeleted := s.pools, s.deletedPools
	kept := make([]*statePool, 0, len(s.pools))
	for _, q := range s.pools {
		if q != p {
			kept = append(kept, q)
		}
	}
	s.pools = kept
	s.deletedPools = append(append([]*stateDeletedPool(nil), s.deletedPools...), &stateDeletedPool{
		Name: p.Name, ID: p.ID, CreatedBy: p.CreatedBy, CreatedAt: p.CreatedAt,
		RevokedBy: p.RevokedBy, RevokedAt: p.RevokedAt, DeletedBy: decider, DeletedAt: s.Now().Unix(),
	})
	if err := s.writeState(); err != nil {
		s.pools, s.deletedPools = prevPools, prevDeleted
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	// A revoked pool's key file is already gone; remove it again in case a
	// failed revoke cleanup left it.
	if p.KeySource == "generated" {
		_ = os.Remove(s.poolKeyPath(p.KeyID))
	}
	s.poolAudit("pool_deleted", decider, p)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": p.Name})
}

// handleRemovePoolAgents: POST /api/pools/{name}/remove-agents (passkey).
// Removes every agent of the pool, each with the reason pool_revoked.
func (s *Server) handleRemovePoolAgents(w http.ResponseWriter, r *http.Request) {
	p, _, decider, _, ok := s.poolChange(w, r, "remove_agents", true)
	if !ok {
		return
	}
	n, failed := s.removePoolAgentsLocked(p.Name, decider, poolReasonRevoked, nil)
	ev := AuditEvent{Event: "pool_agents_removed", Pool: p.Name, ID: p.ID, Person: strPtr(decider), FleetKey: p.KeyID, Count: &n}
	if failed > 0 {
		ev.Error = strPtr("remove_failed")
	}
	_ = s.audit.Append(ev)
	s.mu.Unlock()
	s.flushRevokeCleanup()
	if failed > 0 {
		// Some agents are still in the pool: say so, with a status that is not 200.
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error": "remove_failed", "removed": n, "failed": failed,
			"message": "Removed " + strconv.Itoa(n) + " agents, but " + strconv.Itoa(failed) + " could not be removed. Try again.",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"removed": n, "failed": 0})
}

// removePoolAgentsLocked removes the pool's agents (those chosen by pick, or
// all when nil), each tombstoned with the reason and audited agent_removed.
// Caller holds s.mu.
func (s *Server) removePoolAgentsLocked(pool, person, reason string, pick func(*enrolledAgent) bool) (n, failed int) {
	for _, ea := range s.poolAgentsLocked(pool) {
		if pick != nil && !pick(ea) {
			continue
		}
		inst := enrolledInst(ea)
		name := ea.Name
		if err := s.removeEnrolledAgentLocked(name, person, reason); err != nil {
			s.logger().Error("pool agent removal not stored", "agent", name, "pool", pool, "err", err)
			failed++
			continue
		}
		_ = s.audit.Append(AuditEvent{Event: "agent_removed", Agent: name, AgentInst: inst, Pool: pool,
			Person: strPtr(person), Reason: strPtr(reason)})
		n++
	}
	return n, failed
}

// sweepPoolAgents removes the pool agents whose lifetime is over (reason
// pool_lifetime). It runs with the other sweeps.
func (s *Server) sweepPoolAgents() {
	now := s.Now().Unix()
	s.mu.Lock()
	removed := 0
	for _, p := range s.pools {
		n, _ := s.removePoolAgentsLocked(p.Name, inactivePerson, poolReasonLifetime,
			func(ea *enrolledAgent) bool { return ea.ExpiresAt > 0 && now >= ea.ExpiresAt })
		removed += n
	}
	s.mu.Unlock()
	if removed > 0 {
		s.flushRevokeCleanup()
	}
}

// ---------------------------------------------------------------------------
// Joining (public)

// handlePoolChallenge: GET /api/pools/challenge?pool=NAME. A single-use nonce
// for one join. It answers for any well-formed pool name, so it tells nothing
// about which pools exist.
func (s *Server) handlePoolChallenge(w http.ResponseWriter, r *http.Request) {
	if !s.poolRT.allowIP(s.clientIP(r), s.Now()) {
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	pool := r.URL.Query().Get("pool")
	if !poolNameRe.MatchString(pool) {
		writeError(w, http.StatusBadRequest, "bad_pool")
		return
	}
	nonce, err := s.poolRT.issue(pool, s.clientIP(r), s.Now())
	if errors.Is(err, errPoolNonceFull) {
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"nonce": nonce, "expires_in": int(poolChallengeTTL / time.Second)})
}

// poolJoinBody is the body of POST /api/pools/join.
type poolJoinBody struct {
	Pool        string   `json:"pool"`
	Nonce       string   `json:"nonce"`
	FleetKeyID  string   `json:"fleet_key_id"`
	AgentKey    string   `json:"agent_key"`
	TokenSHA256 string   `json:"token_sha256"`
	Description string   `json:"description"`
	Labels      []string `json:"labels"`
	URL         string   `json:"url"`
	FleetSig    string   `json:"fleet_sig"`
	AgentSig    string   `json:"agent_sig"`
}

// handlePoolJoin: POST /api/pools/join (public: no session, no token). The
// order matters: the per-IP limit, the shape of the body, then the nonce is
// spent, then both signatures are verified (a refusal up to here is the same
// 403 for an unknown pool and a wrong key), and only then the state of the
// pool, which a caller with the key may learn.
func (s *Server) handlePoolJoin(w http.ResponseWriter, r *http.Request) {
	call := s.callerOf(r)
	if !s.poolRT.allowIP(call.IP, s.Now()) {
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	var jb poolJoinBody
	if err := json.Unmarshal(body, &jb); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	if !poolNameRe.MatchString(jb.Pool) {
		writeError(w, http.StatusBadRequest, "bad_pool")
		return
	}
	// The nonce is spent before anything else is checked.
	if !s.poolRT.spend(jb.Nonce, jb.Pool, s.Now()) {
		writeError(w, http.StatusForbidden, "bad_nonce")
		return
	}
	agentPub, err := poolproto.DecodePublic(jb.AgentKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_agent_key")
		return
	}
	if !validTokenSHA256(jb.TokenSHA256) {
		writeError(w, http.StatusBadRequest, "bad_token_sha256")
		return
	}
	if !grant.ValidPrintable(jb.Description, 200) {
		writeError(w, http.StatusBadRequest, "bad_description")
		return
	}
	labels, lerr := joinLabels(jb.Labels)
	if lerr != nil {
		writeError(w, http.StatusBadRequest, "bad_labels")
		return
	}
	doc := poolproto.JoinDoc{URL: jb.URL, Pool: jb.Pool, FleetKeyID: jb.FleetKeyID, Nonce: jb.Nonce,
		AgentKey: jb.AgentKey, TokenSHA256: jb.TokenSHA256, Description: jb.Description, Labels: labels}.Bytes()

	// The signatures are verified outside s.mu, against a copy of the pool's
	// current key; the key id is checked again under the lock before anything
	// changes, so a rotation in between refuses the join.
	s.mu.Lock()
	var pubB64, keyID string
	if p0 := s.findPoolLocked(jb.Pool); p0 != nil {
		pubB64, keyID = p0.PublicKey, p0.KeyID
	}
	s.mu.Unlock()
	fleetPub, perr := poolproto.DecodePublic(pubB64)
	if keyID == "" || perr != nil || subtle.ConstantTimeCompare([]byte(jb.FleetKeyID), []byte(keyID)) != 1 ||
		!poolproto.Verify(fleetPub, poolproto.RoleFleet, doc, jb.FleetSig) ||
		!poolproto.Verify(agentPub, poolproto.RoleAgent, doc, jb.AgentSig) {
		writeError(w, http.StatusForbidden, "bad_signature")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.findPoolLocked(jb.Pool)
	if p == nil || p.KeyID != keyID {
		writeError(w, http.StatusForbidden, "bad_signature")
		return
	}
	// From here the caller holds the pool's key.
	if strings.TrimSuffix(jb.URL, "/") != strings.TrimSuffix(s.cfg.PublicURL, "/") {
		writeError(w, http.StatusForbidden, "wrong_server")
		return
	}
	if s.refusePausedLocked(w) {
		return
	}
	now := s.Now()
	if p.Revoked {
		writeError(w, http.StatusForbidden, "pool_revoked")
		return
	}
	if p.ExpiresAt != 0 && now.Unix() >= p.ExpiresAt {
		writeError(w, http.StatusForbidden, "pool_expired")
		return
	}
	for _, l := range labels {
		if !slices.Contains(p.Labels, l) && !slices.Contains(p.AllowedLabels, l) {
			writeError(w, http.StatusForbidden, "label_not_allowed")
			return
		}
	}
	final := config.NormalizeLabels(append(append([]string{}, p.Labels...), labels...))
	if len(s.poolAgentsLocked(p.Name)) >= p.MaxAgents {
		writeError(w, http.StatusConflict, "pool_full")
		return
	}
	cut := now.Unix() - 3600
	recent := make([]int64, 0, len(p.RecentJoin)+1)
	for _, t := range p.RecentJoin {
		if t > cut {
			recent = append(recent, t)
		}
	}
	if len(recent) >= p.JoinsPerHour {
		writeError(w, http.StatusTooManyRequests, "pool_rate_limited")
		return
	}
	if s.tokenHashInUseLocked(jb.TokenSHA256) || s.pendingTokenHashLocked(jb.TokenSHA256) {
		writeError(w, http.StatusConflict, "token_taken")
		return
	}
	inst := poolproto.AgentInst(agentPub)
	if s.instUsedLocked(inst) {
		writeError(w, http.StatusConflict, "key_taken")
		return
	}
	name := ""
	for i := 0; i < 20 && name == ""; i++ {
		suf, err := randomPoolSuffix()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal")
			return
		}
		if c := p.Name + "-" + suf; !s.nameInUseForPoolLocked(c) {
			name = c
		}
	}
	if name == "" {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	var raw [10]byte
	_, _ = rand.Read(raw[:])
	var expires int64
	if p.LifetimeHours > 0 {
		expires = now.Unix() + int64(p.LifetimeHours)*3600
	}
	prevRecent := p.RecentJoin
	p.RecentJoin = append(recent, now.Unix())
	s.enrolledAgents[name] = &enrolledAgent{
		Name: name, Description: jb.Description, TokenSHA256: jb.TokenSHA256,
		ApprovedBy: "pool:" + p.Name, ApprovedAt: now.Unix(),
		EnrollmentID: "pool_" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:])),
		Labels:       final, LabelsSource: "pool:" + p.Name,
		Pool: p.Name, PoolID: p.ID, FleetKeyID: p.KeyID, AgentKey: jb.AgentKey, Inst: inst, ExpiresAt: expires,
	}
	if err := s.writeState(); err != nil {
		delete(s.enrolledAgents, name)
		p.RecentJoin = prevRecent
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	s.poolRT.setInst(inst, p.Name)
	_ = s.audit.Append(AuditEvent{
		Event: "agent_enrolled", ID: s.enrolledAgents[name].EnrollmentID, Agent: name, AgentInst: inst,
		Via: "pool", Pool: p.Name, FleetKey: p.KeyID, Labels: labelsPtr(final),
		IP: call.ipPtr(), Peer: call.peerPtr(), Client: call.Client,
	})
	go s.notifyPoolJoin(p.Name, name)
	writeJSON(w, http.StatusOK, map[string]any{
		"name": name, "agent_inst": inst, "pool": p.Name, "labels": labelsOrEmpty(final), "expires_at": expires,
	})
}

// notifyPoolJoin tells the owners that an agent joined a pool. At most one
// notice a minute per pool: joins in between are counted into the next one.
func (s *Server) notifyPoolJoin(pool, name string) {
	rt := s.poolRT
	now := s.Now()
	rt.mu.Lock()
	if last, ok := rt.lastMsg[pool]; ok && now.Sub(last) < poolNotifyEvery {
		rt.pending[pool]++
		rt.mu.Unlock()
		return
	}
	more := rt.pending[pool]
	rt.pending[pool] = 0
	rt.lastMsg[pool] = now
	rt.mu.Unlock()
	s.mu.Lock()
	targets := s.ntfyRecipients("pool_joined", s.ownerPersonsLocked())
	s.mu.Unlock()
	if len(targets) == 0 {
		return
	}
	body := fmt.Sprintf("%s joined the pool %s", name, pool)
	if more > 0 {
		body += fmt.Sprintf(" (and %d more since the last notice)", more)
	}
	s.ntfyPost(targets, "aja: agent joined a pool", s.cfg.PublicURL+"/agents/pools/"+pool, "default", body)
}

// ---------------------------------------------------------------------------
// The page

// handlePoolPage: GET /agents/pools/{pool}. Signed out: the sign-in page.
func (s *Server) handlePoolPage(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("pool")
	sessionName := s.sessionName(r)
	if sessionName == "" {
		http.Redirect(w, r, "/signin?next="+url.QueryEscape("/agents/pools/"+url.PathEscape(name)), http.StatusFound)
		return
	}
	s.renderPage(w, &pageData{
		Title: "Pool", RPID: s.cfg.RPID, CredentialIDs: s.credIDs(), SignedIn: true, Name: sessionName, Page: "pool",
		MetaKey: "pool", MetaValue: name, Meta2Key: "person", Meta2Value: s.sessionPerson(r),
		PendingCount: s.pendingCount(), PageScript: "pools.js",
	}, s.sessionPerson(r))
}

// loadPools rebuilds the pools from the state file.
func loadPools(stored []*statePool) []*statePool {
	out := make([]*statePool, 0, len(stored))
	for _, p := range stored {
		if p != nil && p.Name != "" {
			out = append(out, p)
		}
	}
	return out
}

// loadDeletedPools rebuilds the tombstones of deleted pools from the state file.
func loadDeletedPools(stored []*stateDeletedPool) []*stateDeletedPool {
	out := make([]*stateDeletedPool, 0, len(stored))
	for _, t := range stored {
		if t != nil && t.Name != "" {
			out = append(out, t)
		}
	}
	return out
}

// handlePoolLabelRules: GET /api/pools/label-rules?labels=a,b (admin and
// above). The rules that cover agents with any of the labels: a pool that
// gives such a label puts every agent that joins under them, an allow rule
// without anybody's approval. The create form shows them before it asks for
// the passkey.
func (s *Server) handlePoolLabelRules(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	labels, err := parseLabelsParam(r.URL.Query().Get("labels"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_labels")
		return
	}
	s.mu.Lock()
	if !s.poolAdminLocked(w, r, person) {
		return
	}
	rules := s.rulesCoveringPoolLocked(labels)
	// Whether this person may make a pool with these labels, so the form says
	// no before it asks for a passkey or shows the warning about allow rules.
	reason := s.poolOwnerGateLocked(labels, nil, person)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules, "can_create": reason == "", "refusal": reason})
}
