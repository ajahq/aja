// vclock.mjs: preloaded (NODE_OPTIONS=--import) into every node process the Go
// tests start. It replaces setTimeout/clearTimeout with a virtual-time queue:
// timers fire in the same (due time, creation order) order as real ones, but
// as soon as the event loop is idle instead of after the real delay. The test
// harnesses use fixed `await new Promise(r => setTimeout(r, 30..400))` waits
// to let their fake fetches settle; those waits now cost no wall time while
// ordering between timers (and the promise work between them) is unchanged.
// Unref'd timers do not keep the process alive, as with real timers.
// Real crypto.subtle and fetch calls hold the clock until they settle.
// Date.now() is advanced by the virtual time so code that measures elapsed
// time across a wait still sees it pass.
const realImmediate = globalThis.setImmediate;
const realNow = Date.now.bind(Date);
let virtual = 0;
let seq = 0;
let armed = false;
const queue = [];

class VTimer {
  constructor(fn, ms, args) {
    this._fn = fn;
    this._args = args;
    this._due = virtual + ms;
    this._seq = ++seq;
    this._ref = true;
    this._live = true;
  }
  ref() { this._ref = true; schedule(); return this; }
  unref() { this._ref = false; return this; }
  hasRef() { return this._ref; }
  refresh() { return this; }
  close() { clearTimeout(this); return this; }
  [Symbol.toPrimitive]() { return this._seq; }
}

function schedule() {
  if (armed || !queue.some((t) => t._ref)) { return; }
  armed = true;
  realImmediate(pump);
}

// Real asynchronous work (crypto.subtle runs on the thread pool) finishes in a
// later loop turn than the promise chains around it. Count it so the clock
// does not advance while any is in flight.
let inflight = 0;
try {
  const subtle = globalThis.crypto && globalThis.crypto.subtle;
  if (subtle) {
    for (const name of ["digest", "sign", "verify", "encrypt", "decrypt", "importKey", "exportKey", "generateKey", "deriveBits", "deriveKey"]) {
      const orig = subtle[name];
      if (typeof orig !== "function") { continue; }
      Object.defineProperty(subtle, name, {
        configurable: true,
        writable: true,
        value: function (...args) {
          inflight++;
          const p = orig.apply(this, args);
          const done = () => { inflight--; };
          p.then(done, done);
          return p;
        },
      });
    }
  }
} catch (e) { /* no crypto: nothing to track */ }

// A real network fetch (some harnesses talk to a live test server) is real
// asynchronous work too, and counts the same way until the body is read.
if (typeof globalThis.fetch === "function") {
  const realFetch = globalThis.fetch;
  globalThis.fetch = function (...args) {
    inflight++;
    let p;
    try { p = realFetch.apply(this, args); } catch (e) { inflight--; throw e; }
    const done = () => { inflight--; };
    p.then(done, done);
    // The body is read in later turns: hold the clock for that too.
    return p.then((res) => {
      for (const m of ["json", "text", "arrayBuffer", "blob"]) {
        const orig = res[m];
        if (typeof orig !== "function") { continue; }
        res[m] = function (...a) {
          inflight++;
          const q = orig.apply(this, a);
          q.then(done2, done2);
          return q;
        };
      }
      return res;
    });
  };
}
function done2() { inflight--; }

function pump() {
  armed = false;
  if (!queue.some((t) => t._ref)) { return; }
  if (inflight > 0) { armed = true; realImmediate(pump); return; }
  queue.sort((a, b) => a._due - b._due || a._seq - b._seq);
  const t = queue.shift();
  t._live = false;
  if (t._due > virtual) { virtual = t._due; }
  try {
    t._fn(...t._args);
  } finally {
    schedule();
  }
}

globalThis.setTimeout = function (fn, ms, ...args) {
  if (typeof fn !== "function") { throw new TypeError("callback must be a function"); }
  ms = Number(ms);
  if (!(ms >= 1)) { ms = 1; }
  const t = new VTimer(fn, ms, args);
  queue.push(t);
  schedule();
  return t;
};
globalThis.clearTimeout = function (t) {
  if (!t || !t._live) { return; }
  t._live = false;
  const i = queue.indexOf(t);
  if (i >= 0) { queue.splice(i, 1); }
};
Date.now = () => realNow() + virtual;
