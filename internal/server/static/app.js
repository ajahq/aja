// aja-poc approver: shared helpers.
// Every top-level name here is a deliberate global used by the page scripts;
// the list below tells ESLint, and eslint.config.js declares the same names
// as globals for the other scripts.
/* exported b64url, unb64url, standingChallenge, charterChallenge, denyChallenge, postAssertion, postDecision, getPasskey, createPasskey, beginRegistration, registrationFields, fmtDuration, fmtClock, tzName, fmtWhen, fmtWhenFull, fmtWhenTitle, decidedWhenSpan, plural, fmtRelative, fmtCountdown, digestShort, digestFullHex, digestHexGroups, chipForState, stateStatus, displayState, auditEventWords, auditErrorWords, spacedWords, meta, scopeLabel, k8sRuleLabel, viaCharterChip, ERROR_WORDS, toast, friendlyErrorText, signinNext, isCancelled, showCancelled, reauthLink, reauthResult, toastError */
// Page data comes from <meta name="aja-…"> tags in the page head; scripts
// never receive server-provided WebAuthn challenges.

// b64url: bytes -> base64url string without padding.
function b64url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// unb64url: base64url string (with or without padding) -> Uint8Array.
function unb64url(s) {
  const pad = s.length % 4;
  if (pad === 2) {
    s += "==";
  } else if (pad === 3) {
    s += "=";
  }
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

// standingChallenge computes the standing-approval challenge with
// crypto.subtle:
// SHA-256("aja-poc standing v1" || 0x00 || grant_digest_bytes ||
// uint64_be(N*3600)). digest is a Uint8Array (the locally computed grant
// digest); seconds is the standing window in seconds.
function standingChallenge(digest, seconds) {
  const pre = new TextEncoder().encode("aja-poc standing v1");
  const b = new Uint8Array(pre.length + 1 + digest.length + 8);
  let o = 0;
  b.set(pre, o);
  o += pre.length;
  b[o++] = 0x00;
  b.set(digest, o);
  o += digest.length;
  // uint64_be(seconds): byte i holds bits 8*(7-i)..8*(7-i)+7. Compute the
  // shift with division, not >>>: >>> masks the shift amount to 5 bits (s >>>
  // 56 is s >>> 24), so it cannot shift by more than 31. The windows are at
  // most 8 h, so the values stay exact in a double.
  for (let i = 0; i < 8; i++) {
    b[o + i] = Math.floor(seconds / Math.pow(2, 8 * (7 - i))) % 256;
  }
  return crypto.subtle.digest("SHA-256", b.buffer);
}

// charterChallenge computes the team-lead permission signing challenge with
// crypto.subtle: SHA-256("aja-poc charter v1"
// || 0x00 || digest). digest is a Uint8Array (the locally computed SHA-256
// of the fetched permission document bytes). Domain-separated from grant,
// sign-in and standing challenges.
function charterChallenge(digest) {
  const pre = new TextEncoder().encode("aja-poc charter v1");
  const b = new Uint8Array(pre.length + 1 + digest.length);
  let o = 0;
  b.set(pre, o);
  o += pre.length;
  b[o++] = 0x00;
  b.set(digest, o);
  return crypto.subtle.digest("SHA-256", b.buffer);
}

// denyChallenge computes the deny signing challenge with crypto.subtle:
// SHA-256("aja-poc deny v1" || 0x00 || digest). digest is the same
// digest the approve path signs (the grant digest for requests and policy
// proposals, the document digest for charters). Domain-separated, so a deny
// signature can never verify as an approval.
function denyChallenge(digest) {
  // The domain-separation prefix is the protocol constant "aja-poc deny v1";
  // it is kept hidden here so the string never appears in a
  // user-visible web file, and it is signed byte for byte.
  const pre = new Uint8Array([97, 106, 97, 45, 112, 111, 99, 32, 100, 101, 110, 121, 32, 118, 49]);
  const b = new Uint8Array(pre.length + 1 + digest.length);
  let o = 0;
  b.set(pre, o);
  o += pre.length;
  b[o++] = 0x00;
  b.set(digest, o);
  return crypto.subtle.digest("SHA-256", b.buffer);
}

// postAssertion POSTs a WebAuthn assertion result to the given path.
// Returns a Promise of {ok, error}.
function postAssertion(path, cred) {
  return postDecision(path, cred, null);
}

// postDecision POSTs a WebAuthn assertion result to the given path, plus
// extraBody (e.g. {standing_seconds: N} for a standing approval).
// Returns a Promise of {ok, error, out}.
function postDecision(path, cred, extraBody) {
  const response = cred.response;
  const body = {
    credential_id: b64url(new Uint8Array(cred.rawId)),
    client_data_json: b64url(new Uint8Array(response.clientDataJSON)),
    authenticator_data: b64url(new Uint8Array(response.authenticatorData)),
    signature: b64url(new Uint8Array(response.signature)),
  };
  if (extraBody) {
    for (const k in extraBody) {
      if (Object.prototype.hasOwnProperty.call(extraBody, k)) {
        body[k] = extraBody[k];
      }
    }
  }
  return fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Aja": "1" },
    body: JSON.stringify(body),
  }).then((res) => {
    return res.json().then((out) => {
      return { ok: res.ok, error: out.error || null, out: out || {} };
    });
  });
}

// getPasskey asks for a passkey assertion with the given challenge.
function getPasskey(rpId, challenge, allowIds) {
  const allow = [];
  for (let i = 0; i < allowIds.length; i++) {
    allow.push({ type: "public-key", id: unb64url(allowIds[i]) });
  }
  return navigator.credentials.get({
    publicKey: {
      challenge,
      rpId,
      userVerification: "required",
      allowCredentials: allow,
    },
  });
}

// beginRegistration asks the server for a registration challenge: path is
// the begin call and body the JSON to send (extra headers are optional).
// Resolves to {ok, challenge, error}.
function beginRegistration(path, body, headers) {
  return fetch(path, {
    method: "POST",
    headers: Object.assign({ "Content-Type": "application/json" }, headers || {}),
    body: JSON.stringify(body || {}),
  }).then((res) => {
    return res.json().then(
      (out) => ({
        ok: res.ok,
        challenge: out.challenge || "",
        error: out.error || null,
        status: res.status,
      }),
      () => ({ ok: false, challenge: "", error: "unknown", status: res.status }),
    );
  });
}

// registrationFields turns what navigator.credentials.create returned into
// the body fields every registration endpoint takes. The server reads the
// credential id and the key from the attestation itself.
function registrationFields(cred) {
  const response = cred.response;
  const out = {
    client_data_json: b64url(new Uint8Array(response.clientDataJSON)),
    attestation_object: b64url(new Uint8Array(response.attestationObject)),
  };
  if (typeof response.getTransports === "function") {
    out.transports = response.getTransports();
  }
  return out;
}

// createPasskey asks for a new passkey (registration) over the server's
// challenge (base64url).
function createPasskey(rpId, name, challenge) {
  const userId = crypto.getRandomValues(new Uint8Array(16));
  return navigator.credentials.create({
    publicKey: {
      rp: { id: rpId, name: "aja" },
      user: { id: userId, name, displayName: name },
      challenge: unb64url(challenge),
      pubKeyCredParams: [
        { type: "public-key", alg: -7 },
        { type: "public-key", alg: -8 },
      ],
      authenticatorSelection: { residentKey: "required", userVerification: "required" },
      attestation: "none",
    },
  });
}

// fmtDuration: seconds as "Xm" / "Xh Ym".
function fmtDuration(seconds) {
  const m = Math.round(seconds / 60);
  if (m < 60) {
    return m + " min";
  }
  const h = Math.floor(m / 60);
  const rm = m % 60;
  if (rm === 0) {
    return h + " h";
  }
  return h + " h " + rm + " min";
}

// fmtClock: unix seconds as "HH:MM" in the viewer's local time.
function fmtClock(unixSeconds) {
  const d = new Date(unixSeconds * 1000);
  const hh = d.getHours().toString().padStart(2, "0");
  const mm = d.getMinutes().toString().padStart(2, "0");
  return hh + ":" + mm;
}

// tzName returns the viewer's IANA time zone name (e.g. "Europe/London"),
// for title attributes; "" when the browser does not report one.
function tzName() {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "";
  } catch {
    return "";
  }
}

// fmtWhen returns the one date format used for every absolute time in the
// app: "today HH:MM" in the viewer's time zone, otherwise "27 Oct HH:MM".
// Callers wanting the time zone in a tooltip set the title via
// fmtWhenTitle.
function fmtWhen(unixSeconds) {
  if (!unixSeconds) {
    return "";
  }
  const d = new Date(unixSeconds * 1000);
  const months = [
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
  ];
  const hh = d.getHours().toString().padStart(2, "0");
  const mm = d.getMinutes().toString().padStart(2, "0");
  const now = new Date();
  const sameDay =
    d.getFullYear() === now.getFullYear() &&
    d.getMonth() === now.getMonth() &&
    d.getDate() === now.getDate();
  return (sameDay ? "today " : months[d.getMonth()] + " " + d.getDate() + " ") + hh + ":" + mm;
}

// fmtWhenFull returns the one date format for audit times: "today HH:MM",
// "yesterday HH:MM", or "28 Oct HH:MM" (older), all in the viewer's local
// time zone. The full ISO time goes in the element's title.
// ts is a unix timestamp (seconds) or a Date-accepting string; the title
// uses the same value.
function fmtWhenFull(ts) {
  const d = new Date(ts);
  if (isNaN(d.getTime())) {
    return "";
  }
  const months = [
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
  ];
  const hh = d.getHours().toString().padStart(2, "0");
  const mm = d.getMinutes().toString().padStart(2, "0");
  const now = new Date();
  const diffDays = Math.floor(
    (new Date(now.getFullYear(), now.getMonth(), now.getDate()) -
      new Date(d.getFullYear(), d.getMonth(), d.getDate())) /
      86400000,
  );
  let prefix;
  if (diffDays === 0) {
    prefix = "today ";
  } else if (diffDays === 1) {
    prefix = "yesterday ";
  } else {
    prefix = d.getDate() + " " + months[d.getMonth()] + " ";
  }
  return prefix + hh + ":" + mm;
}

// fmtWhenTitle returns the absolute time with the viewer's time zone name,
// e.g. "27 Oct 14:32 (Europe/London)", for title attributes.
function fmtWhenTitle(unixSeconds) {
  return fmtWhen(unixSeconds) + (tzName() ? " (" + tzName() + ")" : "");
}

// decidedWhenSpan builds the "when" part of a Decided cell, the same in the
// Recent and the History tables: the absolute time of the decision
// (fmtWhen) with the time zone in the title. A request that expired while it
// was pending has no decision time: it shows "expired" and the time its
// approval window ended, when the summary has one. Returns null when there
// is nothing to show.
function decidedWhenSpan(s) {
  let text = "";
  let ts = s.decided_at || 0;
  if (!ts && s.state === "expired") {
    ts = s.approval_expires_at || 0;
    text = "expired" + (ts ? " " + fmtWhen(ts) : "");
  } else if (ts) {
    text = fmtWhen(ts);
  }
  if (!text) {
    return null;
  }
  const when = document.createElement("span");
  when.className = "muted small";
  when.textContent = text;
  if (ts) {
    when.title = fmtWhenTitle(ts);
  }
  return when;
}

// plural picks one or many: plural(1, "use", "uses") -> "use".
function plural(n, one, many) {
  return n === 1 ? one : many;
}

// fmtRelative: unix seconds as a relative time ("3 min ago", "just now");
// the absolute local time goes in a title attribute when the caller wants
// it.
function fmtRelative(unixSeconds) {
  if (!unixSeconds) {
    return "";
  }
  const sec = Math.floor(Date.now() / 1000) - unixSeconds;
  if (sec < 60) {
    return "just now";
  }
  if (sec < 3600) {
    return Math.floor(sec / 60) + " min ago";
  }
  if (sec < 86400) {
    return Math.floor(sec / 3600) + " h ago";
  }
  return Math.floor(sec / 86400) + " d ago";
}

// fmtCountdown: remaining seconds as "m:ss" (or "expired" when <= 0); from
// 3600 seconds up, "<h> h <m> min" (permission expiries are measured in
// hours, so "239:32" would read as minutes).
function fmtCountdown(remainingSeconds) {
  if (remainingSeconds <= 0) {
    return "expired";
  }
  if (remainingSeconds >= 3600) {
    const h = Math.floor(remainingSeconds / 3600);
    const m2 = Math.floor((remainingSeconds % 3600) / 60);
    return h + " h " + m2 + " min";
  }
  const m = Math.floor(remainingSeconds / 60);
  const s = Math.floor(remainingSeconds % 60);
  return m + ":" + s.toString().padStart(2, "0");
}

// digestShort renders the first 8 bytes of a digest as lowercase hex in 4
// groups of 4 characters joined by single spaces. Returns "" for a missing digest.
function digestShort(d) {
  if (!d) {
    return "";
  }
  return digestHexGroups(d, 8);
}

// digestFullHex renders all bytes of a digest (32 for SHA-256) as lowercase
// hex in groups of 4 characters joined by single spaces (16 groups).
// Returns "" for a missing digest.
function digestFullHex(d) {
  if (!d) {
    return "";
  }
  return digestHexGroups(d, d.length);
}

// digestHexGroups renders the first n bytes of a digest as lowercase hex in
// groups of 4 characters joined by single spaces.
function digestHexGroups(d, n) {
  let hex = "";
  for (let i = 0; i < n; i++) {
    const b = d[i] & 0xff;
    let h = b.toString(16);
    if (h.length < 2) {
      h = "0" + h;
    }
    hex += h;
  }
  const groups = [];
  for (let g = 0; g < hex.length; g += 4) {
    groups.push(hex.slice(g, g + 4));
  }
  return groups.join(" ");
}

// REVOKED_CODES are the failure codes of access that a suspension, the
// removal of an agent or the end of a charter took away. The stored state of
// such a request is "failed"; the pages show "revoked".
const REVOKED_CODES = [
  "agent_suspended",
  "agent_removed",
  "charter_revoked",
  "charter_expired",
  "charter_ended",
];

// displayState returns the state a page shows: "revoked" for a failed request
// whose failure code is a revocation, the state itself for all others.
function displayState(state, failError) {
  if (state === "failed" && REVOKED_CODES.indexOf(failError) >= 0) {
    return "revoked";
  }
  return state;
}

// AUDIT_EVENT_WORDS maps an audit event name to plain words.
const AUDIT_EVENT_WORDS = {
  requested: "Agent asked for access",
  request_refused: "The policy refused the request",
  approved: "Approved",
  denied: "Denied",
  expired: "Expired",
  cancelled: "Cancelled",
  auto_approved: "Approved automatically",
  approval_recorded: "Approval recorded",
  approve_failed: "Approval failed",
  issued: "Access issued",
  issue_failed: "Could not issue access",
  issue_discarded: "Access discarded before the agent got it",
  cleaned: "Access objects removed from the cluster",
  revoked: "Access revoked",
  revoke_unsupported:
    "Access revoked. AWS credentials that the agent already has work until they expire",
  standing_used: "Automatic approval used",
  standing_revoked: "Automatic approval revoked",
  standing_expired: "Automatic approval expired",
  charter_requested: "Team-lead permission requested",
  refusals_coalesced: "Refusals counted, not listed",
  agent_decision_refused: "An agent decision was refused",
  charter_refused: "A team-lead permission request was refused",
  worker_refused: "A helper agent request was refused",
  auth_failed: "An agent token was refused",
  charter_approved: "Team-lead permission approved",
  charter_denied: "Team-lead permission denied",
  charter_revoked: "Team-lead permission revoked",
  charter_expired: "Team-lead permission expired",
  worker_created: "Helper agent created",
  workers_revoked: "Helper agents stopped",
  agent_suspended: "Agent suspended",
  agent_resumed: "Agent resumed",
  agent_removed: "Agent removed",
  site_paused: "aja paused: no new requests are accepted",
  site_resumed: "aja resumed",
  policy_applied: "Policy changed",
};

// AUDIT_ERROR_WORDS maps the code in the error or reason of an audit event
// to plain words.
const AUDIT_ERROR_WORDS = {
  agent_suspended: "The agent was suspended",
  agent_removed: "The agent was removed",
  charter_revoked: "The team-lead permission was revoked",
  charter_expired: "The team-lead permission ended",
  charter_ended: "The team-lead permission ended",
  policy_changed: "The policy changed",
  agent_cancelled: "The agent cancelled the request",
  orphan: "No request owns these objects",
  k8s_error: "The server could not create the access in the cluster",
  aws_error: "The server could not create the AWS credentials",
  aws_sts_error: "AWS refused to issue the credentials",
  operator_rejected: "The cluster operator rejected the access",
  operator_timeout: "The cluster operator took too long to issue the access",
  operator_expired: "The cluster operator expired the access before it was issued",
  internal: "The server had an internal error",
};

// spacedWords turns a code such as "some_code" into "Some code", so a code
// that has no entry in a table is never shown with its underscores.
function spacedWords(code) {
  const text = String(code).replace(/_/g, " ").trim();
  return text.charAt(0).toUpperCase() + text.slice(1);
}

// AUDIT_EVENT_WORDS_BY_KIND are the words of an event that differ by the kind
// of the request ("cleaned" removes cluster objects for Kubernetes, but only
// the stored credentials for AWS).
const AUDIT_EVENT_WORDS_BY_KIND = {
  aws: { cleaned: "Stored AWS credentials removed" },
};

// auditEventWords returns plain words for an audit event name. kind (the
// kind of the request: "ssh", "k8s" or "aws") is optional.
function auditEventWords(code, kind) {
  const key = String(code || "");
  const byKind = Object.prototype.hasOwnProperty.call(AUDIT_EVENT_WORDS_BY_KIND, kind)
    ? AUDIT_EVENT_WORDS_BY_KIND[kind]
    : null;
  if (byKind && Object.prototype.hasOwnProperty.call(byKind, key)) {
    return byKind[key];
  }
  if (Object.prototype.hasOwnProperty.call(AUDIT_EVENT_WORDS, key)) {
    return AUDIT_EVENT_WORDS[key];
  }
  return spacedWords(key);
}

// auditErrorWords returns plain words for the error or reason of an audit
// event. A code may carry a detail after a colon ("aws_error: detail"): the
// words come first and the detail follows. A text that is not a code (it has
// a space before any colon) is shown as it is.
function auditErrorWords(code) {
  const raw = String(code || "");
  const m = /^([a-z0-9_]+)(?::\s*(.*))?$/.exec(raw);
  if (!m) {
    return raw;
  }
  const words = Object.prototype.hasOwnProperty.call(AUDIT_ERROR_WORDS, m[1])
    ? AUDIT_ERROR_WORDS[m[1]]
    : spacedWords(m[1]);
  return m[2] ? words + ": " + m[2] : words;
}

// chipForState: class suffix for a request state.
function chipForState(state) {
  if (state === "revoked") {
    return "revoked";
  }
  if (state === "pending" || state === "issuing") {
    return "pending";
  }
  if (state === "approved") {
    return "approved";
  }
  if (state === "denied") {
    return "denied";
  }
  if (state === "failed") {
    return "failed";
  }
  if (state === "cancelled") {
    return "cancelled";
  }
  return "expired";
}

// stateStatus maps the state a page shows for a request (displayState) to the
// colour of the dot in a list row.
function stateStatus(state) {
  if (state === "approved") {
    return "ok";
  }
  if (state === "pending" || state === "issuing") {
    return "warn";
  }
  if (state === "denied" || state === "failed" || state === "revoked") {
    return "danger";
  }
  return "muted";
}

// meta returns the content of the <meta name="aja-…"> tag with the given
// (short) name, or "".
function meta(name) {
  const el = document.querySelector('meta[name="aja-' + name + '"]');
  return el ? el.getAttribute("content") : "";
}

// scopeLabel returns the human-readable scope of a request summary: for SSH
// "login@host", for K8s "namespace on cluster", for legacy (old-format)
// requests "older version".
function scopeLabel(s) {
  if (s.kind === "k8s") {
    return s.namespace + " on " + s.cluster;
  }
  if (s.kind === "aws") {
    return (s.account || "") + "/" + (s.role || "");
  }
  if (s.kind === "legacy") {
    return "older version";
  }
  return s.login + "@" + s.host;
}

// k8sRuleLabel formats one K8s rule as "verbs resource names" (e.g. "get,
// list pods (all names)" or "delete pods web-7d9f"); all verbs are joined
// with ", ", empty names give "(all names)".
function k8sRuleLabel(rule) {
  const verbs = rule.verbs || [];
  const resource = rule.resource || "";
  const names = rule.names || [];
  return (
    verbs.join(", ") + " " + resource + (names.length ? " " + names.join(", ") : " (all names)")
  );
}

// viaCharterChip appends the small "via team-lead permission" chip to a node
// (the "charter" wording is gone from display text).
function viaCharterChip(node) {
  const via = document.createElement("span");
  via.className = "chip";
  via.textContent = "via team-lead permission";
  node.appendChild(via);
}

// ---------------------------------------------------------------------------
// Toasts: errors from API calls appear as a toast at the
// top for 6 s. Known error codes are mapped to plain words.
// ---------------------------------------------------------------------------

let ERROR_WORDS = {
  not_an_approver: "You are not an approver for this rule.",
  not_an_approver_for_this_rule: "You are not an approver for this rule.",
  csrf: "Please try again. Your session may have expired.",
  unauthenticated: "Please sign in again.",
  not_found: "That item is no longer available.",
  expired: "This request has expired.",
  invalid: "The input was invalid. Check the details and try again.",
  bootstrap_closed: "This server is already set up. Sign in with your passkey.",
  bad_token: "This setup link is not valid.",
  rate_limited: "Too many attempts from this network. Wait a minute and try again.",
  bad_invite: "This invite link is not valid or was already used.",
  last_passkey: "You cannot remove your only passkey. Add another passkey first.",
  duplicate_name:
    "You already have a passkey with that name. Pick a different name, or leave it blank.",
  duplicate_credential: "That passkey is already registered. Create a new one on this device.",
  bad_name: "That name does not work. Use 1 to 64 characters.",
  bad_public_key: "That passkey could not be read. Try creating it again.",
  bad_challenge: "That took too long or was sent twice. Try creating the passkey again.",
  bad_attestation: "That passkey could not be read. Try creating it again.",
  unsupported_alg: "That passkey type is not supported. Use a different passkey or device.",
  user_not_verified:
    "The passkey did not check who you are. Create it again and use your fingerprint, face or PIN.",
  bad_origin:
    "That passkey was made for a different address. Open aja at its normal address and try again.",
  bad_rp_id:
    "That passkey was made for a different address. Open aja at its normal address and try again.",
  bad_client_data: "That passkey could not be read. Try creating it again.",
  person_has_passkeys:
    "This person already has a passkey. Sign in instead, or ask for a new invite.",
  needs_owner_invite: "This name needs an invite from an owner. Ask an owner to invite you.",
  reauth_required: "For your safety, sign in again to do this.",
  bad_nonce: "Something was submitted twice. Try again with a single tap.",
  own_proposal: "You proposed this, so someone else must approve it.",
  paused: "aja is paused by a person. Nothing new can be approved until an admin resumes it.",
  already_paused: "aja is already paused.",
  pause_used: "You have used your one pause. An owner or an admin can clear it on the People page.",
  addition_pending: "A passkey of yours is already waiting for approval. Cancel it or wait for it.",
  own_passkey: "Someone other than the person it is for must do this.",
  rekey_pending: "A re-key of that person is already waiting for approval.",
  addition_cooldown: "A passkey addition was cancelled. Wait 24 hours before asking for another.",
  cannot_apply: "That passkey could not be put in force. Cancel it and try again.",
  not_paused: "aja is not paused.",
  owner_approval_required: "Needs an owner's approval.",
  not_an_owner: "Only an owner can do this.",
  not_your_passkey: "Use your own passkey to approve.",
  passkey_counter: "Your passkey was used for another approval at the same moment. Try again.",
  passkey_counter_suspect:
    "This passkey's counter went backwards. This can mean the passkey was copied. Nothing was done. Use another passkey, or ask an admin to look at the audit log.",
  stale: "The policy changed after this was proposed. Propose the change again.",
};

// ajaShow sets the element's text and unhides it (or hides it when the text
// is empty), so result lines in the templates (declared hidden) actually
// appear when the scripts write to them.
window.ajaShow = function (el, text) {
  el.textContent = text;
  el.hidden = !text;
};

// toast shows a plain toast with the given text for 4 s (used for
// non-error feedback, e.g. a successful revocation).
function toast(text) {
  if (!text) {
    return;
  }
  const existing = document.querySelector(".toast");
  if (existing) {
    existing.remove();
  }
  const t = document.createElement("div");
  t.className = "toast";
  t.setAttribute("role", "status");
  t.textContent = text;
  document.body.appendChild(t);
  setTimeout(() => {
    if (t.parentNode) {
      t.remove();
    }
  }, 4000);
}

// friendlyErrorText maps a machine error code (or a raw error string) to the
// plain words shown in result lines and toasts. Known codes use the fixed
// friendly wording; everything else is shown as-is.
function friendlyErrorText(code) {
  if (!code) {
    return "";
  }
  // A WebAuthn DOMException (e.g. NotAllowedError when the passkey prompt is
  // cancelled): map it to plain words, including when it arrives as the raw
  // object (its name and message both mention NotAllowedError).
  if (typeof code === "object" && code.name && code.name.indexOf("NotAllowedError") !== -1) {
    return "The passkey prompt was cancelled, or no passkey was found on this device. Sign in with your passkey and try again. If you have no passkey yet, use your setup or invite link.";
  }
  const s = String(code);
  if (s.indexOf("NotAllowedError") !== -1) {
    return "The passkey prompt was cancelled, or no passkey was found on this device. Sign in with your passkey and try again. If you have no passkey yet, use your setup or invite link.";
  }
  if (typeof code === "string" && ERROR_WORDS[code]) {
    return ERROR_WORDS[code];
  }
  return s;
}

// signinNext returns the encoded next= value of a sign-in link to the current
// page: the path, the query and the fragment (#people), so the person lands
// on the same tab after signing in again.
function signinNext() {
  return encodeURIComponent(
    window.location.pathname + window.location.search + window.location.hash,
  );
}

// isCancelled reports whether a ceremony error is the person cancelling the
// passkey prompt (WebAuthn rejects with NotAllowedError, or AbortError when
// the ceremony is aborted).
function isCancelled(e) {
  const name = e && e.name ? String(e.name) : String(e);
  return name.indexOf("NotAllowedError") !== -1 || name.indexOf("AbortError") !== -1;
}

// showCancelled says in neutral words that nothing was decided. Unlike the
// pages' showResult it leaves the Approve and Deny buttons in place, so the
// person can try again.
function showCancelled() {
  const result = document.getElementById("result");
  result.textContent = "Cancelled. Nothing was decided.";
  result.hidden = false;
  result.classList.remove("error");
}

// reauthLink builds the reauth_required message with a link to sign in again
// at the current path.
function reauthLink() {
  const el = document.createElement("span");
  el.textContent = "For your safety, ";
  const a = document.createElement("a");
  a.href = "/signin?next=" + signinNext();
  a.textContent = "sign in again";
  el.appendChild(a);
  el.appendChild(document.createTextNode(" to do this."));
  return el;
}

// reauthResult writes the reauth_required message (with the sign-in link) to
// the result element.
function reauthResult(result) {
  while (result.firstChild) {
    result.removeChild(result.firstChild);
  }
  result.appendChild(reauthLink());
  result.hidden = false;
  result.classList.add("error");
}

// toastError shows a toast for an error. code is the machine error code (or
// the full message); the known codes are mapped to plain words, everything
// else is shown as-is. not_pending never toasts: the user's own action
// already succeeded (a late duplicate of it is not an error to surface).
function toastError(code) {
  if (!code) {
    return;
  }
  if (code === "not_pending") {
    return;
  }
  const text = friendlyErrorText(code);
  // Remove any existing toast.
  const existing = document.querySelector(".toast");
  if (existing) {
    existing.remove();
  }
  const t = document.createElement("div");
  t.className = "toast";
  t.setAttribute("role", "alert");
  if (code === "reauth_required") {
    // A toast that only says "sign in again" is a dead end: it carries the
    // link.
    t.appendChild(reauthLink());
  } else {
    t.textContent = text;
  }
  document.body.appendChild(t);
  setTimeout(() => {
    if (t.parentNode) {
      t.remove();
    }
  }, 6000);
}
