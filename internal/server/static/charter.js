(function () {
  "use strict";
  // Charter page (/charters/{id}): show the charter and approve or deny it
  // with a passkey. The document bytes are fetched (GET
  // /api/charters/{id}/document), the digest is computed locally in the
  // browser, and Approve/Deny sign the charter challenge
  // SHA-256("aja-poc charter v1" || 0x00 || digest) — a value from the server
  // is never used as a challenge.

  const id = meta("id");
  const rpId = meta("rp_id");
  const allowIds = JSON.parse(meta("credential_ids") || "[]");

  let digest = null; // Uint8Array, computed locally from the document bytes
  let charter = null; // the decoded charter document
  let decided = false;
  let digestExpanded = false;
  let ruleSentences = []; // this charter's rules with their plain-English
  let isApprover = false; // true when the signed-in person is in a policy approver team

  // workerLabel renders one worker name as "name (supervisor/name)".
  function workerLabel(name, supervisor) {
    const span = document.createElement("span");
    span.textContent = name;
    const mono = document.createElement("span");
    mono.className = "mono muted small";
    mono.textContent = " (" + supervisor + "/" + name + ")";
    span.appendChild(mono);
    return span;
  }

  // ruleSentenceFor returns the plain-English summary line of the rule with
  // the given name from this charter's rule sentences (GET
  // /api/charters/{id}/rules; each line is the policy summary sentence of the
  // rule, looked up by name). Returns "" when the line is not found.
  function ruleSentenceFor(name, rules) {
    for (let i = 0; i < (rules || []).length; i++) {
      if (rules[i].name === name && rules[i].sentence) {
        return rules[i].sentence;
      }
    }
    return "";
  }

  // renderHeadline fills the one-sentence headline and the state chip.
  function renderHeadline() {
    if (!charter) {
      return;
    }
    const span = document.createElement("span");
    const strong = document.createElement("strong");
    strong.textContent = charter.supervisor;
    const hours = Math.round((charter.expires_at - charter.created_at) / 3600);
    // The headline wording follows the state: "requests a team-lead
    // permission" only while pending; active/revoked/expired/denied read
    // "architect's team-lead permission".
    const verb =
      currentState() === "pending" ? " requests a team-lead permission" : "'s team-lead permission";
    span.appendChild(strong);
    span.appendChild(
      document.createTextNode(
        verb +
          ": up to " +
          (charter.max_workers || 0) +
          " " +
          plural(charter.max_workers || 0, "helper agent", "helper agents") +
          " for " +
          hours +
          " h",
      ),
    );
    aja.el("headline").textContent = "";
    aja.el("headline").appendChild(span);
  }

  // currentState returns the charter's server-side state (charterInfo.state:
  // pending, active, denied, revoked, expired or lapsed), else "pending"
  // until it is loaded. The page never works the state out from the clock.
  function currentState() {
    if (charterInfo && charterInfo.state) return charterInfo.state;
    return "pending";
  }

  // renderChip shows the current state chip.
  function renderChip(state) {
    const chip = aja.el("state-chip");
    chip.textContent = state;
    if (state === "pending") {
      chip.className = "chip chip-pending";
    } else if (state === "active") {
      chip.className = "chip chip-approved";
    } else {
      chip.className = "chip chip-" + chipForState(state);
    }
  }

  // renderScope fills the card rows from the fetched document bytes.
  function renderScope() {
    aja.el("charter-id").textContent = charter.id;
    aja.el("supervisor").textContent = charter.supervisor;

    const rules = aja.el("rules");
    while (rules.firstChild) {
      rules.removeChild(rules.firstChild);
    }
    const names = charter.rules || [];
    // The rules render full-width, one per line, the same way the Inbox's
    // charter cards do: the rule name as a chip, followed by its
    // plain-English sentence, so a long rule name wraps as a whole word
    // instead of one letter per line at phone width.
    const rulesList = document.createElement("ul");
    rulesList.className = "charter-rules";
    for (let i = 0; i < names.length; i++) {
      const row = document.createElement("li");
      row.className = "rule-line";
      const chip = document.createElement("span");
      chip.className = "chip";
      chip.textContent = names[i];
      row.appendChild(chip);
      const sentence = ruleSentenceFor(names[i], ruleSentences);
      if (sentence) {
        const span = document.createElement("span");
        span.className = "muted small";
        span.textContent = " \u2014 " + sentence;
        row.appendChild(span);
      }
      rulesList.appendChild(row);
    }
    rules.appendChild(rulesList);
    // Keep the .v cell from squeezing the full-width rules column.
    rules.classList.add("full");

    const workersEl = aja.el("workers");
    while (workersEl.firstChild) {
      workersEl.removeChild(workersEl.firstChild);
    }
    // The live workers come from the server-side charter summary (the signed
    // document has no workers field).
    const workers = liveWorkers;
    if (workers.length === 0) {
      workersEl.textContent = "none yet";
    } else {
      for (let w = 0; w < workers.length; w++) {
        workersEl.appendChild(workerLabel(workers[w], charter.supervisor));
        if (w < workers.length - 1) {
          workersEl.appendChild(document.createTextNode(" \u00b7 "));
        }
      }
    }

    const hours = Math.round((charter.expires_at - charter.created_at) / 3600);
    aja.el("hours").textContent =
      hours +
      " h" +
      (charter.max_workers
        ? " \u00b7 up to " +
          charter.max_workers +
          " " +
          plural(charter.max_workers, "helper agent", "helper agents")
        : "");
    aja.el("countdown-deadline").setAttribute("data-deadline", String(charter.expires_at));
    aja.el("countdown-deadline").textContent =
      "expires in " + fmtCountdown((charter.expires_at || 0) - Math.floor(Date.now() / 1000));

    // The #reason blockquote contains the "Supervisor's reason" label span;
    // keep the label and set only the text after it (as on the request page).
    const reasonEl = aja.el("reason");
    while (reasonEl.lastChild && reasonEl.lastChild !== reasonEl.firstChild) {
      reasonEl.removeChild(reasonEl.lastChild);
    }
    const label = reasonEl.querySelector(".reason-label");
    if (label) {
      label.insertAdjacentText("afterend", charter.reason || "");
    } else {
      reasonEl.appendChild(document.createTextNode(charter.reason || ""));
    }
  }

  // renderDigest shows the digest: collapsed, the first 8 bytes in 4 groups
  // of 4 hex chars; expanded, the full digest (as on the request page).
  function renderDigest(d) {
    const span = aja.el("digest");
    span.textContent = digestExpanded ? digestFullHex(d || digest) : digestShort(d || digest);
    span.setAttribute("aria-expanded", digestExpanded ? "true" : "false");
  }

  // renderCannotApprove hides the Approve/Deny buttons and explains why when
  // the viewer cannot (or no longer needs to) decide the charter.
  function renderCannotApprove() {
    const actions = aja.el("actions");
    const spacer = aja.el("actions-spacer");
    const cannot = aja.el("cannot-approve");
    if (decided) {
      actions.hidden = true;
      spacer.hidden = true;
      cannot.hidden = true;
      return;
    }
    if (currentState() !== "pending") {
      actions.hidden = true;
      spacer.hidden = true;
      cannot.hidden = true;
      return;
    }
    if (isApprover) {
      cannot.hidden = true;
      return;
    }
    cannot.textContent =
      "You are not a policy approver, so you cannot approve this team-lead permission. Someone on a policy approver team has to sign with their passkey.";
    cannot.hidden = false;
    actions.hidden = true;
    spacer.hidden = true;
  }

  function showResult(text, isError) {
    const result = aja.el("result");
    if (typeof text === "object") {
      // A DOM node (e.g. the reauth_required link): replace the contents.
      while (result.firstChild) {
        result.removeChild(result.firstChild);
      }
      result.appendChild(text);
      result.hidden = false;
      result.classList.remove("error");
      if (isError) {
        result.classList.add("error");
      }
      aja.el("actions").hidden = true;
      aja.el("actions-spacer").hidden = true;
      return;
    }
    result.textContent = text;
    result.hidden = false;
    result.classList.remove("error");
    if (isError) {
      result.classList.add("error");
    }
    aja.el("actions").hidden = true;
    aja.el("actions-spacer").hidden = true;
  }

  // unlockButtons re-enables the decision buttons after a failed ceremony.
  function unlockButtons() {
    const approveBtn = aja.el("approve");
    const denyBtn = aja.el("deny");
    if (approveBtn && approveBtn.textContent === "Waiting for passkey…") {
      approveBtn.textContent = "Approve";
    }
    if (approveBtn) {
      approveBtn.disabled = false;
    }
    if (denyBtn) {
      denyBtn.disabled = false;
    }
  }

  // decide signs the charter challenge with the passkey and posts the
  // assertion to /api/charters/{id} + path ("approve" or "deny"). The X-Aja
  // header marks the request as user-initiated (CSRF check), and the
  // assertion carries allowCredentials from the page's
  // aja-credential_ids meta tag (as on the request page).
  // assertChallenge returns the challenge to sign: approve signs the charter
  // challenge SHA-256("aja-poc charter v1" || 0x00 || digest) (app.js
  // charterChallenge); deny signs the deny challenge over the same digest
  // (app.js denyChallenge: a deny signature can never count as an
  // approval). A value from the server is never used as a challenge.
  function assertChallenge(decision) {
    const p = decision === "deny" ? denyChallenge(digest) : charterChallenge(digest);
    return p.then((buf) => {
      return new Uint8Array(buf);
    });
  }

  function decide(path, label) {
    const approveBtn = aja.el("approve");
    const denyBtn = aja.el("deny");
    if (approveBtn && !approveBtn.disabled) {
      approveBtn.textContent = "Waiting for passkey…";
      approveBtn.disabled = true;
    }
    if (denyBtn && !denyBtn.disabled) {
      denyBtn.disabled = true;
    }
    // A "cancelled" line from an earlier try goes away when the person tries
    // again.
    const staleResult = aja.el("result");
    if (staleResult && !staleResult.classList.contains("error")) {
      staleResult.hidden = true;
      staleResult.textContent = "";
    }
    const promise = assertChallenge(path === "/deny" ? "deny" : "approve")
      .then((challenge) => {
        return getPasskey(rpId, challenge, allowIds);
      })
      .then((cred) => {
        if (!cred) {
          // The browser gave no passkey (a cancelled prompt): the buttons
          // come back and the page says nothing was decided.
          showCancelled();
          unlockButtons();
          return null;
        }
        const response = cred.response;
        const body = {
          credential_id: b64url(new Uint8Array(cred.rawId)),
          client_data_json: b64url(new Uint8Array(response.clientDataJSON)),
          authenticator_data: b64url(new Uint8Array(response.authenticatorData)),
          signature: b64url(new Uint8Array(response.signature)),
        };
        return fetch("/api/charters/" + id + path, {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-Aja": "1" },
          body: JSON.stringify(body),
        }).then((res) => {
          return res.json().then((out) => {
            return { ok: res.ok, error: out.error || null };
          });
        });
      });
    promise
      .then((out) => {
        if (!out) {
          // No passkey was used: the buttons are unlocked already.
          return;
        }
        if (out.ok) {
          showResult(label + ".", false);
          decided = true;
          refresh();
        } else if (out.error === "reauth_required") {
          showResult(reauthLink(), true);
          unlockButtons();
        } else if (out.error === "not_pending") {
          showResult("Error: the team-lead permission is no longer pending.", true);
          unlockButtons();
        } else {
          showResult("Error: " + friendlyErrorText(out.error || "unknown"), true);
          toastError(out.error);
          unlockButtons();
        }
      })
      .catch((e) => {
        if (isCancelled(e)) {
          showCancelled();
          unlockButtons();
          return;
        }
        showResult(friendlyErrorText(String(e)), true);
        toastError(String(e));
        unlockButtons();
      });
  }

  // fetchCharterRules fetches GET /api/charters/{id}/rules once and keeps the
  // rules with their plain-English summary lines (the policy summary sentence
  // of each rule, looked up by name). Resolves to [] when not signed in.
  function fetchCharterRules() {
    return fetch("/api/charters/" + id + "/rules")
      .then((res) => {
        if (res.status === 401) {
          return [];
        }
        return res.json();
      })
      .then((out) => {
        ruleSentences = out || [];
        return ruleSentences;
      })
      .catch(() => {
        return [];
      });
  }

  // fetchViewer fetches /api/me once and reports whether the signed-in person
  // is in a policy approver team (the only people who may approve or deny a
  // charter). Resolves to false when signed out.
  function fetchViewer() {
    return fetch("/api/me")
      .then((res) => {
        if (res.status === 401) {
          return false;
        }
        return res.json();
      })
      .then((out) => {
        return !!(out && out.can_change_policy);
      })
      .catch(() => {
        return false;
      });
  }

  // fetchCharterInfo fetches the charter's server-side summary (GET
  // /api/charters/{id}, session) and keeps the live worker names. The signed
  // document has no workers field; the workers are stored server-side in the
  // charter record. Resolves to [] when signed out (the page then shows
  // "none yet").
  let liveWorkers = [];
  let charterInfo = null; // the server-side charter entry (GET /api/charters/{id})
  function fetchCharterInfo() {
    return fetch("/api/charters/" + id)
      .then((res) => {
        if (res.status === 401) {
          return null;
        }
        return res.json();
      })
      .then((out) => {
        // out is the server-side charter entry (state, workers, …).
        charterInfo = out || null;
        liveWorkers = out.workers || [];
        return liveWorkers;
      })
      .catch(() => {
        return [];
      });
  }

  // fetchCharter fetches the document bytes, computes the digest locally and
  // decodes the document. The document endpoint is unauthenticated (the bytes
  // are the signed record), so this works signed in or out.
  function fetchCharter() {
    return fetch("/api/charters/" + id + "/document")
      .then((res) => {
        if (res.status === 401) {
          window.location.href = "/signin?next=/charters/" + id;
          return null;
        }
        if (!res.ok) {
          throw new Error("could not fetch the charter");
        }
        return res.arrayBuffer();
      })
      .then((buf) => {
        return crypto.subtle.digest("SHA-256", buf).then((d) => {
          return { buf, digest: new Uint8Array(d) };
        });
      })
      .then((r) => {
        const doc = JSON.parse(new TextDecoder().decode(r.buf));
        // The signed document has no state field: the state shown on the page
        // comes only from the server-side charter entry (fetchCharterInfo).
        // Merging the entry over the document keeps document fields in
        // charter while the state shown is the entry's state.
        if (charterInfo) {
          for (const k in charterInfo) {
            if (Object.prototype.hasOwnProperty.call(charterInfo, k)) {
              doc[k] = charterInfo[k];
            }
          }
        }
        charter = doc;
        digest = r.digest;
        return charter;
      });
  }

  // refresh re-checks the document after a decision (the state may have
  // changed, e.g. someone else decided the charter first).
  function refresh() {
    Promise.all([fetchCharter(), fetchCharterInfo()])
      .then(() => {
        renderHeadline();
        // refresh() runs after fetchCharter, so the state shown is the
        // server-side entry's state.
        renderChip(currentState());
        renderScope();
        renderDigest();
        renderCannotApprove();
        tickCountdown();
      })
      .catch(aja.toastError);
  }

  function tickCountdown() {
    const row = aja.el("countdown-row");
    if (!row || row.hidden) {
      return;
    }
    const node = aja.el("countdown-deadline");
    if (!node) {
      return;
    }
    const deadline = parseInt(node.getAttribute("data-deadline"), 10);
    const remaining = deadline - Math.floor(Date.now() / 1000);
    node.textContent = "expires in " + fmtCountdown(remaining);
    if (remaining < 60 && remaining > 0) {
      node.classList.add("countdown-urgent");
    }
  }

  function init() {
    // The approve button is disabled for the first 800 ms after the page
    // renders (as on the request page: prevents an accidental tap from the
    // notification); a subtle progress fill shows during that time.
    const lockBtn = aja.el("approve");
    if (lockBtn) {
      lockBtn.disabled = true;
      lockBtn.title = "Tap again";
      lockBtn.classList.remove("unlocking");
      void lockBtn.offsetWidth; // force reflow so the transition restarts
      lockBtn.classList.add("unlocking");
      setTimeout(() => {
        if (lockBtn && lockBtn.disabled) {
          lockBtn.disabled = false;
          lockBtn.removeAttribute("title");
        }
      }, 800);
    }
    const approveBtn = aja.el("approve");
    const denyBtn = aja.el("deny");
    if (approveBtn) {
      approveBtn.addEventListener("click", () => {
        if (digest) {
          decide("/approve", "Approved");
        }
      });
    }
    if (denyBtn) {
      denyBtn.addEventListener("click", () => {
        if (digest) {
          decide("/deny", "Denied");
        }
      });
    }
    setInterval(tickCountdown, 1000);

    // Tap/Enter on the digest expands it to the full digest (as on the
    // request page).
    const digestEl = aja.el("digest");
    if (digestEl) {
      const toggle = function () {
        digestExpanded = !digestExpanded;
        renderDigest();
      };
      digestEl.addEventListener("click", toggle);
      digestEl.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          toggle();
        }
      });
    }

    Promise.all([fetchCharter(), fetchCharterRules(), fetchViewer(), fetchCharterInfo()])
      .then((results) => {
        // results[2]: whether the signed-in person is in a policy approver
        // team — the only people who may approve or deny a charter.
        // results[3]: the live worker names.
        isApprover = !!results[2];
        liveWorkers = results[3] || [];
        renderHeadline();
        renderChip(currentState());
        renderScope();
        renderDigest();
        renderCannotApprove();
        tickCountdown();
      })
      .catch((e) => {
        aja.el("state-chip").textContent = "error";
        aja.el("state-chip").className = "chip chip-expired";
        aja.el("actions").hidden = true;
        aja.el("actions-spacer").hidden = true;
        showResult("Could not load the team-lead permission: " + e, true);
      });
  }

  document.addEventListener("DOMContentLoaded", init);
})();
