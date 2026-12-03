(function () {
  "use strict";
  // Proposal page (/access/proposal/{id}): the diff of the proposed policy
  // against the current policy, rendered ONLY from the fetched proposal bytes
  // (GET /api/policy/proposals/{id}/grant) against the current policy text
  // (GET /api/policy). Approve/Deny use a passkey whose WebAuthn challenge is
  // the SHA-256 digest of the fetched proposal bytes, computed in the page —
  // a value from the server is never used as a challenge.

  const id = meta("id");
  const rpId = meta("rp_id");
  const allowIds = JSON.parse(meta("credential_ids") || "[]");

  let digest = null; // Uint8Array, computed locally from the proposal bytes
  let proposal = null; // the decoded proposal document
  let currentText = null; // the canonical text of the text in force (GET /api/policy?text=...)
  let currentVersion = null; // the version of the model in force
  let summary = null; // the /api/policy/proposals entry for this proposal
  let loadedName = "rules"; // the text whose text in force was fetched
  let decided = false;
  let terminal = false; // the proposal is no longer pending: nothing more to poll

  function renderDiff(ops, diffEl) {
    while (diffEl.firstChild) {
      diffEl.removeChild(diffEl.firstChild);
    }
    // Line numbers: a removed line carries its number in the current
    // policy, every other line its number in the proposed text.
    let oldNo = 0;
    let newNo = 0;
    let adds = 0;
    let dels = 0;
    for (let i = 0; i < ops.length; i++) {
      let no;
      if (ops[i].op === "-") {
        oldNo++;
        dels++;
        no = oldNo;
      } else {
        newNo++;
        if (ops[i].op === "+") {
          adds++;
        } else {
          oldNo++;
        }
        no = newNo;
      }
      const d = document.createElement("div");
      d.className = "diff-line " + (ops[i].op === "+" ? "add" : ops[i].op === "-" ? "del" : "same");
      const num = document.createElement("span");
      num.className = "diff-no";
      num.setAttribute("aria-hidden", "true");
      num.textContent = String(no);
      const marker = document.createElement("span");
      marker.className = "diff-marker";
      marker.textContent = ops[i].op === "+" ? "+" : ops[i].op === "-" ? "\u2212" : " ";
      const text = document.createElement("span");
      text.className = "mono";
      text.textContent = ops[i].text;
      d.appendChild(num);
      d.appendChild(marker);
      d.appendChild(text);
      diffEl.appendChild(d);
    }
    const stat = aja.el("proposal-diffstat");
    if (stat) {
      stat.textContent = "+" + adds + " \u2212" + dels;
    }
  }

  // computeDiff is a deterministic LCS line diff of base -> next.
  function computeDiff(base, next) {
    const la = base.split("\n");
    const lb = next.split("\n");
    const n = la.length;
    const m = lb.length;
    const dp = [];
    for (let i = 0; i <= n; i++) {
      dp[i] = [];
      for (let j = 0; j <= m; j++) {
        dp[i][j] = 0;
      }
    }
    for (let i2 = n - 1; i2 >= 0; i2--) {
      for (let j2 = m - 1; j2 >= 0; j2--) {
        if (la[i2] === lb[j2]) {
          dp[i2][j2] = dp[i2 + 1][j2 + 1] + 1;
        } else if (dp[i2 + 1][j2] >= dp[i2][j2 + 1]) {
          dp[i2][j2] = dp[i2 + 1][j2];
        } else {
          dp[i2][j2] = dp[i2][j2 + 1];
        }
      }
    }
    const out = [];
    let x = 0;
    let y = 0;
    while (x < n && y < m) {
      if (la[x] === lb[y]) {
        out.push({ op: "=", text: la[x] });
        x++;
        y++;
      } else if (dp[x + 1][y] >= dp[x][y + 1]) {
        out.push({ op: "-", text: la[x] });
        x++;
      } else {
        out.push({ op: "+", text: lb[y] });
        y++;
      }
    }
    while (x < n) {
      out.push({ op: "-", text: la[x] });
      x++;
    }
    while (y < m) {
      out.push({ op: "+", text: lb[y] });
      y++;
    }
    return out;
  }

  // showIfFilled hides the label and the value of a summary row that has no
  // value, so a proposal that is not pending shows no empty labels.
  function showIfFilled(valueId) {
    const dd = aja.el(valueId);
    if (!dd) {
      return;
    }
    const empty = !dd.textContent;
    dd.hidden = empty;
    const dt = dd.previousElementSibling;
    if (dt) {
      dt.hidden = empty;
    }
  }

  // The words for the three texts of the model.
  const TEXT_LABELS = { people: "People", targets: "Targets", rules: "Rules" };

  // textLabel is the name of the text the proposal changes, for a sentence.
  // The signed bytes name it (text_name); a document without a name is a Rules
  // proposal.
  function textLabel() {
    const name = (proposal && proposal.text_name) || (summary && summary.text_name) || "rules";
    return TEXT_LABELS[name] || name;
  }

  // voidMessage is the sentence for a proposal that was checked against an
  // older model than the one in force. The server says the same in its
  // answers (message); the page builds it from the signed document and the
  // version in force, so it needs no answer to show it.
  function voidMessage() {
    return (
      "This proposal was checked against model v" +
      proposal.base_version +
      ". The model is now v" +
      currentVersion +
      ". Propose the change again."
    );
  }

  function renderHeadline() {
    if (!proposal) {
      return;
    }
    const by = aja.el("proposal-by");
    by.textContent = proposal.proposed_by || "unknown";
    aja.el("proposal-summary-line").textContent = proposal.summary || "";
    showIfFilled("proposal-by");
    showIfFilled("proposal-summary-line");
    aja.el("proposal-id").textContent = proposal.id || "";
    const when = aja.el("proposal-when");
    if (when) {
      when.textContent = proposal.created_at ? fmtWhen(proposal.created_at) : "";
      if (proposal.created_at) {
        when.title = fmtWhenTitle(proposal.created_at);
      }
      showIfFilled("proposal-when");
    }
    aja
      .el("countdown-deadline")
      .setAttribute("data-deadline", String(proposal.approval_expires_at));
    aja.el("proposal-headline").textContent =
      (proposal.proposed_by || "Someone") +
      " proposes a change to the " +
      textLabel() +
      " text: " +
      (proposal.summary || "(no summary)");
    const what = aja.el("proposal-text-line");
    if (what) {
      what.textContent = textLabel() + " text, checked against model v" + proposal.base_version;
      showIfFilled("proposal-text-line");
    }
  }

  function renderProgress() {
    const line = aja.el("approvals-line");
    const who = aja.el("approvals-who");
    while (line.firstChild) {
      line.removeChild(line.firstChild);
    }
    while (who.firstChild) {
      who.removeChild(who.firstChild);
    }
    renderLabelNotes();
    renderWidenings();
    if (!summary) {
      return;
    }
    line.textContent = (summary.approvals || []).length + " of " + (summary.need || 1);
    // The pending reason, in plain words: owner_approval_required
    // means the change waits for an owner's signature; own_proposal means
    // the two-person rule keeps the proposer from approving it themselves.
    if (summary.reason === "owner_approval_required") {
      who.textContent = "Needs an owner's approval";
    } else if (summary.reason === "own_proposal") {
      who.textContent = "You proposed this, so someone else must approve it.";
    } else if ((summary.approvals || []).length > 0) {
      who.textContent = "Approved by " + summary.approvals.join(", ");
    }
  }

  // renderWidenings lists, in plain words, why an owner must sign: each way
  // in which the whole model after the change makes access easier.
  function renderWidenings() {
    const box = aja.el("proposal-widenings");
    const wrap = aja.el("proposal-owner");
    if (!box || !wrap) {
      return;
    }
    while (box.firstChild) {
      box.removeChild(box.firstChild);
    }
    const items = (summary && summary.widenings) || [];
    wrap.hidden = items.length === 0;
    for (let i = 0; i < items.length; i++) {
      const li = document.createElement("li");
      li.textContent = items[i];
      box.appendChild(li);
    }
  }

  // renderLabelNotes says what the patterns and the labels of the rules of the
  // proposal cover: "Rule "ci" covers 2 agents now (a, b); it will also cover
  // any agent that gets the label ci later." One line per rule, so an
  // approver sees what a rule that names a label or a host pattern reaches.
  function renderLabelNotes() {
    const box = aja.el("proposal-label-notes");
    if (!box) {
      return;
    }
    while (box.firstChild) {
      box.removeChild(box.firstChild);
    }
    const notes = (summary && summary.meaning) || [];
    box.hidden = notes.length === 0;
    for (let i = 0; i < notes.length; i++) {
      const li = document.createElement("li");
      li.textContent = notes[i];
      box.appendChild(li);
    }
  }

  // renderCannotApprove hides the Approve/Deny buttons and explains why when
  // the viewer cannot (or no longer needs to) approve.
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
    if (!summary) {
      return;
    }
    if (summary.can_approve && !summary.already_approved) {
      cannot.hidden = true;
      return;
    }
    let text;
    if (summary.already_approved) {
      text =
        "You already approved this proposal. It is waiting for the remaining approvers before it is applied.";
    } else {
      text =
        "You are not an approver of the " +
        textLabel() +
        " text, so you cannot approve this change. Someone on an approver team has to sign with their passkey.";
    }
    cannot.textContent = text;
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
    // The decision bar is replaced by the result panel.
    aja.el("actions").hidden = true;
    aja.el("actions-spacer").hidden = true;
  }

  let decisionInFlight = false; // a passkey ceremony is running

  // unlockButtons re-enables the decision buttons after a failed ceremony.
  function unlockButtons() {
    decisionInFlight = false;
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

  function decide(path, label) {
    const approveBtn = aja.el("approve");
    const denyBtn = aja.el("deny");
    // During the passkey ceremony both buttons are disabled (also against
    // the lock timer of init) and Approve shows "Waiting for passkey…" when
    // it started the ceremony. They are
    // re-enabled only on failure (via unlockButtons): double taps would cause
    // duplicate assertions (not_pending).
    decisionInFlight = true;
    if (approveBtn) {
      if (path === "/approve") {
        approveBtn.textContent = "Waiting for passkey…";
      }
      approveBtn.disabled = true;
    }
    if (denyBtn) {
      denyBtn.disabled = true;
    }
    // A deny signs the deny challenge over the same digest the
    // approve path signs (app.js denyChallenge), so a deny signature can
    // never count as an approval; approve signs the plain digest.
    let challengePromise;
    if (path === "/deny") {
      challengePromise = denyChallenge(digest).then((d) => {
        return new Uint8Array(d);
      });
    } else {
      challengePromise = Promise.resolve(digest);
    }
    challengePromise
      .then((challenge) => {
        return getPasskey(rpId, challenge, allowIds);
      })
      .then((cred) => {
        if (!cred) {
          // A NotAllowedError (prompt cancelled / no passkey found) gets its
          // own friendly text; anything else means no passkey was used.
          showCancelled();
          unlockButtons();
          return null;
        }
        return postAssertion("/api/policy/proposals/" + id + path, cred);
      })
      .then((out) => {
        if (!out) {
          // No passkey was used: the buttons are unlocked already.
          return;
        }
        if (out.ok) {
          showResult(label + ".", false);
          decided = true;
          refresh();
          // The state the server answered with: rendered on top of the
          // re-fetched list entry (the page must not stay PENDING
          // after an approval that applied the proposal).
          if (out.out && out.out.state === "applied") {
            renderChip("applied");
          }
        } else if (out.error === "reauth_required") {
          showResult(reauthLink(), true);
          unlockButtons();
        } else if (out.error === "not_pending") {
          showResult("The proposal is no longer pending.", true);
          unlockButtons();
        } else if (out.error === "stale") {
          // The proposal cannot be approved any more (the policy changed,
          // it expired or was denied): the buttons stay hidden and the chip
          // says what the server says became of it.
          showResult((out.out && out.out.message) || friendlyErrorText("stale"), true);
          toastError("stale");
          decided = true;
          terminal = true;
          stopPolling();
          renderChip("expired");
          renderEndState();
          aja.el("countdown-row").hidden = true;
        } else {
          showResult(friendlyErrorText(out.error || "unknown"), true);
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

  // fetchSummary fetches the /api/policy/proposals list once and keeps the
  // entry for this proposal (approvals, need, can_approve, already_approved).
  function fetchSummary() {
    return fetch("/api/policy/proposals")
      .then((res) => {
        if (res.status === 401) {
          return null;
        }
        return res.json();
      })
      .then((list) => {
        if (!list) {
          return null;
        }
        summary = null; // reset: the proposal may no longer be pending (applied)
        for (let i = 0; i < list.length; i++) {
          if (list[i].id === id) {
            summary = list[i];
          }
        }
        return null;
      })
      .catch(() => {
        return null;
      });
  }

  // renderProposal renders the diff (from the proposal bytes' text against the
  // current policy text), the headline and the approvals progress.
  function renderProposal() {
    renderHeadline();
    // The diff is rendered only from the fetched proposal bytes' text against
    // the canonical text of the policy in force — never from a server-supplied
    // diff. The proposal text is canonical, so the base must be too (the raw
    // file keeps comments and formatting the proposal does not have). A
    // pending proposal's base is the policy in force; if the policy moved
    // on, the page says so instead of diffing against the wrong text. A
    // proposal that is no longer pending has no bytes, so it has no diff.
    if (proposal && currentVersion !== null && proposal.base_version !== currentVersion) {
      showResult(voidMessage(), true);
    }
    if (proposal) {
      renderDiff(computeDiff(currentText || "", proposal.text || ""), aja.el("proposal-diff"));
    }
    renderProgress();
  }

  // renderAppliedProgress shows the approvals an applied proposal recorded
  // (never 0: the quorum applied it), fetched from the policy history, or
  // hides the counter when the history does not hold the proposal.
  function renderAppliedProgress() {
    const line = aja.el("approvals-line");
    const who = aja.el("approvals-who");
    while (line.firstChild) {
      line.removeChild(line.firstChild);
    }
    while (who.firstChild) {
      who.removeChild(who.firstChild);
    }
    if (!id) {
      return;
    }
    fetch("/api/policy/history?proposal=" + encodeURIComponent(id))
      .then((res) => {
        return res.ok ? res.json() : null;
      })
      .then((list) => {
        const entry = list && list[0];
        if (!entry) {
          return;
        }
        // The summary of an applied proposal is kept in the policy history
        // (the proposal itself is only in memory): it fills the row that
        // the missing proposal bytes left empty.
        const sum = aja.el("proposal-summary-line");
        if (sum && !sum.textContent && entry.summary) {
          sum.textContent = entry.summary;
          showIfFilled("proposal-summary-line");
          aja.el("proposal-headline").textContent = "Policy change: " + entry.summary;
        }
        const by = entry.applied_by || [];
        const n = Math.max(by.length, 1);
        line.textContent = n + " of " + n;
        if (by.length > 0) {
          who.textContent = "Approved by " + by.join(", ");
        }
      })
      .catch(() => {
        // The history is unreachable: the counter stays empty.
      });
  }

  // renderChip shows the chip of the proposal's state: pending (the
  // default), applied (after the last approval applied it), denied (who
  // denied it is shown under the chip), expired, superseded (another change
  // was applied first) or apply_failed.
  function renderChip(state, deniedBy) {
    const chip = aja.el("proposal-chip");
    if (!chip) {
      return;
    }
    if (state === "applied") {
      chip.textContent = "applied";
      chip.className = "chip chip-approved";
    } else if (state === "denied") {
      chip.textContent = "denied";
      chip.className = "chip chip-denied";
      const who = aja.el("approvals-who");
      if (who && deniedBy) {
        who.textContent = "Denied by " + deniedBy;
      }
    } else if (state === "expired") {
      chip.textContent = "expired";
      chip.className = "chip chip-expired";
    } else if (state === "superseded") {
      chip.textContent = "superseded";
      chip.className = "chip chip-expired";
    } else if (state === "apply_failed") {
      chip.textContent = "apply failed";
      chip.className = "chip chip-denied";
    } else {
      chip.textContent = "pending";
      chip.className = "chip chip-pending";
    }
  }

  // renderEndState asks the server how a proposal that is no longer pending
  // ended, and shows it: applied (with its approvals), denied (and by whom)
  // or expired. The page never guesses "applied": when the server does not
  // answer, the chip says "closed".
  function renderEndState() {
    let missing = false; // the server answered 404: it has no record of the proposal
    return fetch("/api/policy/proposals/" + encodeURIComponent(id))
      .then((res) => {
        if (res.status === 401) {
          // The session ended: sign in again, as the poll does.
          stopPolling();
          window.location.href = "/signin?next=" + signinNext();
          return null;
        }
        missing = res.status === 404;
        return res.ok ? res.json() : null;
      })
      .catch(() => {
        return null;
      })
      .then((st) => {
        const state = st && st.state;
        if (state === "applied") {
          renderChip("applied");
          renderAppliedProgress();
        } else if (
          state === "denied" ||
          state === "expired" ||
          state === "superseded" ||
          state === "apply_failed"
        ) {
          renderChip(state, st.denied_by);
          if (st.message) {
            const res = aja.el("result");
            if (res) {
              res.textContent = st.message;
              res.hidden = false;
              res.classList.add("error");
            }
          }
        } else {
          const chip = aja.el("proposal-chip");
          chip.textContent = "closed";
          chip.className = "chip chip-expired";
          // Open proposals are kept in memory only, so after a restart the
          // server has no record of this one: say so instead of showing
          // empty rows.
          if (!st && missing) {
            aja.el("proposal-headline").textContent =
              "This proposal is not available. Proposals that are open when the server restarts are not kept.";
          }
        }
        return st;
      });
  }

  // refresh re-fetches the proposal's state after a decision:
  // the page must show the new state, not stay on the one it loaded with.
  // An applied proposal (the list entry is gone) is rendered applied; a
  // still-pending one re-renders its approvals line and pending reason.
  function refresh() {
    fetchSummary().then(() => {
      if (decided) {
        aja.el("actions").hidden = true;
        aja.el("actions-spacer").hidden = true;
        aja.el("countdown-row").hidden = true;
        if (!summary) {
          // The proposal is no longer in the pending list: the decision
          // applied or denied it (a refusal would have shown its error
          // instead of setting decided).
          renderEndState();
        } else {
          // Still pending: show the approvals and the pending reason.
          renderChip("pending");
          renderProgress();
        }
        renderCannotApprove();
        return;
      }
      renderCannotApprove();
    });
  }

  // Polling (like request.js): while the proposal is pending the page asks
  // for its summary every 3 s, only while the tab is visible, so a change
  // made elsewhere (another approver, an expiry) shows without a reload. A
  // failed poll keeps the page as it is and makes the next polls wait longer
  // (skip 1, 3, 7, 15, then 19 ticks). The poll stops when the proposal is no
  // longer pending.
  let pollTimer = null;
  let polling = false; // a poll is in flight
  let pollBackoff = 0; // failed polls in a row
  let pollSkip = 0; // poll ticks still to skip

  function stopPolling() {
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  function pollOnce() {
    if (polling || terminal) {
      return;
    }
    polling = true;
    fetch("/api/policy/proposals")
      .then((res) => {
        if (res.status === 401) {
          stopPolling();
          return null;
        }
        if (!res.ok) {
          throw new Error("the server answered " + res.status);
        }
        return res.json();
      })
      .then((list) => {
        pollBackoff = 0;
        pollSkip = 0;
        if (!list) {
          return;
        }
        let found = null;
        for (let i = 0; i < list.length; i++) {
          if (list[i].id === id) {
            found = list[i];
          }
        }
        if (found) {
          summary = found;
          renderProgress();
          renderCannotApprove();
          return;
        }
        // No longer pending: applied, denied, expired or superseded.
        summary = null;
        decided = true;
        terminal = true;
        stopPolling();
        aja.el("countdown-row").hidden = true;
        renderCannotApprove();
        renderEndState();
      })
      .catch(() => {
        pollBackoff++;
        pollSkip = Math.min(Math.pow(2, pollBackoff) - 1, 19);
      })
      .then(() => {
        polling = false;
      });
  }

  function startPolling() {
    if (pollTimer !== null) {
      return;
    }
    pollTimer = setInterval(() => {
      if (terminal) {
        stopPolling();
        return;
      }
      if (pollSkip > 0) {
        pollSkip--;
        return;
      }
      if (document.visibilityState === "visible") {
        pollOnce();
      }
    }, 3000);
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
    node.textContent = fmtCountdown(remaining);
    if (remaining < 60 && remaining > 0) {
      node.classList.add("countdown-urgent");
    }
  }

  function init() {
    // The approve button is disabled for the first 800 ms after the page
    // renders (prevents an accidental tap from the
    // notification); a subtle progress fill shows during that time.
    const lockBtn = aja.el("approve");
    if (lockBtn) {
      lockBtn.disabled = true;
      // Restart the fill animation even if init runs again.
      lockBtn.classList.remove("unlocking");
      void lockBtn.offsetWidth; // force reflow so the transition restarts
      lockBtn.classList.add("unlocking");
      setTimeout(() => {
        if (lockBtn && lockBtn.disabled && !decisionInFlight) {
          lockBtn.disabled = false;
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

    // Load the stored proposal bytes and the text in force together, so the
    // diff is always the proposal text against the text it changes. The list
    // entry says which text that is; the signed bytes say it again, and only
    // the bytes are trusted for the headline and the diff.
    fetchSummary()
      .then(() => {
        const name = (summary && summary.text_name) || "rules";
        loadedName = name;
        return Promise.all([
          fetch("/api/policy?text=" + encodeURIComponent(name))
            .then((res) => {
              if (res.status === 401) {
                window.location.href = "/signin?next=/access/proposal/" + id;
                return null;
              }
              return res.json();
            })
            .then((data) => {
              currentText = data ? data.canonical || data.text || "" : "";
              currentVersion = data ? data.version : null;
              return currentText;
            }),
          // The stored bytes of a proposal that is no longer pending are gone
          // (the endpoint answers 404), so they are fetched only while it
          // waits for its approvals.
          Promise.resolve().then(() => {
            const pending = summary !== null;
            if (!pending) {
              return null;
            }
            return fetch("/api/policy/proposals/" + id + "/grant")
              .then((res) => {
                if (!res.ok) {
                  throw new Error("could not fetch the proposal");
                }
                return res.arrayBuffer();
              })
              .then((buf) => {
                return crypto.subtle.digest("SHA-256", buf).then((d) => {
                  return { buf, digest: new Uint8Array(d) };
                });
              })
              .then((r) => {
                proposal = JSON.parse(new TextDecoder().decode(r.buf));
                digest = r.digest;
                return proposal;
              });
          }),
        ]);
      })
      .then(() => {
        // The signed bytes name the text. If the list entry named another
        // one, the text in force is fetched again for the text the bytes name,
        // so the diff is always against the text the signed document changes.
        const signed = proposal && (proposal.text_name || "rules");
        if (!signed || signed === loadedName) {
          return null;
        }
        return fetch("/api/policy?text=" + encodeURIComponent(signed))
          .then((res) => {
            return res.json();
          })
          .then((data) => {
            currentText = data.canonical || data.text || "";
            currentVersion = data.version;
            return null;
          });
      })
      .then(() => {
        if (!proposal) {
          // The proposal is no longer pending: there are no bytes to sign,
          // so the page shows its state and no diff.
          decided = true;
          renderEndState();
          aja.el("proposal-id").textContent = id;
          aja.el("proposal-headline").textContent = "This proposal is no longer pending.";
          // The proposal bytes are gone: the rows with no value and the
          // empty diff are hidden, not shown as empty labels.
          showIfFilled("proposal-by");
          showIfFilled("proposal-when");
          showIfFilled("proposal-summary-line");
          const diffCard = document.querySelector(".prop-diff");
          if (diffCard) {
            diffCard.hidden = true;
          }
          aja.el("countdown-row").hidden = true;
          renderCannotApprove();
          return null;
        }
        // The summary was fetched with the proposal bytes above (and
        // renderProposal has drawn from it): it is not fetched again.
        renderProposal();
        renderCannotApprove();
        startPolling();
        return null;
      })
      .catch((e) => {
        aja.el("proposal-chip").textContent = "error";
        aja.el("proposal-chip").className = "chip chip-expired";
        aja.el("actions").hidden = true;
        aja.el("actions-spacer").hidden = true;
        showResult("Could not load the proposal: " + e, true);
      });
  }

  document.addEventListener("DOMContentLoaded", init);
})();
