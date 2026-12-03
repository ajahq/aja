(function () {
  "use strict";
  // Agent detail page (/agents/{name}). The data comes from
  // GET /api/agents/{name} (session); the actions are shown by the viewer's
  // role (the aja-role meta tag): Suspend for admins (in-page confirm step,
  // then POST .../suspend), Rename for admins of an enrolled agent (inline
  // edit, PUT .../display-name), Remove for admins too (it only takes the
  // access away, like Suspend) and Resume for owners only (it gives the
  // access back). Remove and Resume are signed with the passkey over the
  // document bytes from
  // GET /api/agents/decision-document?action=resume|remove&name=...
  // Members see no action buttons.
  //
  // A removed agent has the page too, read-only: its status says who removed
  // it, when and why, and there are no actions. ?inst= names the removed
  // instance (the Agents page links it), so an agent enrolled again under the
  // same name keeps its own page.
  //
  // No native dialogs: the in-page confirm steps and the passkey ceremony
  // replace confirm()/prompt().

  const name = meta("name");
  const inst = new URLSearchParams(window.location.search).get("inst") || "";
  const rpId = meta("rp_id");
  const allowIds = JSON.parse(meta("credential_ids") || "[]");

  let agent = null; // the GET /api/agents/{name} entry
  let me = null; // the GET /api/me entry (role, is_owner, is_admin)
  let busy = false; // one action at a time

  function role() {
    return meta("role") || "member";
  }

  // signinUrl is the sign-in page that comes back to this page.
  function signinUrl() {
    if (inst) {
      return (
        "/signin?next=" +
        encodeURIComponent(
          "/agents/" + encodeURIComponent(name) + "?inst=" + encodeURIComponent(inst),
        )
      );
    }
    return "/signin?next=/agents/" + encodeURIComponent(name);
  }

  // isRemoved: the agent is gone (a tombstone page): nothing can be done.
  function isRemoved() {
    return !!(agent && agent.status && agent.status.state === "removed");
  }

  // The server decides who may act on an agent: an admin, or the bootstrap
  // person while the policy has no roles block (can_manage_agents); Resume
  // takes an owner, or that bootstrap person (can_approve_agents).
  function isAdmin() {
    if (me && me.can_manage_agents !== undefined) {
      return !!me.can_manage_agents;
    }
    return me ? !!me.is_admin : role() === "owner" || role() === "admin";
  }

  function isOwner() {
    if (me && me.can_approve_agents !== undefined) {
      return !!me.can_approve_agents;
    }
    return me ? !!me.is_owner : role() === "owner";
  }

  function isEnrolled() {
    return !!(agent && agent.source === "enrolled");
  }

  // removeRenameRow removes the inline rename row (label, input, Save and
  // Cancel buttons) from the result area after the rename flow ends.
  function removeRenameRow() {
    const row = aja.el("agent-rename-row");
    if (row && row.parentNode) {
      row.parentNode.removeChild(row);
    }
  }

  // showResult writes the result line (a DOM node or a string).
  function showResult(text, isError) {
    const result = aja.el("agent-result");
    if (typeof text === "object" && text !== null) {
      while (result.firstChild) {
        result.removeChild(result.firstChild);
      }
      result.appendChild(text);
      result.hidden = false;
      result.classList.remove("error");
      if (isError) {
        result.classList.add("error");
      }
    } else {
      result.textContent = text;
      result.hidden = !text;
      result.classList.remove("error");
      if (isError) {
        result.classList.add("error");
      }
    }
  }

  // plainError maps every error code these endpoints return to plain
  // English; the server's message (when it sends one) wins.
  function plainError(code, message) {
    if (message) {
      return message;
    }
    switch (code) {
      case "not_found":
        return "That agent is no longer here.";
      case "not_suspended":
        return "That agent is not suspended, so there is nothing to resume or remove.";
      case "already_suspended":
        return "That agent is already suspended.";
      case "named_in_policy":
        return null; // rendered specially, with links
      case "config_agent":
        return "This agent is defined in the server config. Suspend it here, then delete it from the config.";
      case "not_an_admin":
        return "Only an admin or owner can remove agents.";
      case "not_an_owner":
        return "Only an owner can do this.";
      case "bad_labels":
        return "Those labels are not valid. Use up to 16 labels of 1 to 32 lowercase letters, digits or '-', starting with a letter.";
      case "no_change":
        return "Those are the labels it has already.";
      case "paused":
        return "aja is paused. Resume it first.";
      case "not_your_passkey":
        return "Use your own passkey for this.";
      case "passkey_counter":
        return "Your passkey was used for another approval at the same moment. Try again.";
      case "passkey_counter_suspect":
        return "This passkey's counter went backwards. This can mean the passkey was copied. Nothing was done. Use another passkey, or ask an admin to look at the audit log.";
      case "passkey":
        return "The passkey check did not pass. Try again.";
      case "display_name":
        return "The display name must be 1 to 64 characters, without control characters.";
      case "reason":
        return "The reason is optional. It can be at most 200 characters, without control characters.";
      case "csrf":
        return "Please try again. Your session may have expired.";
      case "unauthorized":
        return "Please sign in again.";
      case "internal":
        return "Something went wrong on the server. Try again.";
      default:
        return "Could not do that: " + friendlyErrorText(code || "unknown");
    }
  }

  // render fills the page from the detail entry.
  function render() {
    if (!agent) {
      return;
    }
    const title = aja.el("agent-title");
    title.textContent = agent.display_name || agent.name;
    // The incarnation tag tells two agents of one name apart.
    const tag = aja.instChip(agent.agent_inst);
    if (tag) {
      title.appendChild(tag);
    }
    const idEl = aja.el("agent-id");
    idEl.textContent = agent.name;
    idEl.hidden = (agent.display_name || agent.name) === agent.name;

    const status = agent.status || { state: "active" };
    const chip = aja.el("agent-status-chip");
    if (status.state === "removed") {
      chip.textContent = "Removed";
      chip.className = "chip chip-revoked";
    } else if (status.state === "suspended") {
      chip.textContent = "Suspended";
      chip.className = "chip chip-expired";
    } else {
      chip.textContent = "Active";
      chip.className = "chip chip-approved";
    }
    const srcChip = aja.el("agent-source-chip");
    srcChip.textContent = agent.source === "enrolled" ? "enrolled" : "config file";

    // The fact rows: description, source and who approved it, status and
    // last seen.
    const facts = aja.el("agent-facts");
    while (facts.firstChild) {
      facts.removeChild(facts.firstChild);
    }
    const rows = [];
    if (agent.description) {
      rows.push(["Description", agent.description]);
    }
    if (agent.joined_via === "pool" && agent.pool) {
      rows.push([
        "Source",
        "joined via pool " +
          agent.pool +
          (agent.approved_at ? " · " + fmtWhen(agent.approved_at) : ""),
      ]);
    } else if (agent.source === "enrolled") {
      rows.push([
        "Source",
        "enrolled" +
          (agent.approved_by ? " by " + agent.approved_by : "") +
          (agent.approved_at ? " · " + fmtWhen(agent.approved_at) : ""),
      ]);
    } else {
      rows.push(["Source", "the server config file"]);
    }
    rows.push(["Status", status.state]);
    if (status.state === "suspended" && status.by) {
      rows.push(["Suspended by", status.by + (status.at ? " · " + fmtWhen(status.at) : "")]);
    }
    if (status.state === "removed") {
      rows.push([
        "Removed by",
        (status.by || "unknown") + (status.at ? " · " + fmtWhen(status.at) : ""),
      ]);
    }
    if (status.reason && agent.cause !== "inactivity") {
      rows.push(["Reason", status.reason]);
    }
    if (agent.cause === "inactivity") {
      const days = parseInt(agent.inactive_days, 10);
      rows.push([
        "Reason",
        days > 0
          ? "Not used for " + days + " days, so the server suspended it."
          : "Not used for a long time.",
      ]);
    }
    if (!isRemoved()) {
      rows.push([
        "Last seen",
        agent.last_seen
          ? fmtWhen(Math.floor(new Date(agent.last_seen).getTime() / 1000))
          : "not seen yet",
      ]);
    }
    for (let i = 0; i < rows.length; i++) {
      const li = document.createElement("li");
      const k = document.createElement("span");
      k.className = "k";
      k.textContent = rows[i][0];
      const v = document.createElement("span");
      v.className = "v";
      v.textContent = rows[i][1];
      li.appendChild(k);
      li.appendChild(v);
      facts.appendChild(li);
    }

    // Teams and rules that name it (wildcards marked "via *").
    const teams = agent.teams || [];
    const rules = agent.rules || [];
    const teamsSection = aja.el("agent-teams");
    teamsSection.hidden = teams.length === 0 && rules.length === 0;
    const teamsChips = aja.el("agent-teams-chips");
    while (teamsChips.firstChild) {
      teamsChips.removeChild(teamsChips.firstChild);
    }
    for (let t = 0; t < teams.length; t++) {
      teamsChips.appendChild(refChip(teams[t]));
    }
    const rulesChips = aja.el("agent-rules-chips");
    while (rulesChips.firstChild) {
      rulesChips.removeChild(rulesChips.firstChild);
    }
    for (let r = 0; r < rules.length; r++) {
      rulesChips.appendChild(refChip(rules[r]));
    }

    renderLabels();

    // Team-lead permissions (charters) and their helper agents.
    const charters = agent.charters || [];
    const charterSection = aja.el("agent-charter");
    charterSection.hidden = charters.length === 0;
    const charterList = aja.el("agent-charter-list");
    while (charterList.firstChild) {
      charterList.removeChild(charterList.firstChild);
    }
    for (let c = 0; c < charters.length; c++) {
      const cli = document.createElement("li");
      const card = document.createElement("div");
      card.className = "people-card";
      const who = document.createElement("span");
      who.className = "who";
      who.textContent = "permission " + charters[c].id;
      card.appendChild(who);
      const workers = charters[c].workers || [];
      const meta = document.createElement("span");
      meta.className = "muted";
      meta.textContent =
        (workers.length
          ? workers.length + " " + plural(workers.length, "helper agent", "helper agents")
          : "no helper agents yet") +
        (charters[c].expires_at ? " · until " + fmtWhen(charters[c].expires_at) : "") +
        " · " +
        charters[c].state;
      card.appendChild(meta);
      cli.appendChild(card);
      charterList.appendChild(cli);
    }

    // Recent requests, linking to /r/{id}.
    const reqs = agent.requests || [];
    const reqSection = aja.el("agent-requests");
    reqSection.hidden = reqs.length === 0;
    const reqList = aja.el("agent-request-list");
    while (reqList.firstChild) {
      reqList.removeChild(reqList.firstChild);
    }
    for (let q = 0; q < reqs.length; q++) {
      const rli = document.createElement("li");
      const rcard = document.createElement("a");
      rcard.className = "people-card";
      rcard.href = "/r/" + encodeURIComponent(reqs[q].id);
      const rwho = document.createElement("span");
      rwho.className = "who";
      rwho.textContent = reqs[q].id;
      rcard.appendChild(rwho);
      const rmeta = document.createElement("span");
      rmeta.className = "muted";
      rmeta.textContent =
        displayState(reqs[q].state, reqs[q].fail_error) +
        " · " +
        (reqs[q].scope || "") +
        " · " +
        fmtWhen(reqs[q].created);
      rcard.appendChild(rmeta);
      rli.appendChild(rcard);
      reqList.appendChild(rli);
    }

    // Key fingerprints.
    const keysSection = aja.el("agent-keys");
    keysSection.hidden = !agent.token_fingerprint && !agent.approver_key_fingerprint;
    const keysList = aja.el("agent-keys-list");
    while (keysList.firstChild) {
      keysList.removeChild(keysList.firstChild);
    }
    if (agent.token_fingerprint) {
      keysList.appendChild(keyRow("Agent key", agent.token_fingerprint));
    }
    if (agent.approver_key_fingerprint) {
      keysList.appendChild(keyRow("Approver key", agent.approver_key_fingerprint));
    }

    // An agent that is not active says so under its name, and a removed
    // one is read-only. Every agent has the way to its history.
    const note = aja.el("agent-inactive-note");
    if (note) {
      note.hidden = !agent.inactive;
      note.textContent = isRemoved()
        ? "This agent was removed. It cannot do anything any more. This page is a record."
        : agent.inactive
          ? "This agent is suspended. Its token is refused until an owner resumes it."
          : "";
    }
    const history = aja.el("agent-history");
    if (history) {
      let href = "/history?agent=" + encodeURIComponent(agent.name);
      if (isRemoved() && agent.agent_inst) {
        // A removed incarnation: only the events of that one, so a later
        // enrolment under the same name does not show here.
        href += "&inst=" + encodeURIComponent(agent.agent_inst);
      }
      history.href = href + "#audit";
    }

    renderActions();
  }

  // refChip renders one team/rule name with the "via *" mark for wildcards.
  function refChip(ref) {
    const chip = document.createElement("span");
    chip.className = "member-chip";
    chip.textContent =
      ref.name + (ref.wild ? " (via *)" : "") + (ref.label ? " (via label " + ref.label + ")" : "");
    return chip;
  }

  // ---------------------------------------------------------------------
  // Labels (admins see them; an owner changes an enrolled agent's labels
  // with a passkey over the document from /api/agents/labels-document)

  // parseLabels splits the input on spaces and commas, drops repeats and
  // keeps the order typed.
  function parseLabels(text) {
    const out = [];
    const parts = text.split(/[\s,]+/);
    for (let i = 0; i < parts.length; i++) {
      if (parts[i] && out.indexOf(parts[i]) < 0) {
        out.push(parts[i]);
      }
    }
    return out;
  }

  // labelsProblem says what is wrong with a label list, or "".
  function labelsProblem(list) {
    if (list.length > 16) {
      return "An agent can have at most 16 labels.";
    }
    for (let i = 0; i < list.length; i++) {
      if (!/^[a-z][a-z0-9-]{0,31}$/.test(list[i])) {
        return (
          "\u201c" +
          list[i] +
          "\u201d is not a label. Use 1 to 32 lowercase letters, digits or '-', starting with a letter."
        );
      }
    }
    return "";
  }

  function labelsSourceNote() {
    if (agent.labels_source === "config") {
      return "Set in the server config. Change them there.";
    }
    if (agent.labels_source === "owner") {
      return "Changed by an owner with a passkey.";
    }
    if (agent.labels_source && agent.labels_source.indexOf("pool:") === 0) {
      return "Given by the pool " + agent.labels_source.slice(5) + " when the agent joined.";
    }
    if (agent.labels_source === "join") {
      return "Approved by an owner when the agent joined.";
    }
    return "";
  }

  function renderLabels() {
    const section = aja.el("agent-labels");
    if (!section) {
      return;
    }
    const labels = agent.labels || [];
    const canEdit = !!agent.can_edit_labels && !isRemoved();
    // Only admins get the labels in the answer; with none to show and none
    // to edit the section stays out of the way.
    section.hidden = isRemoved() || (labels.length === 0 && !canEdit && !labelsSourceNote());
    const chips = aja.el("agent-labels-chips");
    while (chips.firstChild) {
      chips.removeChild(chips.firstChild);
    }
    if (labels.length === 0) {
      chips.textContent = "No labels.";
    }
    for (let i = 0; i < labels.length; i++) {
      const a = document.createElement("a");
      a.className = "label-chip";
      a.href = "/agents?show=all&label=" + encodeURIComponent(labels[i]);
      a.title = "Agents with the label " + labels[i];
      a.textContent = labels[i];
      chips.appendChild(a);
    }
    aja.el("agent-labels-note").textContent = labelsSourceNote();
    const btn = aja.el("agent-labels-btn");
    const cancel = aja.el("agent-labels-cancel");
    const editRow = aja.el("agent-labels-edit");
    btn.hidden = !canEdit;
    cancel.hidden = true;
    editRow.hidden = true;
    btn.textContent = "Edit labels";
    btn.onclick = () => {
      if (editRow.hidden) {
        aja.el("agent-labels-input").value = labels.join(" ");
        editRow.hidden = false;
        cancel.hidden = false;
        btn.textContent = "Save labels";
        aja.el("agent-labels-input").focus();
        return;
      }
      const list = parseLabels(aja.el("agent-labels-input").value);
      const problem = labelsProblem(list);
      if (problem) {
        showResult(problem, true);
        return;
      }
      if (list.slice().sort().join(",") === labels.slice().sort().join(",")) {
        showResult("Those are the labels it has already.", true);
        return;
      }
      saveLabels(list, btn);
    };
    cancel.onclick = () => {
      renderLabels();
    };
  }

  // saveLabels fetches the labels document for the new set, signs its hash
  // with the passkey and posts the assertion and the set to
  // /api/agents/{name}/labels.
  function saveLabels(list, btn) {
    if (busy) {
      return;
    }
    busy = true;
    btn.disabled = true;
    btn.textContent = "Waiting for passkey…";
    const done = (text, isError) => {
      busy = false;
      btn.disabled = false;
      btn.textContent = "Save labels";
      showResult(text, isError);
    };
    fetch(
      "/api/agents/labels-document?name=" +
        encodeURIComponent(name) +
        "&labels=" +
        encodeURIComponent(list.join(",")),
    )
      .then((res) => {
        if (res.status === 401) {
          window.location.href = signinUrl();
          return null;
        }
        if (!res.ok) {
          return res.json().then((b) => {
            throw { code: b.error || "http " + res.status, message: b.message };
          });
        }
        return res.arrayBuffer();
      })
      .then((buf) => {
        if (buf == null) {
          return null;
        }
        return crypto.subtle.digest("SHA-256", buf).then((d) => new Uint8Array(d));
      })
      .then((digest) => {
        return digest == null ? null : getPasskey(rpId, digest, allowIds);
      })
      .then((cred) => {
        if (cred == null) {
          return null;
        }
        return postDecision("/api/agents/" + encodeURIComponent(name) + "/labels", cred, {
          labels: list,
        });
      })
      .then((out) => {
        if (out == null) {
          done("", false);
          return;
        }
        if (out.ok) {
          busy = false;
          showResult("Labels changed.", false);
          refresh();
        } else if (out.error === "reauth_required") {
          busy = false;
          btn.disabled = false;
          showResult(reauthLink(), true);
        } else {
          done(plainError(out.error, out.out && out.out.message), true);
          toastError(out.error);
        }
      })
      .catch((e) => {
        if (e && e.name === "NotAllowedError") {
          done(friendlyErrorText("NotAllowedError"), true);
        } else if (e && e.code) {
          done(plainError(e.code, e.message), true);
        } else {
          done("Could not do that: " + friendlyErrorText(String(e)), true);
        }
      });
  }

  function keyRow(label, fingerprint) {
    const li = document.createElement("li");
    const k = document.createElement("span");
    k.className = "k";
    k.textContent = label;
    const v = document.createElement("span");
    v.className = "v mono";
    v.textContent = fingerprint;
    li.appendChild(k);
    li.appendChild(v);
    return li;
  }

  // renderActions builds the action bar for the viewer's role:
  //   admin:  Suspend (when active), Rename (enrolled agents only),
  //           Remove (every agent)
  //   owner:  Resume (when suspended)
  //   member: nothing.
  // An owner is an admin too, so an owner sees all of them.
  function renderActions() {
    confirming = false;
    const actions = aja.el("agent-actions");
    while (actions.firstChild) {
      actions.removeChild(actions.firstChild);
    }
    const status = agent.status || { state: "active" };
    const suspended = status.state === "suspended";
    let added = 0;
    if (isRemoved()) {
      // A removed agent has no actions: there is nothing left to act on.
      actions.hidden = true;
      aja.el("agent-actions-spacer").hidden = true;
      return;
    }

    if (isAdmin()) {
      if (!suspended) {
        const susp = document.createElement("button");
        susp.type = "button";
        susp.className = "danger";
        susp.textContent = "Suspend";
        susp.addEventListener("click", () => {
          askSuspend(susp);
        });
        actions.appendChild(susp);
        added++;
      }
      if (isEnrolled()) {
        const rename = document.createElement("button");
        rename.type = "button";
        rename.textContent = "Rename";
        rename.addEventListener("click", () => {
          startRename(rename);
        });
        actions.appendChild(rename);
        added++;
      }
      // Remove for every agent, enrolled or config: the config agents are
      // refused by the server (409 config_agent) with its message. Removing
      // only takes the access away (like Suspend), so an admin may do it
      // too.
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "danger";
      remove.textContent = "Remove";
      remove.addEventListener("click", () => {
        askRemove(remove);
      });
      actions.appendChild(remove);
      added++;
    }
    if (isOwner()) {
      if (suspended) {
        const resume = document.createElement("button");
        resume.type = "button";
        resume.className = "primary";
        resume.textContent = "Resume";
        resume.addEventListener("click", () => {
          signAction("resume", resume);
        });
        actions.appendChild(resume);
        added++;
      }
    }

    // The actions bar and its spacer are hidden together when there are no
    // actions for this viewer (members see no action buttons).
    actions.hidden = added === 0;
    aja.el("agent-actions-spacer").hidden = added === 0;
  }

  // The header action bar shows an inline confirm in place of its buttons
  // while one is asked: "Remove builder? No / Yes, remove".
  let confirming = false;

  // askInline replaces the header actions by "<question> No / <yesLabel>":
  // No (the secondary) first, Yes (the main action of the row) last.
  // extra is an optional element (the reason field of Remove) put between the
  // question and the buttons.
  function askInline(question, yesLabel, yesClass, onYes, extra) {
    const actions = aja.el("agent-actions");
    while (actions.firstChild) {
      actions.removeChild(actions.firstChild);
    }
    confirming = true;
    const confirm = document.createElement("span");
    confirm.className = "confirm-inline show";
    confirm.id = "agent-confirm";
    const q = document.createElement("span");
    q.textContent = question;
    q.title =
      yesLabel === "Yes, remove"
        ? "It stops working for good, and its access ends now."
        : "Its access ends now.";
    const no = document.createElement("button");
    no.type = "button";
    no.id = "agent-confirm-no";
    no.textContent = "No";
    const yes = document.createElement("button");
    yes.type = "button";
    yes.id = "agent-confirm-yes";
    yes.className = yesClass;
    yes.textContent = yesLabel;
    no.addEventListener("click", () => {
      confirming = false;
      renderActions();
      showResult("");
    });
    yes.addEventListener("click", () => {
      onYes(yes);
    });
    confirm.appendChild(q);
    if (extra) {
      confirm.appendChild(extra);
    }
    confirm.appendChild(no);
    confirm.appendChild(yes);
    actions.appendChild(confirm);
    (extra || no).focus();
  }

  function agentLabel() {
    return (agent && (agent.display_name || agent.name)) || name;
  }

  // disableAll disables every button in the action bar while an action is in
  // flight.
  function disableAll() {
    const buttons = aja.el("agent-actions").querySelectorAll("button");
    for (let i = 0; i < buttons.length; i++) {
      buttons[i].disabled = true;
    }
  }

  function enableAll() {
    if (confirming) {
      // A confirm that ended without leaving the page (it failed, or the
      // person has to try again): the header is the plain actions again.
      confirming = false;
      renderActions();
    }
    const buttons = aja.el("agent-actions").querySelectorAll("button");
    for (let i = 0; i < buttons.length; i++) {
      buttons[i].disabled = false;
    }
  }

  // ---------------------------------------------------------------------
  // Suspend (admin, in-page confirm step, no passkey: it only removes
  // access)

  // The in-page confirm steps do not set the busy flag: it is set only
  // inside signAction / doSuspend, when the request actually starts (and
  // cleared on every exit path), so the confirm step can never block the
  // action it confirms.
  function askSuspend(btn) {
    if (busy) {
      return;
    }
    showResult("");
    // The reason is optional (up to 200 characters, as the server checks
    // it) and shows on the Inactive list and on this page. With none, the
    // server stores "suspended from the agent page".
    const reason = document.createElement("input");
    reason.type = "text";
    reason.id = "agent-suspend-reason";
    reason.maxLength = 200;
    reason.placeholder = "Reason (optional)";
    reason.setAttribute("aria-label", "Reason for suspending this agent (optional)");
    askInline(
      "Suspend " + agentLabel() + "?",
      "Yes, suspend",
      "danger",
      (yes) => {
        const text = reason.value.trim();
        if (!validReason(text)) {
          showResult(plainError("reason"), true);
          reason.focus();
          return;
        }
        disableAll();
        doSuspend(yes, text);
      },
      reason,
    );
  }

  function doSuspend(btn, reasonText) {
    if (busy) {
      return;
    }
    busy = true;
    btn.disabled = true;
    fetch("/api/agents/" + encodeURIComponent(name) + "/suspend", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Aja": "1" },
      body: JSON.stringify(reasonText ? { reason: reasonText } : {}),
    })
      .then((res) => {
        const out = res.json();
        return out.then((body) => {
          return { status: res.status, body: body || {} };
        });
      })
      .then((result) => {
        busy = false;
        if (result.status === 200) {
          const until = result.body.ssh_certificates_valid_until;
          const msg =
            "Suspended. Its requests are cancelled and its access ends now." +
            (until
              ? " SSH certificates already issued stay valid until " +
                fmtClock(Math.floor(new Date(until).getTime() / 1000)) +
                "."
              : "");
          showResult(msg, false);
          refresh();
        } else {
          showResult(plainError(result.body.error, result.body.message), true);
          toastError(result.body.error);
          enableAll();
        }
      })
      .catch((e) => {
        busy = false;
        showResult("Could not suspend: " + friendlyErrorText(String(e)), true);
        toastError(String(e));
        enableAll();
      });
  }

  // ---------------------------------------------------------------------
  // Resume / Remove (owner for Resume, admin for Remove: passkey over the
  // document bytes)

  // signAction fetches the canonical document bytes (GET
  // /api/agents/decision-document?action=...&name=...), hashes them locally,
  // signs the hash with the passkey and posts the assertion to
  // /api/agents/{name}/{action}.
  // extraBody (optional) is added to the posted body: the reason of Remove.
  function signAction(action, btn, extraBody) {
    if (busy) {
      return;
    }
    busy = true;
    disableAll();
    btn.textContent = "Waiting for passkey…";
    fetch("/api/agents/decision-document?name=" + encodeURIComponent(name) + "&action=" + action)
      .then((res) => {
        if (res.status === 401) {
          window.location.href = signinUrl();
          return null;
        }
        if (res.status === 409) {
          // Remove can be refused before the signature: named_in_policy and
          // config_agent are handled here (they carry the rules / message).
          throw { conflict: true, action, json: res.json() };
        }
        if (!res.ok) {
          throw new Error("http " + res.status);
        }
        return res.arrayBuffer();
      })
      .then((buf) => {
        if (buf == null) {
          return null;
        }
        return crypto.subtle.digest("SHA-256", buf).then((d) => {
          return new Uint8Array(d);
        });
      })
      .then((digest) => {
        if (digest == null) {
          return null;
        }
        return getPasskey(rpId, digest, allowIds);
      })
      .then((cred) => {
        if (cred == null) {
          return null;
        }
        return postDecision(
          "/api/agents/" + encodeURIComponent(name) + "/" + action,
          cred,
          extraBody || null,
        );
      })
      .then((out) => {
        busy = false;
        if (out == null) {
          enableAll();
          return;
        }
        if (out.ok) {
          const label = action === "resume" ? "Resumed." : "Removed.";
          showResult(label, false);
          if (action === "remove") {
            setTimeout(() => {
              window.location.href = "/agents?show=inactive";
            }, 600);
          } else {
            refresh();
          }
        } else if (out.error === "reauth_required") {
          showResult(reauthLink(), true);
          enableAll();
        } else if (out.error === "not_suspended") {
          showResult(plainError("not_suspended"), true);
          refresh();
        } else if (out.error === "named_in_policy" || out.error === "config_agent") {
          showConflict(out, action);
          enableAll();
        } else {
          showResult(plainError(out.error, out.out && out.out.message), true);
          toastError(out.error);
          enableAll();
        }
      })
      .catch((e) => {
        busy = false;
        if (e && e.conflict) {
          e.json.then(
            (body) => {
              showConflict({ error: body.error, out: body || {} }, e.action);
              enableAll();
            },
            () => {
              showResult("Could not do that.", true);
              enableAll();
            },
          );
          return;
        }
        if (e && e.name === "NotAllowedError") {
          showResult(friendlyErrorText("NotAllowedError"), true);
          enableAll();
          return;
        }
        showResult("Could not do that: " + friendlyErrorText(String(e)), true);
        toastError(String(e));
        enableAll();
      });
  }

  // showConflict renders the remove 409s: named_in_policy as "Remove it
  // from these rules first: …" with links to /rules, and config_agent as
  // its message.
  function showConflict(out, action) {
    const body = out.out || {};
    if (out.error === "named_in_policy") {
      const names = (body.rules || []).concat(body.groups || []);
      const result = aja.el("agent-result");
      while (result.firstChild) {
        result.removeChild(result.firstChild);
      }
      const p = document.createElement("span");
      p.textContent = "Remove it from these rules first: ";
      for (let i = 0; i < names.length; i++) {
        const a = document.createElement("a");
        a.href = "/rules";
        a.textContent = names[i];
        p.appendChild(a);
        if (i < names.length - 1) {
          p.appendChild(document.createTextNode(", "));
        }
      }
      p.appendChild(document.createTextNode("."));
      result.appendChild(p);
      result.hidden = false;
      result.classList.add("error");
    } else {
      showResult(plainError(out.error, body.message), true);
    }
    toastError(out.error);
  }

  // Remove is signed only after the in-page confirm step (it ends the
  // agent's access for good, like Suspend does).
  function askRemove(btn) {
    if (busy) {
      return;
    }
    showResult("");
    // The reason is optional (up to 200 characters, as the server checks
    // it) and goes in the tombstone and the Inactive list. The passkey
    // does not sign it.
    const reason = document.createElement("input");
    reason.type = "text";
    reason.id = "agent-remove-reason";
    reason.maxLength = 200;
    reason.placeholder = "Reason (optional)";
    reason.setAttribute("aria-label", "Reason for removing this agent (optional)");
    askInline(
      "Remove " + agentLabel() + "?",
      "Yes, remove",
      "danger",
      (yes) => {
        const text = reason.value.trim();
        if (!validReason(text)) {
          showResult(plainError("reason"), true);
          reason.focus();
          return;
        }
        signAction("remove", yes, text ? { reason: text } : null);
      },
      reason,
    );
  }

  // validReason is the check of the server (validAgentReason) for an
  // optional reason: at most 200 bytes, no control characters.
  function validReason(text) {
    if (new TextEncoder().encode(text).length > 200) {
      return false;
    }
    return !/[\u0000-\u001f\u007f]/.test(text);
  }

  // ---------------------------------------------------------------------
  // Rename (admin, enrolled agents only; the id never changes)

  function startRename(btn) {
    if (busy) {
      return;
    }
    busy = true;
    disableAll();
    const result = aja.el("agent-result");
    while (result.firstChild) {
      result.removeChild(result.firstChild);
    }
    const label = document.createElement("label");
    label.className = "muted small";
    label.textContent = "Display name (the agent's id, " + name + ", never changes)";
    const input = document.createElement("input");
    input.type = "text";
    input.id = "agent-rename-input";
    label.htmlFor = input.id;
    input.maxLength = 64;
    input.autocomplete = "off";
    input.value = agent.display_name || agent.name;
    const row = document.createElement("div");
    row.className = "btnrow";
    row.id = "agent-rename-row";
    const save = document.createElement("button");
    save.type = "button";
    save.className = "primary";
    save.textContent = "Save";
    const cancel = document.createElement("button");
    cancel.type = "button";
    cancel.textContent = "Cancel";
    cancel.addEventListener("click", () => {
      result.hidden = true;
      result.textContent = "";
      busy = false;
      enableAll();
    });
    save.addEventListener("click", () => {
      doRename(input.value, save);
    });
    row.appendChild(cancel);
    row.appendChild(save);
    result.appendChild(label);
    result.appendChild(input);
    result.appendChild(row);
    result.hidden = false;
    result.classList.remove("error");
    input.focus();
  }

  function doRename(value, btn) {
    value = (value || "").trim();
    if (!value) {
      btn.disabled = true;
      setTimeout(() => {
        btn.disabled = false;
      }, 500);
      return;
    }
    btn.disabled = true;
    fetch("/api/agents/" + encodeURIComponent(name) + "/display-name", {
      method: "PUT",
      headers: { "Content-Type": "application/json", "X-Aja": "1" },
      body: JSON.stringify({ display_name: value }),
    })
      .then((res) => {
        const out = res.json();
        return out.then((body) => {
          return { status: res.status, body: body || {} };
        });
      })
      .then((result) => {
        busy = false;
        if (result.status === 200) {
          agent.display_name = value;
          removeRenameRow();
          renderActions();
          showResult("Renamed to " + value + ".", false);
          aja.el("agent-title").textContent = value;
          aja.el("agent-id").textContent = name;
          aja.el("agent-id").hidden = false;
        } else {
          showResult(plainError(result.body.error, result.body.message), true);
          toastError(result.body.error);
          enableAll();
        }
      })
      .catch((e) => {
        busy = false;
        showResult("Could not rename: " + friendlyErrorText(String(e)), true);
        toastError(String(e));
        enableAll();
      });
  }

  // refresh re-fetches the detail after a successful action.
  function refresh() {
    fetchAgent()
      .then(() => {
        if (!agent) {
          // Gone without a trace: back to the list.
          window.location.href = "/agents";
          return;
        }
        render();
      })
      .catch(aja.toastError);
  }

  function fetchMe() {
    return fetch("/api/me")
      .then((res) => {
        if (res.status === 401) {
          window.location.href = signinUrl();
          return null;
        }
        return res.json();
      })
      .then((out) => {
        me = out || null;
        return me;
      });
  }

  function fetchAgent() {
    return fetch(
      "/api/agents/" + encodeURIComponent(name) + (inst ? "?inst=" + encodeURIComponent(inst) : ""),
    )
      .then((res) => {
        if (res.status === 401) {
          window.location.href = signinUrl();
          return null;
        }
        if (res.status === 404) {
          agent = null;
          return null;
        }
        if (!res.ok) {
          throw new Error("http " + res.status);
        }
        return res.json();
      })
      .then((out) => {
        agent = out || null;
        return agent;
      });
  }

  function init() {
    Promise.all([fetchMe(), fetchAgent()])
      .then(() => {
        if (!agent) {
          showResult("That agent is no longer here.", true);
          aja.el("agent-title").textContent = name;
          return;
        }
        render();
      })
      .catch((e) => {
        aja.el("agent-title").textContent = name;
        showResult("Could not load the agent: " + friendlyErrorText(String(e)), true);
      });
  }

  document.addEventListener("DOMContentLoaded", init);
})();
