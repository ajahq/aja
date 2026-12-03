(function () {
  "use strict";
  // Shared by /teams and /rules: read-only Teams and Rules cards
  // for everyone (each page carries only the sections it has), plus the editor
  // for a policy approver — a draft kept client-side in
  // localStorage (per person), a sticky "N unsaved changes · Review" banner,
  // the Team and Rule forms (fields from GET /api/catalog, SSH and Kubernetes
  // tabs, the full-shell warning, delete buttons), "Edit as text" with Check
  // and clickable line:col errors, and the Review page (diff with + / − markers
  // and colours, plain-English summary, errors disable Propose, a one-line
  // summary input, then Send for approval). The Review card and
  // the rule form sit below the tab panels on both pages, so Review is visible
  // whichever tab it was started from.
  //
  // /rules: the "Edit as text" card is the Policy text tab (it is
  // shown directly on load, no button opens it); the Changes tab lists the
  // pending policy proposals (GET /api/policy/proposals, "No pending changes"
  // when none) and the policy history (static/policy_history.js fills it).
  //
  // Every form change goes into the draft, never applied immediately. The
  // draft is the JSON model (GET /api/policy .model) plus the canonical text
  // the forms build. Check / Review send the text to /api/policy/check, which
  // returns the canonical text and the plain-English summary; Send for
  // approval sends the text to /api/policy/proposals and goes on to the
  // proposal page, where a policy approver approves with their passkey.

  function isApprover() {
    return meta("can_change_policy") === "1";
  }

  // ---------------------------------------------------------------------------
  // Card rendering (read-only view for everyone, edited view for approvers).

  // ruleSummaryLine returns the server-generated summary sentence for rule r
  // (the card sentences are the API summary lines, generated
  // server-side by one function). idx is the index of r among the rules with
  // the same decision.
  function ruleSummaryLine(summary, r, idx) {
    let n = 0;
    for (let i = 0; i < summary.length; i++) {
      const line = summary[i];
      const isRuleLine =
        r.decision === "deny"
          ? line.indexOf("Never allowed: ") === 0
          : line.indexOf(" may request ") !== -1 && line.indexOf(". Needs ") !== -1;
      if (!isRuleLine) {
        continue;
      }
      if (n === idx) {
        return line;
      }
      n++;
    }
    return "";
  }

  // ruleWho is the "Who" cell text: the agents of the rule, or "any agent".
  // A label entry reads "agents labelled ci".
  function ruleWho(r) {
    const agents = r.agents || [];
    return agents.length ? agents.map(entryText).join(", ") : "any agent";
  }

  // LABEL_PREFIX starts an agents entry that names a label: label:ci covers
  // every agent that has the label ci when it asks.
  const LABEL_PREFIX = "label:";
  const LABEL_RE = /^[a-z][a-z0-9-]{0,31}$/;

  function entryLabel(entry) {
    return typeof entry === "string" && entry.indexOf(LABEL_PREFIX) === 0
      ? entry.slice(LABEL_PREFIX.length)
      : "";
  }

  // labelAgents returns the names of the agents that have the label now (the
  // catalog says), or null when no agent has it.
  function labelAgents(label) {
    const list = (catalog && catalog.labels) || [];
    for (let i = 0; i < list.length; i++) {
      if (list[i].label === label) {
        return list[i].agents || [];
      }
    }
    return null;
  }

  // labelNowText words who a label covers now, like the policy summary does:
  // "now: 3 agents: a, b, c".
  function labelNowText(agents) {
    if (!agents || agents.length === 0) {
      return "now: no agents";
    }
    if (agents.length === 1) {
      return "now: 1 agent: " + agents[0];
    }
    const shown = agents.slice(0, 8);
    const more = agents.length - shown.length;
    return (
      "now: " +
      agents.length +
      " agents: " +
      shown.join(", ") +
      (more > 0 ? " and " + more + " more" : "")
    );
  }

  // entryText is one entry of a rule's agents list in words.
  function entryText(entry) {
    const label = entryLabel(entry);
    return label ? "agents labelled " + label : entry;
  }

  // agentsChangeText is the agents of a rule in a change sentence: a label
  // entry also says who has the label now, so an approver sees who it covers.
  function agentsChangeText(list) {
    if (!(list || []).length) {
      return "none";
    }
    return list
      .map((e) => {
        const label = entryLabel(e);
        if (!label) {
          return e;
        }
        const ag = labelAgents(label);
        return "agents labelled " + label + " (" + labelNowText(ag) + ")";
      })
      .join(", ");
  }

  // ruleWhat is the "What" cell text: the connector and the scope in short
  // form, e.g. "SSH poc · gracie" or "K8s prod/aja-lab · pods · get,list".
  function ruleWhat(r) {
    const parts = [];
    const join = function (list) {
      return (list || []).join(",");
    };
    if (r.ssh) {
      parts.push("SSH " + join(r.ssh.hosts));
      if ((r.ssh.logins || []).length) {
        parts.push(join(r.ssh.logins));
      }
    }
    if (r.k8s) {
      let where = r.k8s.cluster || "";
      if ((r.k8s.namespaces || []).length) {
        where += (where ? "/" : "") + join(r.k8s.namespaces);
      }
      parts.push("K8s " + where);
      if ((r.k8s.resources || []).length) {
        parts.push(join(r.k8s.resources));
      }
      if ((r.k8s.verbs || []).length) {
        parts.push(join(r.k8s.verbs));
      }
    }
    if (r.aws) {
      parts.push("AWS " + (r.aws.account || "") + "/" + (r.aws.role || ""));
      if ((r.aws.actions || []).length) {
        parts.push(join(r.aws.actions));
      }
    }
    return parts.join(" \u00b7 ");
  }

  // ruleApproval is the "Approval" cell text: "1 of admins", or a dash for a
  // rule that asks nobody (deny and allow).
  function ruleApproval(r) {
    if (r.decision === "deny" || r.decision === "allow" || !(r.approvers || []).length) {
      return "\u2014";
    }
    return (r.approvals || 1) + " of " + r.approvers.join(", ");
  }

  // ruleRow builds the table row of rule r: one cell per column, a status
  // chip for the decision and a small Edit button. The whole row opens the
  // edit form once the Edit button is shown (policy approvers only); the
  // button stays for keyboard users. The sentence is the row's title and the
  // second line under the description of the stacked rows (below 720px).
  function ruleRow(r, sentence) {
    const tr = document.createElement("tr");
    tr.className = "rule-row" + (r.decision === "deny" ? " deny" : "");
    if (sentence) {
      tr.title = sentence;
    }
    const cell = function (label, text, className) {
      const td = document.createElement("td");
      td.setAttribute("data-label", label);
      if (className) {
        td.className = className;
      }
      if (text !== null) {
        td.textContent = text;
      }
      tr.appendChild(td);
      return td;
    };

    const nameTd = cell("Rule", null, "mono rule-name");
    const nameEl = document.createElement("span");
    nameEl.className = "rule-name-text";
    nameEl.textContent = r.name;
    nameTd.appendChild(nameEl);
    if (r.description) {
      const desc = document.createElement("div");
      desc.className = "muted rule-desc";
      desc.textContent = r.description;
      nameTd.appendChild(desc);
    }
    if (sentence) {
      const sent = document.createElement("div");
      sent.className = "muted rule-sentence";
      sent.textContent = sentence;
      nameTd.appendChild(sent);
    }

    const decision = r.decision === "deny" ? "deny" : r.decision === "allow" ? "allow" : "approve";
    const decTd = cell("Decision", null, "");
    decTd.setAttribute(
      "data-status",
      decision === "deny" ? "danger" : decision === "allow" ? "ok" : "accent",
    );
    const chip = document.createElement("span");
    chip.className = "status";
    chip.textContent = decision;
    decTd.appendChild(chip);

    cell("Who", ruleWho(r), "");
    cell("What", ruleWhat(r), "mono");
    cell("Approval", ruleApproval(r), "");
    cell("Max", r.max_ttl ? toDurationString(r.max_ttl) : "\u2014", "mono");

    const actionTd = cell("Edit", null, "rule-edit");
    const editBtn = document.createElement("button");
    editBtn.type = "button";
    editBtn.className = "ghost";
    editBtn.textContent = "Edit";
    editBtn.hidden = true;
    editBtn.addEventListener("click", (ev) => {
      if (ev && ev.stopPropagation) {
        ev.stopPropagation();
      }
      openRuleForm(r.name);
    });
    actionTd.appendChild(editBtn);
    tr.addEventListener("click", () => {
      if (!editBtn.hidden) {
        openRuleForm(r.name);
      }
    });
    return { row: tr, editBtn };
  }

  // ruleTable builds the table of the rules: the header row and one row per
  // rule, in policy order. It returns the wrapper and the rows.
  function ruleTable() {
    const wrap = document.createElement("div");
    wrap.className = "data-table-wrap rules-wrap";
    const table = document.createElement("table");
    table.className = "data-table rules-table";
    const thead = document.createElement("thead");
    const hr = document.createElement("tr");
    const heads = ["Rule", "Decision", "Who", "What", "Approval", "Max", "Edit"];
    for (let i = 0; i < heads.length; i++) {
      const th = document.createElement("th");
      th.textContent = heads[i];
      hr.appendChild(th);
    }
    thead.appendChild(hr);
    table.appendChild(thead);
    const tbody = document.createElement("tbody");
    table.appendChild(tbody);
    wrap.appendChild(table);
    return { wrap, tbody };
  }

  // teamTable builds the table of the teams: the header row and, via
  // teamRow, one row per team. It returns the wrapper and the body.
  function teamTable() {
    const wrap = document.createElement("div");
    wrap.className = "data-table-wrap teams-wrap";
    const table = document.createElement("table");
    table.className = "data-table teams-table";
    const thead = document.createElement("thead");
    const hr = document.createElement("tr");
    const heads = ["Team", "People", "Agents", "Edit"];
    for (let i = 0; i < heads.length; i++) {
      const th = document.createElement("th");
      th.textContent = heads[i];
      hr.appendChild(th);
    }
    thead.appendChild(hr);
    table.appendChild(thead);
    const tbody = document.createElement("tbody");
    table.appendChild(tbody);
    wrap.appendChild(table);
    return { wrap, tbody };
  }

  // namesCell fills td with the first few names and "+N" for the rest; the
  // title carries the whole list. An empty list shows a dash.
  function namesCell(td, names) {
    const max = 3;
    if (names.length === 0) {
      td.textContent = "\u2014";
      return;
    }
    let shown = names.slice(0, max).join(", ");
    if (names.length > max) {
      shown += " +" + (names.length - max);
    }
    td.textContent = shown;
    td.title = names.join(", ");
  }

  // teamRow builds the table row of team g: name (mono) with the
  // description or summary line below it, the people, the agents and a
  // small Edit button. The row opens the edit form once the Edit button is
  // shown (policy approvers only).
  function teamRow(g, line) {
    const tr = document.createElement("tr");
    tr.className = "team-row";
    const cell = function (label, className) {
      const td = document.createElement("td");
      td.setAttribute("data-label", label);
      if (className) {
        td.className = className;
      }
      tr.appendChild(td);
      return td;
    };
    const nameTd = cell("Team", "mono team-name");
    const nameEl = document.createElement("span");
    nameEl.className = "team-name-text";
    nameEl.textContent = g.name;
    nameTd.appendChild(nameEl);
    const sub = g.description || line;
    if (sub) {
      const desc = document.createElement("div");
      desc.className = "muted team-desc";
      desc.textContent = sub;
      nameTd.appendChild(desc);
    }
    const members = g.members || [];
    const agents = g.agents || [];
    const peopleTd = cell("People", "");
    namesCell(peopleTd, members);
    const agentsTd = cell("Agents", "");
    namesCell(agentsTd, agents);
    if (members.length === 0 && agents.length === 0) {
      peopleTd.textContent = "No members yet";
      peopleTd.title = "No members yet. Add people to this team in the policy.";
      peopleTd.className = "muted";
    }
    const actionTd = cell("Edit", "team-edit");
    const editBtn = document.createElement("button");
    editBtn.type = "button";
    editBtn.className = "ghost";
    editBtn.textContent = "Edit";
    editBtn.hidden = true;
    editBtn.addEventListener("click", (ev) => {
      if (ev && ev.stopPropagation) {
        ev.stopPropagation();
      }
      openTeamForm(g.name);
    });
    actionTd.appendChild(editBtn);
    tr.addEventListener("click", () => {
      if (!editBtn.hidden) {
        openTeamForm(g.name);
      }
    });
    return { row: tr, editBtn };
  }

  // ---------------------------------------------------------------------------
  // State.

  let draft = null; // {base_version, base_text, model, text, dirtyModel}
  let catalog = null;
  // formTTL is the max duration the open rule form shows, in seconds.
  let formTTL = 0;
  let peopleNames = [];
  let currentModel = null; // the policy model for the read-only view
  let currentSummary = null; // the policy summary lines
  let currentCanonic = null; // the canonical text of the current policy (GET /api/policy .canonical)
  let currentText = null; // the raw policy file text (GET /api/policy .text)
  let fieldId = 0; // counter for form control ids (label.htmlFor)

  function draftKey() {
    return "aja-poc-policy-draft/" + (meta("person") || "anon");
  }

  function loadDraft() {
    try {
      const raw = localStorage.getItem(draftKey());
      if (raw) {
        draft = JSON.parse(raw);
      }
    } catch {
      draft = null;
    }
    // A draft left by a previous page visit is already in memory; show the
    // banner now (before the policy fetch decides whether initDraft keeps or
    // resets it).
    updateBanner();
  }

  function saveDraft() {
    try {
      if (draft === null) {
        localStorage.removeItem(draftKey());
        return;
      }
      localStorage.setItem(draftKey(), JSON.stringify(draft));
    } catch {
      // localStorage unavailable (private mode): the draft still works in
      // memory for this page visit.
    }
  }

  function initDraft(policyData) {
    if (draft && draft.base_version === policyData.version) {
      return;
    }
    // The policy changed under a draft that holds edits: the edits are not
    // thrown away silently. A copy (the text the person wrote, and the
    // version it was written against) is kept under its own key, the editor
    // starts from the current policy, and the person is told to re-apply
    // the edits on top of it.
    if (draft && (draft.dirtyModel || draft.text !== draft.base_text)) {
      try {
        localStorage.setItem(
          draftKey() + "/rebase",
          JSON.stringify({
            base_version: draft.base_version,
            text: draft.text,
            model: draft.model,
            saved_for_version: policyData.version,
          }),
        );
      } catch {
        // localStorage unavailable: the notice still says so.
      }
      if (typeof toast === "function") {
        toast(
          "The policy changed to version " +
            policyData.version +
            " while you were editing. Your edits (made on version " +
            draft.base_version +
            ") are saved as a copy; the editor now shows the current policy, so make the changes again on top of it.",
        );
      }
    }
    // base_text and text both start from the canonical form of the current
    // policy: the file may carry comments that Format() drops, and diffs are
    // computed against the canonical text. Using the same source for both
    // keeps a freshly initialised draft clean (text === base_text) even when
    // the raw file differs from its canonical form.
    const base = policyData.canonical || policyData.text;
    draft = {
      base_version: policyData.version,
      base_text: base,
      model: JSON.parse(JSON.stringify(policyData.model || { groups: [], rules: [] })),
      text: base,
      dirtyModel: false,
    };
    saveDraft();
    updateBanner();
    // The editor always holds the current policy text (bug 1: after the first
    // applied change the stale draft left the editor empty, and Check / Review
    // sent {"text":""} and got a 400). The editor shows the current policy; a
    // stale draft's edits were kept as a copy above.
    const ta = aja.el("edit-text");
    if (ta) {
      ta.value = draft.text;
    }
  }

  // normalizeEntry canonicalises one group/rule object (drops nulls, empty
  // strings and empty arrays) so two objects describing the same team or rule
  // compare as equal regardless of how they were built.
  function normalizeEntry(e) {
    const out = {};
    const keys = Object.keys(e || {}).sort();
    for (let i = 0; i < keys.length; i++) {
      const v = (e || {})[keys[i]];
      if (v === null || v === undefined || v === "" || (v instanceof Array && v.length === 0)) {
        continue;
      }
      out[keys[i]] = v;
    }
    return out;
  }

  // diffLists is the number of top-level entries that differ between two
  // model lists of {name, ...} objects: entries present in only one list, or
  // present in both but not equal.
  function diffLists(a, b) {
    let n = 0;
    let i, k;
    for (i = 0; i < a.length; i++) {
      for (k = 0; k < b.length; k++) {
        if (b[k].name === a[i].name) {
          break;
        }
      }
      if (k === b.length) {
        n++;
      } else if (JSON.stringify(normalizeEntry(a[i])) !== JSON.stringify(normalizeEntry(b[k]))) {
        n++;
      }
    }
    for (i = 0; i < b.length; i++) {
      for (k = 0; k < a.length; k++) {
        if (a[k].name === b[i].name) {
          break;
        }
      }
      if (k === a.length) {
        n++;
      }
    }
    return n;
  }

  // unsavedCount is the number of changes in the draft relative to the
  // applied policy (0 when the draft is clean): teams, rules and the
  // settings block that were added, removed or changed. It counts
  // differences, not keystrokes.
  function unsavedCount() {
    if (!draft) {
      return 0;
    }
    const applied = currentModel || { groups: [], rules: [] };
    return (
      diffLists(draft.model.groups || [], applied.groups || []) +
      diffLists(draft.model.rules || [], applied.rules || []) +
      (JSON.stringify(normalizeEntry(draft.model.settings || {})) !==
      JSON.stringify(normalizeEntry(applied.settings || {}))
        ? 1
        : 0)
    );
  }

  function recordChange() {
    updateBanner();
    saveDraft();
  }

  // hasPendingDraft reports whether the draft holds unsaved changes, computed
  // from the draft itself: the text it has turned out of the current policy,
  // or form edits not yet converted to text. The draft is in localStorage, so
  // this is true on whichever page (/teams or /rules) it was started on.
  function hasPendingDraft() {
    // While currentModel is not loaded the draft cannot be compared to the
    // applied policy: hide the banner (updateBanner) and report no pending
    // changes until the model arrives.
    if (!currentModel) {
      return false;
    }
    return !!(draft && (draft.dirtyModel || draft.text !== draft.base_text));
  }

  function updateBanner() {
    const banner = aja.el("draft-banner");
    if (!banner) {
      return;
    }
    if (!isApprover() || !hasPendingDraft()) {
      banner.hidden = true;
      return;
    }
    // The count is the number of real differences from the applied policy (0
    // when the draft is clean); a draft that only converts the model to text
    // shows at least one change. It never counts keystrokes.
    const n = Math.max(unsavedCount(), 1);
    if (typeof banner.removeAttribute === "function") {
      banner.removeAttribute("role");
    }
    // the normal count is not an alert; drop the error role.
    if (typeof aja.el("draft-count").removeAttribute === "function") {
      aja.el("draft-count").removeAttribute("role");
    }
    aja.el("draft-count").textContent = n + " " + plural(n, "unsaved change", "unsaved changes");
    banner.hidden = false;
  }

  // discardDraft clears the draft from localStorage and resets the in-memory
  // state to the applied policy (bug 5).
  // showDraftError shows a check/parse error in the banner area: the banner
  // (its count line is the role="alert") with a fixed sentence plus the server's message,
  // so a bad draft is never silent.
  function showDraftError(errors) {
    const banner = aja.el("draft-banner");
    if (!banner) {
      return;
    }
    // the invalid-draft message is announced once: the count line
    // inside the banner is the one live region (below). The banner itself
    // must not be an alert too, or a screen reader says the error twice.
    if (typeof banner.removeAttribute === "function") {
      banner.removeAttribute("role");
    }
    // Only the first message is shown; the rest stay in the check's own
    // error list, so the banner does not grow to a sentence per error.
    const errs = (errors || []).filter((e) => (e && e.message) || e !== "");
    const first = errs.length
      ? (errs[0] && errs[0].message) || String(errs[0])
      : "could not check the policy";
    // the invalid-draft message on draft-count gets role="alert".
    if (typeof aja.el("draft-count").setAttribute === "function") {
      aja.el("draft-count").setAttribute("role", "alert");
    }
    aja.el("draft-count").textContent =
      errs.length > 1
        ? "Your unsaved changes have " +
          errs.length +
          " problems. The first: " +
          first +
          ". Fix them in Policy text, or Discard changes."
        : "Your unsaved changes have a problem: " +
          first +
          ". Fix it in Policy text, or Discard changes.";
    banner.hidden = false;
  }

  // closeReview hides the Review card and clears what it shows. Propose goes
  // disabled and the one-line summary and the result line are emptied, so a
  // draft that was thrown away can never be proposed.
  function closeReview() {
    const review = aja.el("review");
    if (review) {
      review.hidden = true;
    }
    ["review-summary", "review-diff", "review-errors"].forEach((id) => {
      const node = aja.el(id);
      if (node) {
        clearChildren(node);
      }
    });
    const diff = aja.el("review-diff");
    if (diff) {
      diff.hidden = true;
    }
    const errors = aja.el("review-errors");
    if (errors) {
      errors.hidden = true;
    }
    const summary = aja.el("propose-summary");
    if (summary) {
      summary.value = "";
    }
    const result = aja.el("propose-result");
    if (result) {
      clearChildren(result);
      result.hidden = true;
      result.className = "result";
    }
    const btn = aja.el("propose-btn");
    if (btn) {
      btn.disabled = true;
      btn.hidden = false;
    }
  }

  // discardDraft also closes the Review card.
  function discardDraft() {
    closeReview();
    try {
      localStorage.removeItem(draftKey());
    } catch {
      // localStorage unavailable: the in-memory reset below still applies.
    }
    if (draft) {
      draft.model = JSON.parse(JSON.stringify(currentModel || { groups: [], rules: [] }));
      draft.text = draft.base_text;
      draft.dirtyModel = false;
    }
    closeForm();
    const ta = aja.el("edit-text");
    if (ta) {
      ta.value = draft ? draft.text : "";
    }
    renderReadonly();
    updateBanner();
  }

  // ---------------------------------------------------------------------------
  // Model helpers (the JSON model is the policy.Policy shape of /api/policy).

  function findGroup(m, name) {
    for (let i = 0; i < (m.groups || []).length; i++) {
      if (m.groups[i].name === name) {
        return m.groups[i];
      }
    }
    return null;
  }

  function findRule(m, name) {
    for (let i = 0; i < (m.rules || []).length; i++) {
      if (m.rules[i].name === name) {
        return m.rules[i];
      }
    }
    return null;
  }

  // teamNameValid is true when s matches the policy group-name rule.
  function teamNameValid(s) {
    return /^[a-z0-9][a-z0-9_-]{0,31}$/.test(s);
  }

  function mutateModel(f) {
    if (!draft) {
      return;
    }
    f(draft.model);
    // Form edits live in the model, not in the text the Review and Propose
    // paths read; mark the model dirty so they convert it first (via
    // /api/policy/check) before proceeding.
    draft.dirtyModel = true;
    recordChange();
  }

  // settingsBlock parses the settings block of a policy text. It returns
  // {start, end, attrs}: the line of the block's "settings {" and of its
  // closing brace, and its attributes as {name, value}, the value being the
  // raw text after the "=" (a list that spills over several lines is kept
  // whole). It returns null when the text has no settings block.
  function settingsBlock(text) {
    const lines = String(text || "").split("\n");
    let start = -1;
    let end = -1;
    let i;
    for (i = 0; i < lines.length; i++) {
      if (start < 0) {
        if (/^settings[ \t]*\{[ \t]*$/.test(lines[i])) {
          start = i;
        }
        continue;
      }
      if (/^\}[ \t]*$/.test(lines[i])) {
        end = i;
        break;
      }
    }
    if (start < 0 || end < 0) {
      return null;
    }
    const attrs = [];
    for (i = start + 1; i < end; i++) {
      const m = /^([ \t]*)([a-z_]+)[ \t]*=[ \t]*(.*)$/.exec(lines[i]);
      if (!m) {
        continue;
      }
      let value = m[3];
      if (value.charAt(0) === "[") {
        // A list that spills over several lines: keep it whole.
        const parts = [value];
        while (parts[parts.length - 1].indexOf("]") === -1 && i + 1 < end) {
          i++;
          parts.push(lines[i]);
        }
        value = parts.join("\n");
      }
      attrs.push({ name: m[2], value });
    }
    return { start, end, attrs };
  }

  // settingsAttr returns the attribute with the given name, or null.
  function settingsAttr(block, name) {
    if (!block) {
      return null;
    }
    for (let i = 0; i < block.attrs.length; i++) {
      if (block.attrs[i].name === name) {
        return block.attrs[i];
      }
    }
    return null;
  }

  // renderSettingsBlock renders the settings block in the canonical form:
  // the attributes in the order they are given, with the "=" aligned.
  function renderSettingsBlock(attrs) {
    let maxLen = 0;
    let i;
    for (i = 0; i < attrs.length; i++) {
      if (attrs[i].name.length > maxLen) {
        maxLen = attrs[i].name.length;
      }
    }
    const out = ["settings {"];
    for (i = 0; i < attrs.length; i++) {
      let pad = "";
      for (let j = attrs[i].name.length; j < maxLen; j++) {
        pad += " ";
      }
      out.push("  " + attrs[i].name + pad + " = " + attrs[i].value);
    }
    out.push("}");
    return out.join("\n");
  }

  // changedSettings returns the settings the person changed in the draft's
  // model: the keys whose value differs from the applied policy's model.
  function changedSettings(model, applied) {
    const out = {};
    if (!applied) {
      // Nothing to compare with: keep the applied policy's settings.
      return out;
    }
    const m = model && model.settings ? model.settings : {};
    const a = applied.settings ? applied.settings : {};
    const keys = {};
    let k;
    for (k in m) {
      if (Object.prototype.hasOwnProperty.call(m, k)) {
        keys[k] = true;
      }
    }
    for (k in a) {
      if (Object.prototype.hasOwnProperty.call(a, k)) {
        keys[k] = true;
      }
    }
    for (k in keys) {
      if (!Object.prototype.hasOwnProperty.call(keys, k)) {
        continue;
      }
      if (JSON.stringify(m[k]) !== JSON.stringify(a[k])) {
        out[k] = true;
      }
    }
    return out;
  }

  // mergeSettings keeps the settings of the applied policy in the text the
  // server built from the draft's model. The server's model-to-text step
  // writes only the settings it knows (policy_approvers, policy_approvals,
  // approval_window), so two_person — and any other setting the file
  // carries — would be dropped, and a dropped "two_person = false" turns
  // the two-person rule on again: the proposer could
  // not approve their own policy change any more, and with one policy
  // approver nobody could. Every setting of the applied policy is kept
  // unless the person changed it in the draft's model.
  function mergeSettings(baseText, newText, model, applied) {
    const base = settingsBlock(baseText);
    if (!base) {
      // The applied policy has no settings block: there is nothing to keep.
      return newText;
    }
    const changed = changedSettings(model, applied);
    const next = settingsBlock(newText);
    const attrs = [];
    let i;
    for (i = 0; i < base.attrs.length; i++) {
      const attr = base.attrs[i];
      if (changed[attr.name]) {
        // The person changed this setting: the text the server built from
        // the draft's model is the one that counts.
        const n = settingsAttr(next, attr.name);
        if (n) {
          attrs.push(n);
        }
        continue;
      }
      attrs.push(attr);
    }
    if (next) {
      // A setting the draft's model has and the applied policy did not.
      for (i = 0; i < next.attrs.length; i++) {
        if (!settingsAttr(base, next.attrs[i].name)) {
          attrs.push(next.attrs[i]);
        }
      }
    }
    if (attrs.length === 0) {
      return newText;
    }
    return replaceSettingsBlock(newText, next, renderSettingsBlock(attrs));
  }

  // replaceSettingsBlock puts the rendered settings block into the text,
  // where the block it replaces was (or, when the text has none, before
  // the first rule).
  function replaceSettingsBlock(text, next, block) {
    const lines = String(text).split("\n");
    if (next) {
      lines.splice(next.start, next.end - next.start + 1, block);
      return lines.join("\n");
    }
    let at = lines.length;
    for (let i = 0; i < lines.length; i++) {
      if (/^rule[ \t]/.test(lines[i])) {
        at = i;
        break;
      }
    }
    if (at > 0 && lines[at - 1] !== "") {
      lines.splice(at, 0, "");
      at++;
    }
    lines.splice(at, 0, block);
    return lines.join("\n");
  }

  // syncModelToText converts draft.model to the canonical text (via
  // /api/policy/check with the model body) when draft.dirtyModel is set.
  // ok: cb(text, summary) with the canonical text and the new policy's
  // summary; on error: cb(errors) and the draft stays dirty. It returns
  // true while the conversion is in flight, false when there is nothing to
  // convert.
  function syncModelToText(ok, err) {
    if (draft && draft.dirtyModel) {
      fetch("/api/policy/check", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Aja": "1" },
        body: JSON.stringify({ model: draft.model }),
      })
        .then((res) => {
          return res.json();
        })
        .then((out) => {
          if (out && out.ok) {
            // The server's model-to-text step writes the settings it knows
            // and drops the rest (two_person among them): the applied
            // policy's settings are put back here, so a form edit changes
            // the rules and nothing else.
            const text = mergeSettings(draft.base_text, out.text, draft.model, currentModel);
            draft.text = text;
            draft.dirtyModel = false;
            saveDraft();
            ok(text, out.summary || []);
          } else {
            err(out && out.errors ? out.errors : []);
          }
        })
        .catch((e) => {
          err([{ line: 0, col: 0, message: "Could not check the policy: " + e }]);
        });
      return true;
    }
    return false;
  }

  // ---------------------------------------------------------------------------
  // Read-only view (everyone).

  function renderReadonly() {
    const model = currentModel || {};
    const summary = currentSummary || [];

    // The Teams and Rules sections are rendered only when their elements
    // exist on the current page (access.js is shared by /teams and /rules).
    const teamsEl = aja.el("teams-list");
    if (teamsEl) {
      removeSkeletons(teamsEl);
      while (teamsEl.firstChild) {
        teamsEl.removeChild(teamsEl.firstChild);
      }
      const groups = model.groups || [];
      if (groups.length === 0) {
        const p = document.createElement("p");
        p.className = "empty";
        p.textContent =
          "No teams yet. Teams group people; a team is what a rule's approvers refers to.";
        teamsEl.appendChild(p);
      }
      const teamsTable = groups.length ? teamTable() : null;
      for (let i = 0; i < groups.length; i++) {
        const g = groups[i];
        let line = "";
        // When the team has a description, the generated sentence
        // ("Team admins (...) has members gracie.") is dropped: the
        // description and the people column already say it.
        if (!g.description) {
          for (let s = 0; s < summary.length; s++) {
            if (
              summary[s].indexOf("Team " + g.name + " ") === 0 ||
              summary[s] === "Team " + g.name + "."
            ) {
              line = summary[s];
              break;
            }
          }
        }
        // The team Edit button is hidden and shown exactly when the rule Edit
        // buttons are; teamRow captures the team per row (bug 3: a shared
        // loop variable opened the last team on every Edit).
        const tc = teamRow(g, line);
        if (isApprover()) {
          tc.editBtn.hidden = false;
          tc.row.classList.add("clickable");
        }
        teamsTable.tbody.appendChild(tc.row);
      }
      if (teamsTable) {
        teamsEl.appendChild(teamsTable.wrap);
      }
    }

    const rulesEl = aja.el("rules-list-access");
    if (!rulesEl) {
      return; // No Rules section on this page (e.g. /teams); teams were rendered above.
    }
    while (rulesEl.firstChild) {
      rulesEl.removeChild(rulesEl.firstChild);
    }
    const rules = model.rules || [];
    if (rules.length === 0) {
      const ep = document.createElement("p");
      ep.className = "empty";
      ep.textContent =
        "No rules yet. A rule decides which agents may request a kind of access, and who must approve it.";
      rulesEl.appendChild(ep);
    }
    let denyIdx = 0;
    let approveIdx = 0;
    const table = rules.length ? ruleTable() : null;
    for (let j = 0; j < rules.length; j++) {
      const rj = rules[j];
      let sentence = "";
      if (rj.decision === "deny") {
        sentence = ruleSummaryLine(summary, rj, denyIdx);
        denyIdx++;
      } else {
        sentence = ruleSummaryLine(summary, rj, approveIdx);
        approveIdx++;
      }
      const rc = ruleRow(rj, sentence);
      if (isApprover()) {
        rc.editBtn.hidden = false;
        rc.row.classList.add("clickable");
      }
      table.tbody.appendChild(rc.row);
    }
    if (table) {
      rulesEl.appendChild(table.wrap);
    }
  }

  // ---------------------------------------------------------------------------
  // Form controls (build the draft).

  // newControlId returns a fresh id for a form control ("f-<n>"); the
  // label is linked to it via label.htmlFor (screen readers, clicking the
  // label).
  function newControlId() {
    fieldId++;
    return "f-" + fieldId;
  }

  function fieldRow(labelText, control) {
    const row = document.createElement("div");
    row.className = "form-row";
    const label = document.createElement("label");
    label.className = "muted small";
    label.textContent = labelText;
    label.htmlFor = newControlId();
    control.id = label.htmlFor;
    row.appendChild(label);
    row.appendChild(control);
    return row;
  }

  function textInput(value, maxlength) {
    const i = document.createElement("input");
    i.type = "text";
    i.autocomplete = "off";
    if (value) {
      i.value = value;
    }
    if (maxlength) {
      i.maxLength = maxlength;
    }
    return i;
  }

  function checkboxRow(labelText, checked, onChange) {
    const label = document.createElement("label");
    label.className = "check-row";
    const c = document.createElement("input");
    c.type = "checkbox";
    c.checked = !!checked;
    c.addEventListener("change", () => {
      onChange(c.checked);
    });
    label.appendChild(c);
    label.appendChild(document.createTextNode(labelText));
    return label;
  }

  function chipList(existing, onAdd, onRemove, placeholder, onInput, onBeforeAdd) {
    const wrap = document.createElement("div");
    wrap.className = "chips";
    const list = document.createElement("div");
    list.className = "chip-list";
    function render() {
      while (list.firstChild) {
        list.removeChild(list.firstChild);
      }
      for (let i = 0; i < existing.length; i++) {
        (function (name) {
          const chip = document.createElement("span");
          chip.className = "member-chip";
          chip.textContent = name;
          const x = document.createElement("button");
          x.type = "button";
          x.className = "chip-x";
          x.textContent = "\u00d7";
          x.setAttribute("aria-label", "Remove " + name);
          x.addEventListener("click", () => {
            onRemove(name);
            render();
          });
          chip.appendChild(x);
          list.appendChild(chip);
        })(existing[i]);
      }
      if (existing.length === 0) {
        const empty = document.createElement("span");
        empty.className = "muted small";
        empty.textContent = placeholder || "None yet";
        list.appendChild(empty);
      }
    }
    render();
    const addRow = document.createElement("div");
    addRow.className = "chip-add";
    const input = textInput(null, 64);
    if (placeholder) {
      input.placeholder = placeholder;
    }
    if (onInput) {
      onInput(input);
    }
    const add = document.createElement("button");
    add.type = "button";
    add.textContent = "Add";
    add.addEventListener("click", () => {
      const v = input.value.trim();
      if (v && existing.indexOf(v) === -1) {
        // The typed Add commits the team name first (same as the quick-add
        // buttons) so it works before the Name field has lost focus; when the
        // name is empty or invalid, onBeforeAdd shows the existing name error
        // and the add is skipped.
        if (onBeforeAdd && !onBeforeAdd()) {
          return;
        }
        onAdd(v);
        input.value = "";
        render();
      }
    });
    addRow.appendChild(input);
    addRow.appendChild(add);
    const outer = document.createElement("div");
    outer.appendChild(list);
    outer.appendChild(addRow);
    return outer;
  }

  // ---------------------------------------------------------------------------
  // Team form.

  function openTeamForm(groupName) {
    if (draft) {
      draft.dirtyModel = syncModelToText(
        () => {
          openTeamForm(groupName);
        },
        (errors) => {
          // The form cannot be filled from a model the server rejects;
          // show the error in the banner so it is never silent.
          showDraftError(errors);
        },
      );
      if (draft && draft.dirtyModel) {
        return;
      }
    }
    const form = aja.el("form");
    form.hidden = false;
    aja.el("form-title").textContent = groupName ? "Edit team " + groupName : "New team";
    const body = aja.el("form-body");
    while (body.firstChild) {
      body.removeChild(body.firstChild);
    }
    const actions = aja.el("form-actions");
    while (actions.firstChild) {
      actions.removeChild(actions.firstChild);
    }

    // A team that exists in the draft is an existing team (its name input is
    // read-only), even when the form was re-opened with a blank name.
    const existingGroup = draft ? findGroup(draft.model, groupName) : null;
    const isNew = !groupName && !existingGroup;
    // createByForm is the name this form created in the draft; commitName
    // reuses that group instead of treating it as a duplicate.
    let createByForm = null;
    const nameInput = textInput(groupName || (existingGroup ? existingGroup.name : ""), 32);
    nameInput.placeholder = "team-name";
    if (!isNew) {
      // Renaming a team is out of scope; the name is fixed for an existing team.
      nameInput.readOnly = true;
    }
    const nameError = document.createElement("p");
    nameError.className = "muted small";
    nameError.hidden = true;
    function setNameError(text) {
      if (text) {
        nameError.textContent = text;
        nameError.hidden = false;
      } else {
        nameError.textContent = "";
        nameError.hidden = true;
      }
    }
    const nameRow = fieldRow("Name", nameInput);
    nameRow.appendChild(nameError);
    body.appendChild(nameRow);

    const existing = findGroup(draft.model, groupName) || { description: "", members: [] };
    const descInput = textInput(existing.description || "", 120);
    descInput.placeholder = "What is this team for?";
    const descApply = function () {
      const g = findGroup(draft.model, nameInput.value.trim() || groupName);
      if (!g) {
        // The group does not exist in the draft yet: the description is
        // picked up when the group is created (by the name listener or the
        // first member).
        return;
      }
      mutateModel((m) => {
        const gg = findGroup(m, g.name);
        if (!gg) {
          return;
        }
        const d = descInput.value.trim();
        if (d) {
          gg.description = d;
        } else {
          delete gg.description;
        }
      });
    };
    // "input" so a change registers as it is typed (Review appears at once);
    // "change" stays for a value set without typing.
    descInput.addEventListener("input", descApply);
    descInput.addEventListener("change", descApply);
    body.appendChild(fieldRow("Description", descInput));

    if (isNew) {
      // A valid new name creates the group immediately (with the description
      // as typed); an invalid or taken name shows an inline error.
      nameInput.addEventListener("change", () => {
        const nm = nameInput.value.trim();
        if (!nm) {
          setNameError("");
          return;
        }
        if (!teamNameValid(nm)) {
          setNameError("Use lowercase letters, digits, - or _");
          return;
        }
        let used = false;
        const m0 = draft.model.groups || [];
        for (let i = 0; i < m0.length; i++) {
          if (m0[i].name === nm) {
            used = true;
            break;
          }
        }
        if (used) {
          setNameError("A team with this name already exists");
          return;
        }
        setNameError("");
        mutateModel((m) => {
          if (findGroup(m, nm)) {
            return;
          }
          const g = { name: nm, members: [] };
          const d = descInput.value.trim();
          if (d) {
            g.description = d;
          }
          (m.groups = m.groups || []).push(g);
          createByForm = nm;
        });
      });
    }

    // commitName commits the current Name field value into the draft (the
    // same way the name's change handler does) so quick-add and typed adds
    // work before the field has lost focus. It returns true when the group
    // exists afterwards; an empty or invalid name shows the existing name
    // error instead of silently doing nothing.
    function commitName() {
      if (!isNew) {
        return findGroup(draft.model, nameInput.value.trim() || groupName) !== null;
      }
      const nm = nameInput.value.trim();
      if (!nm) {
        setNameError("Give the team a name first");
        return false;
      }
      if (!teamNameValid(nm)) {
        setNameError("Use lowercase letters, digits, - or _");
        return false;
      }
      if (createByForm !== nm) {
        const m0 = draft.model.groups || [];
        for (let i = 0; i < m0.length; i++) {
          if (m0[i].name === nm) {
            setNameError("A team with this name already exists");
            return false;
          }
        }
      }
      setNameError("");
      mutateModel((m) => {
        if (!findGroup(m, nm)) {
          const g = { name: nm, members: [] };
          const d = descInput.value.trim();
          if (d) {
            g.description = d;
          }
          (m.groups = m.groups || []).push(g);
        }
      });
      createByForm = nm;
      return findGroup(draft.model, nm) !== null;
    }

    // addMember appends a member to the group named by the Name field (the
    // group must exist first; the chip list's Add and the quick-add buttons
    // commit the name via commitName before calling this).
    const addMember = function (name) {
      const nm2 = nameInput.value.trim() || groupName;
      mutateModel((m) => {
        const g = findGroup(m, nm2);
        if (!g) {
          return;
        }
        g.members = g.members || [];
        if (g.members.indexOf(name) === -1) {
          g.members.push(name);
        }
      });
    };
    // addAgent appends an agent to the group named by the Name field (same
    // as addMember, for the group's agents array).
    const addAgent = function (name) {
      const nm2 = nameInput.value.trim() || groupName;
      mutateModel((m) => {
        const g = findGroup(m, nm2);
        if (!g) {
          return;
        }
        g.agents = g.agents || [];
        if (g.agents.indexOf(name) === -1) {
          g.agents.push(name);
        }
      });
    };

    // Members: chips; add from known people or type a new name. The chip
    // list is rendered from the draft on every change (bug 4: chips added
    // with Add never rendered), and each chip carries a × that removes the
    // member from the draft.
    const memberWrap = document.createElement("div");
    memberWrap.className = "form-row";
    const mLabel = document.createElement("label");
    mLabel.className = "muted small";
    mLabel.textContent = "Members";
    const memberList = document.createElement("div");
    memberList.className = "chip-list";
    memberWrap.appendChild(mLabel);
    function renderMemberChips() {
      const g = findGroup(draft.model, nameInput.value.trim() || groupName);
      const members = g ? g.members || [] : [];
      while (memberList.firstChild) {
        memberList.removeChild(memberList.firstChild);
      }
      for (let i = 0; i < members.length; i++) {
        (function (name) {
          const chip = document.createElement("span");
          chip.className = "member-chip";
          chip.textContent = name;
          const x = document.createElement("button");
          x.type = "button";
          x.className = "chip-x";
          x.textContent = "\u00d7";
          x.setAttribute("aria-label", "Remove " + name);
          x.addEventListener("click", () => {
            mutateModel((m) => {
              const gg = findGroup(m, nameInput.value.trim() || groupName);
              if (gg) {
                gg.members = (gg.members || []).filter((z) => {
                  return z !== name;
                });
              }
            });
            renderMemberChips();
            renderAgentChips();
          });
          chip.appendChild(x);
          memberList.appendChild(chip);
        })(members[i]);
      }
      if (members.length === 0) {
        const empty = document.createElement("span");
        empty.className = "muted small";
        empty.textContent = "None yet";
        memberList.appendChild(empty);
      }
    }
    renderMemberChips();
    memberWrap.appendChild(memberList);

    const memberAddRow = document.createElement("div");
    memberAddRow.className = "chip-add";
    const memberInput = textInput(null, 64);
    memberInput.placeholder = "type a name";
    memberInput.id = newControlId();
    mLabel.htmlFor = memberInput.id;
    memberInput.addEventListener("change", () => {
      const v = memberInput.value.trim();
      const g = findGroup(draft.model, nameInput.value.trim() || groupName);
      if (v && commitName() && (!g || (g.members || []).indexOf(v) === -1)) {
        addMember(v);
        memberInput.value = "";
        renderMemberChips();
      }
    });
    const memberAdd = document.createElement("button");
    memberAdd.type = "button";
    memberAdd.textContent = "Add";
    memberAdd.addEventListener("click", () => {
      const v = memberInput.value.trim();
      if (v && commitName()) {
        const g = findGroup(draft.model, nameInput.value.trim() || groupName);
        if (!g || (g.members || []).indexOf(v) === -1) {
          addMember(v);
          memberInput.value = "";
          renderMemberChips();
        }
      }
    });
    memberAddRow.appendChild(memberInput);
    memberAddRow.appendChild(memberAdd);
    memberWrap.appendChild(memberAddRow);

    // Quick-add known people not already members.
    const suggestions = document.createElement("div");
    suggestions.className = "muted small";
    suggestions.textContent = "Known people: ";
    const notYet = peopleNames.filter((p) => {
      return (existing.members || []).indexOf(p) === -1;
    });
    for (let k = 0; k < notYet.length; k++) {
      (function (p) {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "chip-x";
        b.textContent = "+ " + p;
        // Keep focus in the Name field: blurring it commits the name and shows the
        // unsaved-changes bar, which can land under the pointer and swallow the click.
        b.addEventListener("mousedown", (e) => {
          e.preventDefault();
        });
        b.addEventListener("click", () => {
          if (!commitName()) {
            return;
          }
          let reOpen = null;
          const nm = nameInput.value.trim() || groupName;
          mutateModel((m) => {
            const g = findGroup(m, nm);
            if (!g) {
              return;
            }
            g.members = g.members || [];
            if (g.members.indexOf(p) === -1) {
              g.members.push(p);
            }
            reOpen = g.name;
          });
          if (reOpen) {
            openTeamForm(reOpen);
          } else {
            renderMemberChips();
            renderAgentChips();
          }
        });
        suggestions.appendChild(b);
      })(notYet[k]);
    }
    if (notYet.length > 0) {
      memberWrap.appendChild(suggestions);
    }
    body.appendChild(memberWrap);

    // Agents: chips; suggestions are the configured agents that have an
    // approver_key (GET /api/catalog approver_agents). Read and write the
    // group's agents array in the draft model, exactly like the members
    // input. Rendered from the draft on every
    // change, with a × on each chip (bug 4).
    const agentWrap = document.createElement("div");
    agentWrap.className = "form-row";
    const aLabel = document.createElement("label");
    aLabel.className = "muted small";
    aLabel.textContent = "Agents";
    const agentList2 = document.createElement("div");
    agentList2.className = "chip-list";
    agentWrap.appendChild(aLabel);
    function renderAgentChips() {
      const g = findGroup(draft.model, nameInput.value.trim() || groupName);
      const agents = g ? g.agents || [] : [];
      while (agentList2.firstChild) {
        agentList2.removeChild(agentList2.firstChild);
      }
      for (let i = 0; i < agents.length; i++) {
        (function (name) {
          const chip = document.createElement("span");
          chip.className = "member-chip";
          chip.appendChild(document.createTextNode(name));
          const tag = document.createElement("span");
          tag.className = "chip chip-agent";
          tag.textContent = "agent";
          chip.appendChild(tag);
          const x = document.createElement("button");
          x.type = "button";
          x.className = "chip-x";
          x.textContent = "\u00d7";
          x.setAttribute("aria-label", "Remove " + name);
          x.addEventListener("click", () => {
            mutateModel((m) => {
              const gg = findGroup(m, nameInput.value.trim() || groupName);
              if (gg) {
                gg.agents = (gg.agents || []).filter((z) => {
                  return z !== name;
                });
              }
            });
            renderAgentChips();
            renderMemberChips();
          });
          chip.appendChild(x);
          agentList2.appendChild(chip);
        })(agents[i]);
      }
      if (agents.length === 0) {
        const empty = document.createElement("span");
        empty.className = "muted small";
        empty.textContent = "None yet";
        agentList2.appendChild(empty);
      }
    }
    renderAgentChips();
    agentWrap.appendChild(agentList2);

    const agentAddRow = document.createElement("div");
    agentAddRow.className = "chip-add";
    const agentInput = textInput(null, 64);
    agentInput.placeholder = "type an agent name";
    agentInput.id = newControlId();
    aLabel.htmlFor = agentInput.id;
    agentInput.addEventListener("change", () => {
      const v = agentInput.value.trim();
      const g = findGroup(draft.model, nameInput.value.trim() || groupName);
      if (v && commitName() && (!g || (g.agents || []).indexOf(v) === -1)) {
        addAgent(v);
        agentInput.value = "";
        renderAgentChips();
      }
    });
    const agentAdd = document.createElement("button");
    agentAdd.type = "button";
    agentAdd.textContent = "Add";
    agentAdd.addEventListener("click", () => {
      const v = agentInput.value.trim();
      if (v && commitName()) {
        const g = findGroup(draft.model, nameInput.value.trim() || groupName);
        if (!g || (g.agents || []).indexOf(v) === -1) {
          addAgent(v);
          agentInput.value = "";
          renderAgentChips();
        }
      }
    });
    agentAddRow.appendChild(agentInput);
    agentAddRow.appendChild(agentAdd);
    agentWrap.appendChild(agentAddRow);

    // Quick-add approver agents not already in the group.
    const agentSuggestions = document.createElement("div");
    agentSuggestions.className = "muted small";
    agentSuggestions.textContent = "Known agents: ";
    const knownAgents = catalog ? catalog.approver_agents || [] : [];
    const agentsNotYet = knownAgents.filter((p) => {
      return (existing.agents || []).indexOf(p) === -1;
    });
    for (let k2 = 0; k2 < agentsNotYet.length; k2++) {
      (function (p) {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "chip-x";
        b.textContent = "+ " + p;
        // Keep focus in the Name field: blurring it commits the name and shows the
        // unsaved-changes bar, which can land under the pointer and swallow the click.
        b.addEventListener("mousedown", (e) => {
          e.preventDefault();
        });
        b.addEventListener("click", () => {
          if (!commitName()) {
            return;
          }
          let reOpen = null;
          const nm = nameInput.value.trim() || groupName;
          mutateModel((m) => {
            const g = findGroup(m, nm);
            if (!g) {
              return;
            }
            g.agents = g.agents || [];
            if (g.agents.indexOf(p) === -1) {
              g.agents.push(p);
            }
            reOpen = g.name;
          });
          if (reOpen) {
            openTeamForm(reOpen);
          } else {
            renderAgentChips();
            renderMemberChips();
          }
        });
        agentSuggestions.appendChild(b);
      })(agentsNotYet[k2]);
    }
    if (agentsNotYet.length > 0) {
      agentWrap.appendChild(agentSuggestions);
    }
    body.appendChild(agentWrap);

    if (!isNew) {
      const del = document.createElement("button");
      del.type = "button";
      del.className = "danger";
      // A team that does not exist in the applied policy (only in this
      // draft) cannot be deleted, only discarded: say so.
      const inApplied = currentModel && findGroup(currentModel, groupName);
      del.textContent = inApplied ? "Delete team" : "Undo changes to this team";
      del.addEventListener("click", () => {
        mutateModel((m) => {
          m.groups = (m.groups || []).filter((g) => {
            return g.name !== groupName;
          });
        });
        closeForm();
        renderReadonly();
      });
      actions.appendChild(del);
    }
    // "Undo changes to this team" restores the team as it
    // was when the form opened, then closes the form. It is always present
    // ("Delete team" deletes an applied team; this one restores it).
    const undo = document.createElement("button");
    undo.type = "button";
    undo.textContent = "Undo changes to this team";
    undo.addEventListener("click", () => {
      const applied = currentModel && findGroup(currentModel, groupName);
      mutateModel((m) => {
        m.groups = (m.groups || []).filter((g) => {
          return g.name !== groupName;
        });
        if (applied) {
          m.groups.push(JSON.parse(JSON.stringify(applied)));
        }
      });
      // recompute the draft against the applied policy; if undo left
      // no differences, clear the draft (like Discard, without the confirm
      // step) so the banner hides instead of showing "1 unsaved change".
      if (draft) {
        draft.dirtyModel = false;
        saveDraft();
      }
      updateBanner();
      if (draft && unsavedCount() === 0 && draft.text === draft.base_text) {
        try {
          localStorage.removeItem(draftKey());
        } catch {
          // localStorage unavailable: the in-memory reset below still applies.
        }
        if (draft) {
          draft.model = JSON.parse(JSON.stringify(currentModel || { groups: [], rules: [] }));
          draft.text = draft.base_text;
          draft.dirtyModel = false;
        }
        updateBanner();
      }
      closeForm();
      renderReadonly();
    });
    actions.appendChild(undo);
    // Done closes the form; the form's changes are already in the draft (they
    // go in on every field change).
    const done = document.createElement("button");
    done.type = "button";
    done.className = "primary";
    done.textContent = "Done";
    done.addEventListener("click", () => {
      closeForm();
    });
    actions.appendChild(done);

    form.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  // ---------------------------------------------------------------------------
  // Rule form.

  function openRuleForm(ruleName) {
    if (draft) {
      draft.dirtyModel = syncModelToText(
        () => {
          openRuleForm(ruleName);
        },
        (errors) => {
          // The form cannot be filled from a model the server rejects;
          // show the error in the banner so it is never silent.
          showDraftError(errors);
        },
      );
      if (draft && draft.dirtyModel) {
        return;
      }
    }
    const form = aja.el("form");
    form.hidden = false;
    aja.el("form-title").textContent = ruleName ? "Edit rule " + ruleName : "New rule";
    const body = aja.el("form-body");
    while (body.firstChild) {
      body.removeChild(body.firstChild);
    }
    const actions = aja.el("form-actions");
    while (actions.firstChild) {
      actions.removeChild(actions.firstChild);
    }

    const isNew = !ruleName;
    const existing = findRule(draft.model, ruleName) || {};
    const nameInput = textInput(ruleName || "", 32);
    nameInput.placeholder = "rule-name";
    // Typing a name changes nothing in the model (the rule is created by its
    // first real field change), so it makes no draft and shows no banner.
    nameInput.addEventListener("input", updateBanner);
    body.appendChild(fieldRow("Name", nameInput));
    const currentName = function () {
      return nameInput.value.trim() || ruleName;
    };

    const descInput = textInput(existing.description || "", 120);
    descInput.placeholder = "What does this rule allow?";
    const descApply = function () {
      applyRule(currentName(), (r) => {
        r.description = descInput.value;
      });
    };
    descInput.addEventListener("input", descApply);
    descInput.addEventListener("change", descApply);
    body.appendChild(fieldRow("Description", descInput));

    // Decision: "Needs approval" (approve) / "Never allow" (deny).
    let decision = existing.decision === "deny" ? "deny" : "approve";
    const decisionWrap = document.createElement("div");
    decisionWrap.className = "form-row";
    const dLabel = document.createElement("label");
    dLabel.className = "muted small";
    dLabel.textContent = "Decision";
    decisionWrap.appendChild(dLabel);
    const radios = document.createElement("div");
    radios.className = "radio-row";
    radios.appendChild(
      checkboxRadio("Needs approval", "approve", decision === "approve", (on) => {
        if (on) {
          decision = "approve";
          applyRule(currentName(), (r) => {
            r.decision = "approve";
            if (formTTL > 0 && !r.max_ttl) {
              r.max_ttl = formTTL;
            }
          });
        }
      }),
    );
    radios.appendChild(
      checkboxRadio("Never allow", "deny", decision === "deny", (on) => {
        if (on) {
          decision = "deny";
          applyRule(currentName(), (r) => {
            r.decision = "deny";
            delete r.max_ttl;
          });
        }
      }),
    );
    decisionWrap.appendChild(radios);
    body.appendChild(decisionWrap);

    // Agents: "Any agent" and a combobox that adds the known agents.
    body.appendChild(buildAgents(existing.agents || [], currentName));

    // The kind of access: SSH or Kubernetes, one segmented control.
    const sshBlock = existing.ssh || null;
    const k8sBlock = existing.k8s || null;
    const awsBlock = existing.aws || null;
    const sshPanel = document.createElement("div");
    sshPanel.className = "tab-panel";
    const k8sPanel = document.createElement("div");
    k8sPanel.className = "tab-panel";
    const awsPanel = document.createElement("div");
    awsPanel.className = "tab-panel";
    body.appendChild(
      segmentedControl(
        "Kind of access",
        [
          { value: "ssh", label: "SSH" },
          { value: "k8s", label: "Kubernetes" },
          { value: "aws", label: "AWS" },
        ],
        awsBlock && !sshBlock && !k8sBlock ? "aws" : sshBlock || !k8sBlock ? "ssh" : "k8s",
        (kind) => {
          sshPanel.hidden = kind !== "ssh";
          k8sPanel.hidden = kind !== "k8s";
          awsPanel.hidden = kind !== "aws";
        },
      ),
    );
    body.appendChild(sshPanel);
    body.appendChild(k8sPanel);
    body.appendChild(awsPanel);

    buildSSHPanel(sshPanel, sshBlock, currentName);
    buildK8sPanel(k8sPanel, k8sBlock, currentName);
    buildAWSPanel(awsPanel, awsBlock, currentName);

    // Max duration (hidden on deny rules; the policy language forbids it).
    const durationWrap = buildDuration(existing.max_ttl || 0, currentName);
    if (decision === "deny") {
      durationWrap.hidden = true;
    }
    body.appendChild(durationWrap);

    // Approver teams; the approvals stepper's maximum follows them.
    const chosenApprovers = (existing.approvers || []).slice();
    const approvals = buildApprovals(existing.approvals || 1, currentName, chosenApprovers);
    body.appendChild(buildApprovers(chosenApprovers, currentName, () => approvals.refresh()));
    body.appendChild(approvals.el);

    // Optional reason rules of this rule: the pattern the request's reason
    // must match and the hint shown with it. An empty field leaves the
    // attribute out of the model.
    const reasonInput = textInput(existing.reason_pattern || "", 200);
    reasonInput.placeholder = "e.g. ^[A-Z]+-[0-9]+";
    const hintInput = textInput(existing.reason_hint || "", 200);
    hintInput.placeholder = "e.g. Name the ticket, like OPS-123";
    const reasonApply = function (key, input) {
      return function () {
        applyRule(currentName(), (r) => {
          if (input.value === "") {
            delete r[key];
          } else {
            r[key] = input.value;
          }
        });
      };
    };
    ["input", "change"].forEach((ev) => {
      reasonInput.addEventListener(ev, reasonApply("reason_pattern", reasonInput));
      hintInput.addEventListener(ev, reasonApply("reason_hint", hintInput));
    });
    body.appendChild(fieldRow("Reason must match", reasonInput));
    body.appendChild(fieldRow("Hint", hintInput));

    if (!isNew) {
      const del = document.createElement("button");
      del.type = "button";
      del.className = "danger";
      del.textContent = "Delete rule";
      del.addEventListener("click", () => {
        mutateModel((m) => {
          m.rules = (m.rules || []).filter((r) => {
            return r.name !== ruleName;
          });
        });
        closeForm();
        renderReadonly();
      });
      actions.appendChild(del);
    }

    form.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  // checkboxRadio is a radio-style row (a real radio input named "decision").
  function checkboxRadio(labelText, value, checked, onChange) {
    const label = document.createElement("label");
    label.className = "check-row";
    const c = document.createElement("input");
    c.type = "radio";
    c.name = "decision";
    c.value = value;
    c.checked = checked;
    c.addEventListener("change", () => {
      onChange(c.checked);
    });
    label.appendChild(c);
    label.appendChild(document.createTextNode(labelText));
    return label;
  }

  // segmentedControl builds a radio group of buttons: the chosen one is
  // filled, the arrow keys move the choice.
  function segmentedControl(labelText, options, chosen, onSelect) {
    const wrap = document.createElement("div");
    wrap.className = "form-row";
    const label = document.createElement("label");
    label.className = "muted small";
    label.textContent = labelText;
    wrap.appendChild(label);
    const group = document.createElement("div");
    group.className = "seg";
    group.setAttribute("role", "radiogroup");
    group.setAttribute("aria-label", labelText);
    const buttons = options.map((option) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "seg-btn";
      btn.setAttribute("role", "radio");
      btn.setAttribute("data-value", option.value);
      btn.textContent = option.label;
      group.appendChild(btn);
      return btn;
    });
    const select = (value, focus) => {
      buttons.forEach((btn) => {
        const on = btn.getAttribute("data-value") === value;
        btn.setAttribute("aria-checked", on ? "true" : "false");
        // Only the chosen button is in the tab order; the arrow keys move
        // the choice from there.
        btn.tabIndex = on ? 0 : -1;
        if (on && focus) {
          btn.focus();
        }
      });
      onSelect(value);
    };
    buttons.forEach((btn) => {
      btn.addEventListener("click", () => select(btn.getAttribute("data-value"), false));
    });
    group.addEventListener("keydown", (ev) => {
      const keys = ["ArrowRight", "ArrowDown", "ArrowLeft", "ArrowUp", "Home", "End"];
      if (keys.indexOf(ev.key) === -1) {
        return;
      }
      ev.preventDefault();
      const at = buttons.findIndex((btn) => btn.getAttribute("aria-checked") === "true");
      let next = at;
      if (ev.key === "Home") {
        next = 0;
      } else if (ev.key === "End") {
        next = buttons.length - 1;
      } else if (ev.key === "ArrowRight" || ev.key === "ArrowDown") {
        next = (at + 1) % buttons.length;
      } else {
        next = (at - 1 + buttons.length) % buttons.length;
      }
      select(buttons[next].getAttribute("data-value"), true);
    });
    wrap.appendChild(group);
    select(chosen, false);
    return wrap;
  }

  // buildAgents is the agents field: "Any agent" above a combobox that adds
  // the known agents as removable chips. "Any agent" disables the picker,
  // so the rule covers every agent.
  function buildAgents(existingAgents, currentName) {
    const wrap = document.createElement("div");
    wrap.className = "form-row";
    const label = document.createElement("label");
    label.className = "muted small";
    label.textContent = "Agents";
    wrap.appendChild(label);

    const known = catalog ? catalog.agents || [] : [];
    const knownLabels = ((catalog && catalog.labels) || []).map((l) => l.label);
    let anyAgent = existingAgents.length === 0 || existingAgents.indexOf("*") !== -1;
    let chosen = anyAgent ? [] : existingAgents.slice();

    const anyLabel = document.createElement("label");
    anyLabel.className = "check-row";
    const anyInput = document.createElement("input");
    anyInput.type = "checkbox";
    anyInput.checked = anyAgent;
    anyLabel.appendChild(anyInput);
    anyLabel.appendChild(document.createTextNode("Any agent"));
    wrap.appendChild(anyLabel);

    const picker = document.createElement("div");
    picker.className = "agent-picker";
    const chips = document.createElement("div");
    chips.className = "chip-list";
    const input = textInput(null, 64);
    input.placeholder = "Add an agent";
    input.disabled = anyAgent;
    input.id = newControlId();
    label.htmlFor = input.id;
    input.setAttribute("role", "combobox");
    input.setAttribute("aria-autocomplete", "list");
    input.setAttribute("aria-expanded", "false");
    const list = document.createElement("ul");
    list.className = "combo-list";
    list.setAttribute("role", "listbox");
    list.id = newControlId();
    input.setAttribute("aria-controls", list.id);
    picker.appendChild(chips);
    picker.appendChild(input);
    picker.appendChild(list);
    wrap.appendChild(picker);
    // One line per label in the list: who has it now, or that nobody does
    // yet (a rule may name a label before any agent has it; pools will give
    // agents labels later).
    const notes = document.createElement("div");
    notes.className = "muted small label-notes";
    wrap.appendChild(notes);
    const hint = document.createElement("p");
    hint.className = "muted small";
    hint.textContent =
      "To cover every agent that has a label, add label:name (for example label:ci). It follows the labels the agents have when they ask.";
    wrap.appendChild(hint);

    let options = [];
    let highlighted = -1;

    const writeModel = () => {
      // The policy has no empty agents list (the server refuses one: an
      // omitted list means every agent), so a picker with nothing in it
      // writes nothing.
      if (!anyAgent && chosen.length === 0) {
        return;
      }
      applyRule(currentName(), (r) => {
        r.agents = anyAgent ? ["*"] : chosen.slice();
      });
    };

    const renderNotes = () => {
      while (notes.firstChild) {
        notes.removeChild(notes.firstChild);
      }
      chosen.forEach((entry) => {
        const label = entryLabel(entry);
        if (!label) {
          return;
        }
        const ag = labelAgents(label);
        const line = document.createElement("div");
        line.className = "label-note";
        line.textContent = ag
          ? "agents labelled " + label + " (" + labelNowText(ag) + ")"
          : "No agent has this label yet: " + label + ".";
        notes.appendChild(line);
      });
    };

    const renderChips = () => {
      renderNotes();
      while (chips.firstChild) {
        chips.removeChild(chips.firstChild);
      }
      chosen.forEach((name) => {
        const chip = document.createElement("span");
        chip.className = "member-chip";
        chip.appendChild(document.createTextNode(name));
        const x = document.createElement("button");
        x.type = "button";
        x.className = "chip-x";
        x.textContent = "\u00d7";
        x.setAttribute("aria-label", "Remove " + name);
        x.addEventListener("click", () => removeAgent(name));
        chip.appendChild(x);
        chips.appendChild(chip);
      });
    };

    const renderOptions = () => {
      while (list.firstChild) {
        list.removeChild(list.firstChild);
      }
      options.forEach((name, i) => {
        const item = document.createElement("li");
        item.setAttribute("role", "option");
        item.id = list.id + "-option-" + i;
        item.setAttribute("aria-selected", i === highlighted ? "true" : "false");
        const lab = entryLabel(name);
        const ag = lab ? labelAgents(lab) : null;
        item.appendChild(
          document.createTextNode(
            lab && ag ? name + " (" + ag.length + (ag.length === 1 ? " agent)" : " agents)") : name,
          ),
        );
        item.addEventListener("click", () => addAgent(name));
        list.appendChild(item);
      });
      const open = options.length > 0 && !anyAgent;
      list.hidden = !open;
      input.setAttribute("aria-expanded", open ? "true" : "false");
      if (highlighted >= 0) {
        input.setAttribute("aria-activedescendant", list.id + "-option-" + highlighted);
      } else {
        input.removeAttribute("aria-activedescendant");
      }
    };

    const filterOptions = () => {
      const query = input.value.trim().toLowerCase();
      options = known.filter(
        (name) => chosen.indexOf(name) === -1 && name.toLowerCase().indexOf(query) === 0,
      );
      // The labels some agent has, and a label typed as label:name that no
      // agent has yet.
      knownLabels.forEach((l) => {
        const entry = LABEL_PREFIX + l;
        if (
          chosen.indexOf(entry) === -1 &&
          (entry.indexOf(query) === 0 || l.indexOf(query) === 0) &&
          query !== ""
        ) {
          options.push(entry);
        }
      });
      if (query.indexOf(LABEL_PREFIX) === 0) {
        const typed = query.slice(LABEL_PREFIX.length);
        if (LABEL_RE.test(typed) && chosen.indexOf(query) === -1 && options.indexOf(query) === -1) {
          options.push(query);
        }
      }
      highlighted = options.length > 0 ? 0 : -1;
      renderOptions();
    };

    const addAgent = (name) => {
      if (chosen.indexOf(name) !== -1) {
        return;
      }
      anyAgent = false;
      anyInput.checked = false;
      chosen.push(name);
      input.value = "";
      input.disabled = false;
      renderChips();
      filterOptions();
      writeModel();
    };

    const removeAgent = (name) => {
      chosen = chosen.filter((n) => n !== name);
      if (chosen.length === 0) {
        // A rule with no agent covers nobody: "Any agent" is the safer
        // reading, so it comes back.
        anyAgent = true;
        anyInput.checked = true;
      }
      input.disabled = anyAgent;
      renderChips();
      filterOptions();
      writeModel();
    };

    const moveHighlight = (step) => {
      if (options.length === 0) {
        return;
      }
      highlighted = (highlighted + step + options.length) % options.length;
      renderOptions();
    };

    anyInput.addEventListener("change", () => {
      anyAgent = anyInput.checked;
      if (anyAgent) {
        chosen = [];
      }
      input.disabled = anyAgent;
      renderChips();
      filterOptions();
      writeModel();
    });

    input.addEventListener("input", () => {
      filterOptions();
    });

    input.addEventListener("keydown", (ev) => {
      if (ev.key === "ArrowDown") {
        ev.preventDefault();
        if (options.length === 0) {
          filterOptions();
        }
        moveHighlight(1);
        return;
      }
      if (ev.key === "ArrowUp") {
        ev.preventDefault();
        moveHighlight(-1);
        return;
      }
      if (ev.key === "Enter") {
        if (highlighted >= 0 && options[highlighted]) {
          ev.preventDefault();
          addAgent(options[highlighted]);
        }
        return;
      }
      if (ev.key === "Escape") {
        list.hidden = true;
        input.setAttribute("aria-expanded", "false");
        return;
      }
      if (ev.key === "Backspace" && input.value === "" && chosen.length > 0) {
        removeAgent(chosen[chosen.length - 1]);
      }
    });

    input.disabled = anyAgent;
    renderChips();
    filterOptions();
    return wrap;
  }

  function applyRule(name, f) {
    if (!name) {
      return;
    }
    mutateModel((m) => {
      let r = findRule(m, name);
      if (!r) {
        // A new rule starts with the values the form shows: "Needs
        // approval" (the decision) and one approval (the "Approvals
        // needed" field). Without them the model has no approvals at all,
        // the text the server builds from it says "approvals = 0" and the
        // check fails with "approvals must be at least 1" — the form's own
        // fields were never touched.
        r = { name, decision: "approve", approvals: 1 };
        (m.rules = m.rules || []).push(r);
      }
      // The max duration the form shows is in the model from the first
      // change on (the select shows a value before it is ever touched).
      if (formTTL > 0 && r.decision !== "deny" && !r.max_ttl) {
        r.max_ttl = formTTL;
      }
      f(r);
    });
  }

  // markDirty marks the draft's model changed when the person types in the
  // input (the connector panels).
  function markDirty(input) {
    input.addEventListener("input", () => {
      if (draft) {
        draft.dirtyModel = true;
        recordChange();
      }
    });
  }

  // scopeList builds one list of the SSH scope: an "all" checkbox for "*"
  // and one checkbox per name from the catalog, sharing one list in the
  // rule. get returns the current list; set replaces it.
  function scopeList(labelText, allText, names, get, set, onSet) {
    const wrap = document.createElement("div");
    wrap.className = "form-row";
    const label = document.createElement("label");
    label.className = "muted small";
    label.textContent = labelText;
    wrap.appendChild(label);
    const listEl = document.createElement("div");
    listEl.className = "check-list";
    const allInput = document.createElement("input");
    allInput.type = "checkbox";
    const nameInputs = [];
    const apply = () => onSet(get().slice());
    // Entries with no checkbox (patterns, names not in the catalog) are kept
    // as they are: the pattern list below shows them.
    const others = () => get().filter((e) => !hasCheckbox(names, e));
    const setAll = (on) => {
      set((on ? ["*"] : []).concat(others()));
      apply();
    };
    const toggleName = (name, on) => {
      const cur = get();
      const idx = cur.indexOf(name);
      if (on && idx === -1) {
        cur.push(name);
      } else if (!on && idx !== -1) {
        cur.splice(idx, 1);
      }
      set(cur);
      apply();
    };
    const redraw = () => {
      const cur = get();
      const all = cur.indexOf("*") !== -1;
      allInput.checked = all;
      allInput.disabled = false;
      for (let i = 0; i < nameInputs.length; i++) {
        nameInputs[i].input.checked = all || cur.indexOf(nameInputs[i].name) !== -1;
        nameInputs[i].input.disabled = all;
      }
    };
    const allRow = document.createElement("label");
    allRow.className = "check-row";
    allRow.appendChild(allInput);
    allRow.appendChild(document.createTextNode(allText));
    allInput.addEventListener("change", () => {
      setAll(allInput.checked);
      redraw();
    });
    listEl.appendChild(allRow);
    for (let i = 0; i < names.length; i++) {
      (function (name) {
        const row = document.createElement("label");
        row.className = "check-row";
        const input = document.createElement("input");
        input.type = "checkbox";
        input.addEventListener("change", () => {
          if (allInput.checked) {
            return; // the host is covered by "*": the box cannot be used
          }
          toggleName(name, input.checked);
        });
        row.appendChild(input);
        row.appendChild(document.createTextNode(name));
        nameInputs.push({ name, input });
        listEl.appendChild(row);
      })(names[i]);
    }
    if (names.length === 0) {
      const empty = document.createElement("span");
      empty.className = "muted small";
      empty.textContent = "No hosts are configured on the server.";
      listEl.appendChild(empty);
    }
    wrap.appendChild(listEl);
    redraw();
    return { wrap, redraw };
  }

  // hasCheckbox: the entry is shown as a checkbox in a scope list ("*" is the
  // "all" box, the rest are the catalog's names).
  function hasCheckbox(names, e) {
    return e === "*" || names.indexOf(e) !== -1;
  }

  // joinOr renders a short list of names: one as-is, more with "or" before
  // the last.
  function joinOr(names) {
    if (names.length === 0) {
      return "";
    }
    if (names.length === 1) {
      return names[0];
    }
    return names.slice(0, -1).join(", ") + " or " + names[names.length - 1];
  }

  // sshScopeSummary is the sentence under the hosts and logins lists: the
  // logins, then "on", then the hosts, each side in words ("*" reads "any")
  // and the pattern entries as written.
  function sshScopeSummary(hosts, logins) {
    const side = (list, anyWord) => {
      const stars = list.filter((e) => e === "*");
      const rest = list.filter((e) => e !== "*");
      const parts = rest.slice();
      if (stars.length !== 0) {
        parts.unshift(anyWord);
      }
      return joinOr(parts);
    };
    if (hosts.length === 0 || logins.length === 0) {
      return { text: "Pick at least one host and one login.", error: true };
    }
    const l = side(logins, "any login");
    const h = side(hosts, "any host");
    let text = (l ? l + " on " : "") + (h ? h : "") + ".";
    // The wildcard word is capitalised at the start of the sentence.
    if (text.indexOf("any login") === 0) {
      text = "Any" + text.slice(3);
    } else if (text.indexOf("any host") === 0) {
      text = "Any" + text.slice(3);
    }
    return { text, error: false };
  }

  // buildSSHPanel fills the SSH tab: the hosts and logins lists, the
  // host/login pattern lists, the commands list (with * help), and the
  // full-shell toggle with its warning.
  function buildSSHPanel(panel, ssh, currentName) {
    let checkedHosts = (ssh && ssh.hosts) || [];
    let checkedLogins = (ssh && ssh.logins) || [];

    const hosts = catalog ? catalog.hosts || [] : [];
    const hostNames = hosts.map((h) => h.name);
    const loginSet = {};
    for (let h = 0; h < hosts.length; h++) {
      const logins = hosts[h].logins || [];
      for (let li = 0; li < logins.length; li++) {
        loginSet[logins[li]] = true;
      }
    }
    const loginNames = Object.keys(loginSet).sort();

    // Summary sentence under the lists.
    const summaryEl = document.createElement("p");
    summaryEl.id = "ssh-scope-summary";
    summaryEl.className = "muted small";
    const updateSummary = () => {
      const s = sshScopeSummary(checkedHosts, checkedLogins);
      summaryEl.textContent = s.text;
      summaryEl.className = s.error ? "error small" : "muted small";
    };

    // Hosts and logins, side by side.
    const scope = document.createElement("div");
    scope.className = "ssh-scope";
    const hostsList = scopeList(
      "Hosts",
      "All hosts",
      hostNames,
      () => checkedHosts,
      (v) => {
        checkedHosts = v;
      },
      (v) => {
        applyRule(currentName(), (r) => {
          r.ssh = r.ssh || {};
          r.ssh.hosts = v;
        });
        updateSummary();
      },
    );
    const loginsList = scopeList(
      "Logins",
      "Any login",
      loginNames,
      () => checkedLogins,
      (v) => {
        checkedLogins = v;
      },
      (v) => {
        applyRule(currentName(), (r) => {
          r.ssh = r.ssh || {};
          r.ssh.logins = v;
        });
        updateSummary();
      },
    );
    scope.appendChild(hostsList.wrap);
    scope.appendChild(loginsList.wrap);
    scope.appendChild(summaryEl);
    panel.appendChild(scope);
    updateSummary();

    // Host / login patterns, behind the pattern lists' own labels. Each list
    // shows only the entries without a checkbox; a change keeps the ticked
    // entries and replaces the rest.
    const more = document.createElement("details");
    const moreSummary = document.createElement("summary");
    moreSummary.textContent = "More options (patterns)";
    more.appendChild(moreSummary);
    const ticked = (list, names) => list.filter((e) => hasCheckbox(names, e));
    const unticked = (list, names) => list.filter((e) => !hasCheckbox(names, e));
    if (unticked(checkedHosts, hostNames).length || unticked(checkedLogins, loginNames).length) {
      more.open = true;
    }
    more.appendChild(
      patternList(
        "Host patterns",
        unticked(checkedHosts, hostNames),
        (v) => {
          checkedHosts = ticked(checkedHosts, hostNames).concat(v);
          v = checkedHosts.slice();
          applyRule(currentName(), (r) => {
            r.ssh = r.ssh || {};
            r.ssh.hosts = v;
          });
          updateSummary();
          hostsList.redraw();
        },
        "Patterns like web* match host names.",
        "web*",
        markDirty,
      ),
    );
    more.appendChild(
      patternList(
        "Login patterns",
        unticked(checkedLogins, loginNames),
        (v) => {
          checkedLogins = ticked(checkedLogins, loginNames).concat(v);
          v = checkedLogins.slice();
          applyRule(currentName(), (r) => {
            r.ssh = r.ssh || {};
            r.ssh.logins = v;
          });
          updateSummary();
          loginsList.redraw();
        },
        "Patterns like deploy* match login names.",
        "deploy*",
        markDirty,
      ),
    );
    panel.appendChild(more);

    // Commands (list with * help).
    panel.appendChild(
      patternList(
        "Commands",
        (ssh && ssh.commands) || [],
        (v) => {
          applyRule(currentName(), (r) => {
            r.ssh = r.ssh || {};
            r.ssh.commands = v;
          });
        },
        "Allowed commands. * is a wildcard (e.g. sudo systemctl restart *). Leave empty when a full shell is allowed.",
        "sudo systemctl restart *",
        markDirty,
      ),
    );

    // Full-shell toggle with a warning.
    let fullShell = !!(ssh && ssh.full_shell);
    const fsWrap = document.createElement("div");
    fsWrap.className = "form-row";
    const fsLabel = document.createElement("label");
    fsLabel.className = "muted small";
    fsLabel.textContent = "Full shell";
    fsWrap.appendChild(fsLabel);
    const warn = document.createElement("p");
    warn.className = "warn";
    warn.textContent =
      "Warning: a full shell can run any command on the host, not just the listed ones.";
    warn.hidden = !fullShell;
    fsWrap.appendChild(
      checkboxRow("Allow a full interactive shell", fullShell, (on) => {
        fullShell = on;
        warn.hidden = !on;
        applyRule(currentName(), (r) => {
          r.ssh = r.ssh || {};
          r.ssh.full_shell = on;
        });
      }),
    );
    fsWrap.appendChild(warn);
    panel.appendChild(fsWrap);
  }

  // buildK8sPanel fills the Kubernetes tab: cluster select, namespace /
  // resource / verb checkboxes, and name patterns.
  function buildK8sPanel(panel, k8s, currentName) {
    let k8sCluster = (k8s && k8s.cluster) || "";
    let k8sNamespaces = (k8s && k8s.namespaces) || [];
    let k8sResources = (k8s && k8s.resources) || [];
    let k8sVerbs = (k8s && k8s.verbs) || [];
    let k8sNames = (k8s && k8s.names) || [];
    const clusters = catalog ? catalog.clusters || [] : [];

    function clusterObj() {
      for (let i = 0; i < clusters.length; i++) {
        if (clusters[i].name === k8sCluster) {
          return clusters[i];
        }
      }
      return null;
    }
    function setK8s() {
      applyRule(currentName(), (r) => {
        r.k8s = r.k8s || {};
        r.k8s.cluster = k8sCluster;
        r.k8s.namespaces = k8sNamespaces.slice();
        r.k8s.resources = k8sResources.slice();
        r.k8s.verbs = k8sVerbs.slice();
        r.k8s.names = k8sNames.slice();
      });
    }

    // Cluster select.
    const cw = document.createElement("div");
    cw.className = "form-row";
    const clLabel = document.createElement("label");
    clLabel.className = "muted small";
    clLabel.textContent = "Cluster";
    cw.appendChild(clLabel);
    const sel = document.createElement("select");
    const opt0 = document.createElement("option");
    opt0.value = "";
    opt0.textContent = "\u2014 select \u2014";
    sel.appendChild(opt0);
    for (let c = 0; c < clusters.length; c++) {
      const o = document.createElement("option");
      o.value = clusters[c].name;
      o.textContent = clusters[c].name;
      sel.appendChild(o);
    }
    sel.value = k8sCluster;
    sel.addEventListener("change", () => {
      k8sCluster = sel.value;
      k8sNamespaces = [];
      k8sResources = [];
      k8sVerbs = [];
      setK8s();
      buildNs();
      buildRes();
      buildVerbs();
    });
    cw.appendChild(sel);
    panel.appendChild(cw);

    // Namespaces.
    const nsWrap = document.createElement("div");
    nsWrap.className = "form-row";
    const nsLabel = document.createElement("label");
    nsLabel.className = "muted small";
    nsLabel.textContent = "Namespaces";
    nsWrap.appendChild(nsLabel);
    const nsList = document.createElement("div");
    nsList.className = "check-list";
    function buildNs() {
      while (nsList.firstChild) {
        nsList.removeChild(nsList.firstChild);
      }
      const cl = clusterObj();
      if (!cl) {
        const none = document.createElement("span");
        none.className = "muted small";
        none.textContent = "Select a cluster first.";
        nsList.appendChild(none);
        return;
      }
      const nsNames = Object.keys(cl.namespaces || {}).sort();
      for (let j = 0; j < nsNames.length; j++) {
        (function (ns) {
          nsList.appendChild(
            checkboxRow(ns, k8sNamespaces.indexOf(ns) !== -1, (on) => {
              const idx = k8sNamespaces.indexOf(ns);
              if (on && idx === -1) {
                k8sNamespaces.push(ns);
              } else if (!on && idx !== -1) {
                k8sNamespaces.splice(idx, 1);
              }
              setK8s();
            }),
          );
        })(nsNames[j]);
      }
    }
    buildNs();
    nsWrap.appendChild(nsList);
    panel.appendChild(nsWrap);

    // Resources.
    const resWrap = document.createElement("div");
    resWrap.className = "form-row";
    const resLabel = document.createElement("label");
    resLabel.className = "muted small";
    resLabel.textContent = "Resources";
    resWrap.appendChild(resLabel);
    const resList = document.createElement("div");
    resList.className = "check-list";
    function buildRes() {
      while (resList.firstChild) {
        resList.removeChild(resList.firstChild);
      }
      const cl = clusterObj();
      if (!cl) {
        const none = document.createElement("span");
        none.className = "muted small";
        none.textContent = "Select a cluster first.";
        resList.appendChild(none);
        return;
      }
      const nsNames = Object.keys(cl.namespaces || {}).sort();
      for (let j = 0; j < nsNames.length; j++) {
        const resMap = cl.namespaces[nsNames[j]] || {};
        const resNames = Object.keys(resMap).sort();
        for (let k = 0; k < resNames.length; k++) {
          (function (res) {
            resList.appendChild(
              checkboxRow(res, k8sResources.indexOf(res) !== -1, (on) => {
                const idx = k8sResources.indexOf(res);
                if (on && idx === -1) {
                  k8sResources.push(res);
                } else if (!on && idx !== -1) {
                  k8sResources.splice(idx, 1);
                }
                setK8s();
              }),
            );
          })(resNames[k]);
        }
      }
    }
    buildRes();
    resWrap.appendChild(resList);
    panel.appendChild(resWrap);

    // Verbs.
    const verbWrap = document.createElement("div");
    verbWrap.className = "form-row";
    const verbLabel = document.createElement("label");
    verbLabel.className = "muted small";
    verbLabel.textContent = "Verbs";
    verbWrap.appendChild(verbLabel);
    const verbList = document.createElement("div");
    verbList.className = "check-list";
    function buildVerbs() {
      while (verbList.firstChild) {
        verbList.removeChild(verbList.firstChild);
      }
      const cl = clusterObj();
      if (!cl) {
        const none = document.createElement("span");
        none.className = "muted small";
        none.textContent = "Select a cluster first.";
        verbList.appendChild(none);
        return;
      }
      const seen = {};
      const all = [];
      const nsNames = Object.keys(cl.namespaces || {}).sort();
      for (let j = 0; j < nsNames.length; j++) {
        const resMap = cl.namespaces[nsNames[j]] || {};
        const resNames = Object.keys(resMap).sort();
        for (let k = 0; k < resNames.length; k++) {
          const verbs = resMap[resNames[k]] || [];
          for (let v = 0; v < verbs.length; v++) {
            if (!seen[verbs[v]]) {
              seen[verbs[v]] = true;
              all.push(verbs[v]);
            }
          }
        }
      }
      for (let a = 0; a < all.length; a++) {
        (function (verb) {
          verbList.appendChild(
            checkboxRow(verb, k8sVerbs.indexOf(verb) !== -1, (on) => {
              const idx = k8sVerbs.indexOf(verb);
              if (on && idx === -1) {
                k8sVerbs.push(verb);
              } else if (!on && idx !== -1) {
                k8sVerbs.splice(idx, 1);
              }
              setK8s();
            }),
          );
        })(all[a]);
      }
    }
    buildVerbs();
    verbWrap.appendChild(verbList);
    panel.appendChild(verbWrap);

    // Name patterns.
    panel.appendChild(
      patternList(
        "Name patterns",
        k8sNames,
        (v) => {
          k8sNames = v;
          applyRule(currentName(), (r) => {
            r.k8s = r.k8s || {};
            r.k8s.names = v;
          });
        },
        "Resource name patterns (e.g. web-*). Leave empty to allow all names.",
        "web-*",
        markDirty,
      ),
    );
  }

  // buildAWSPanel fills the AWS tab: the account and role pickers (from the
  // catalog the page fetched) and the actions, resources and regions lists.
  // The block is written to the model as {account, role, actions,
  // resources, regions}; choosing AWS drops an SSH or Kubernetes block the
  // rule may still carry, because a rule has exactly one connector.
  function buildAWSPanel(panel, aws, currentName) {
    let account = (aws && aws.account) || "";
    let role = (aws && aws.role) || "";
    let actions = ((aws && aws.actions) || []).slice();
    let resources = ((aws && aws.resources) || []).slice();
    let regions = ((aws && aws.regions) || []).slice();
    const accounts = catalog ? catalog.aws || [] : [];

    function setAWS() {
      applyRule(currentName(), (r) => {
        delete r.ssh;
        delete r.k8s;
        r.aws = r.aws || {};
        r.aws.account = account;
        r.aws.role = role;
        r.aws.actions = actions.slice();
        r.aws.resources = resources.slice();
        if (regions.length) {
          r.aws.regions = regions.slice();
        } else {
          delete r.aws.regions;
        }
      });
    }
    function rolesOf(name) {
      for (let i = 0; i < accounts.length; i++) {
        if (accounts[i].name === name) {
          return accounts[i].roles || [];
        }
      }
      return [];
    }
    function option(value, text) {
      const o = document.createElement("option");
      o.value = value;
      o.textContent = text;
      return o;
    }

    const aw = document.createElement("div");
    aw.className = "form-row";
    const aLabel = document.createElement("label");
    aLabel.className = "muted small";
    aLabel.textContent = "Account";
    aw.appendChild(aLabel);
    const accSel = document.createElement("select");
    accSel.appendChild(option("", "\u2014 select \u2014"));
    for (let a = 0; a < accounts.length; a++) {
      accSel.appendChild(option(accounts[a].name, accounts[a].name));
    }
    accSel.value = account;
    aw.appendChild(accSel);
    panel.appendChild(aw);

    const rw = document.createElement("div");
    rw.className = "form-row";
    const rLabel = document.createElement("label");
    rLabel.className = "muted small";
    rLabel.textContent = "Role";
    rw.appendChild(rLabel);
    const roleSel = document.createElement("select");
    rw.appendChild(roleSel);
    panel.appendChild(rw);
    function buildRoles() {
      clearChildren(roleSel);
      roleSel.appendChild(option("", "\u2014 select \u2014"));
      const roles = rolesOf(account);
      for (let i = 0; i < roles.length; i++) {
        roleSel.appendChild(option(roles[i].name, roles[i].name));
      }
      roleSel.value = role;
    }
    buildRoles();
    accSel.addEventListener("change", () => {
      account = accSel.value;
      role = "";
      buildRoles();
      setAWS();
    });
    roleSel.addEventListener("change", () => {
      role = roleSel.value;
      setAWS();
    });

    panel.appendChild(
      patternList(
        "Actions",
        actions,
        (v) => {
          actions = v;
          setAWS();
        },
        "IAM actions as service:Action (e.g. s3:GetObject, s3:Get*). sts, iam and organizations can never be granted.",
        "s3:GetObject",
        markDirty,
      ),
    );
    panel.appendChild(
      patternList(
        "Resources",
        resources,
        (v) => {
          resources = v;
          setAWS();
        },
        "Resource ARNs; * stands for any text (e.g. arn:aws:s3:::my-bucket/*).",
        "arn:aws:s3:::my-bucket/*",
        markDirty,
      ),
    );
    panel.appendChild(
      patternList(
        "Regions",
        regions,
        (v) => {
          regions = v;
          setAWS();
        },
        "Optional. Leave empty to allow any region.",
        "eu-west-2",
        markDirty,
      ),
    );
  }

  // buildDuration is the max-duration control (15 min, 30 min, 1 h, 4 h,
  // custom). A new rule starts at 1 h (or the server ceiling when it is
  // lower and the form knows it); an existing rule starts at its current
  // max_ttl, offered as an extra option when the list has no value for it.
  function buildDuration(value, currentName) {
    const wrap = document.createElement("div");
    wrap.className = "form-row";
    const label = document.createElement("label");
    label.className = "muted small";
    label.textContent = "Max duration";
    wrap.appendChild(label);
    const sel = document.createElement("select");
    // The label names the select for assistive technology.
    label.htmlFor = newControlId();
    sel.id = label.htmlFor;
    let opts = [
      { value: "900", label: "15 min" },
      { value: "1800", label: "30 min" },
      { value: "3600", label: "1 h" },
      { value: "14400", label: "4 h" },
      { value: "custom", label: "Custom\u2026" },
    ];
    // The connector ceiling (the smaller of the SSH and Kubernetes ones the
    // catalog reports); 0 when the form does not know it.
    let ceil = 0;
    if (catalog && catalog.ttl_ceilings) {
      [catalog.ttl_ceilings.ssh, catalog.ttl_ceilings.k8s].forEach((c) => {
        if (c > 0 && (ceil === 0 || c < ceil)) {
          ceil = c;
        }
      });
    }
    if (ceil > 0) {
      opts = opts.filter((o) => {
        return o.value === "custom" || parseInt(o.value, 10) <= ceil;
      });
    }
    const has = function (v) {
      return opts.some((o) => {
        return parseInt(o.value, 10) === v;
      });
    };
    const customAt = opts.length - 1;
    if (value > 0) {
      if (!has(value)) {
        // The rule's own duration is not one of the fixed choices: offer it
        // so it is preselected.
        opts.splice(customAt, 0, {
          value: String(value),
          label: toDurationString(value) + " (current)",
        });
      }
    } else if (ceil > 0 && !has(ceil) && ceil < 14400) {
      opts.splice(customAt, 0, {
        value: String(ceil),
        label: toDurationString(ceil) + " (the server ceiling)",
      });
    }
    for (let j = 0; j < opts.length; j++) {
      const o = document.createElement("option");
      o.value = opts[j].value;
      o.textContent = opts[j].label;
      sel.appendChild(o);
    }
    let preselect;
    if (value > 0) {
      preselect = String(value);
    } else if (ceil > 0 && !has(3600)) {
      preselect = String(ceil);
    } else {
      preselect = "3600";
    }
    sel.value = preselect;
    formTTL = parseInt(preselect, 10) || 0;
    const custom = textInput(null, 8);
    custom.placeholder = "e.g. 90m";
    custom.hidden = true;
    function apply() {
      const v = sel.value;
      let secs;
      if (v === "custom") {
        secs = parseDuration(custom.value);
      } else {
        secs = parseInt(v, 10) || 0;
      }
      formTTL = secs;
      applyRule(currentName(), (r) => {
        if (r.decision !== "deny") {
          r.max_ttl = secs;
        }
      });
    }
    sel.addEventListener("change", () => {
      custom.hidden = sel.value !== "custom";
      if (sel.value === "custom") {
        custom.value = value ? toDurationString(value) : "";
      }
      apply();
    });
    custom.addEventListener("input", apply);
    wrap.appendChild(sel);
    wrap.appendChild(custom);
    return wrap;
  }

  function buildApprovers(existing, currentName, onChange) {
    const wrap = document.createElement("div");
    wrap.className = "form-row";
    const label = document.createElement("label");
    label.className = "muted small";
    label.textContent = "Approver teams";
    wrap.appendChild(label);
    const list = document.createElement("div");
    list.className = "check-list";
    const groups = (draft.model.groups || []).map((g) => {
      return g.name;
    });
    function render() {
      while (list.firstChild) {
        list.removeChild(list.firstChild);
      }
      for (let i = 0; i < groups.length; i++) {
        (function (g) {
          list.appendChild(
            checkboxRow(g, existing.indexOf(g) !== -1, (on) => {
              const idx = existing.indexOf(g);
              if (on && idx === -1) {
                existing.push(g);
              } else if (!on && idx !== -1) {
                existing.splice(idx, 1);
              }
              applyRule(currentName(), (r) => {
                r.approvers = existing.slice();
              });
              if (onChange) {
                onChange();
              }
            }),
          );
        })(groups[i]);
      }
      if (groups.length === 0) {
        const none = document.createElement("span");
        none.className = "muted small";
        none.textContent = "No teams yet \u2014 create a team first.";
        list.appendChild(none);
      }
    }
    render();
    wrap.appendChild(list);
    return wrap;
  }

  // approvalsMax is the most approvals a rule can ask for: the distinct
  // approvers of the chosen teams (their members and their agents), or 9
  // when that number is not known.
  function approvalsMax(groupNames) {
    const seen = {};
    let count = 0;
    const model = draft ? draft.model : null;
    for (const name of groupNames) {
      const group = model ? findGroup(model, name) : null;
      if (!group) {
        // A team that is not in the policy: the number is not known.
        return 9;
      }
      for (const member of group.members || []) {
        if (!seen[member]) {
          seen[member] = true;
          count++;
        }
      }
      for (const agent of group.agents || []) {
        const key = "agent:" + agent;
        if (!seen[key]) {
          seen[key] = true;
          count++;
        }
      }
    }
    return count > 0 ? count : 9;
  }

  // buildApprovals is the "Approvals needed" stepper: a minus button, the
  // number and a plus button. The number is at least 1 and at most the
  // number of distinct approvers of the chosen teams.
  function buildApprovals(existing, currentName, groupNames) {
    const wrap = document.createElement("div");
    wrap.className = "form-row";
    const label = document.createElement("label");
    label.className = "muted small";
    label.textContent = "Approvals needed";
    const input = document.createElement("input");
    input.type = "number";
    input.readOnly = true;
    input.min = "1";
    input.id = newControlId();
    label.htmlFor = input.id;
    wrap.appendChild(label);
    const box = document.createElement("div");
    box.className = "stepper";
    const minus = document.createElement("button");
    minus.type = "button";
    minus.className = "stepper-btn";
    minus.textContent = "\u2212";
    minus.setAttribute("aria-label", "One approval fewer");
    const plus = document.createElement("button");
    plus.type = "button";
    plus.className = "stepper-btn";
    plus.textContent = "+";
    plus.setAttribute("aria-label", "One approval more");
    box.appendChild(minus);
    box.appendChild(input);
    box.appendChild(plus);
    wrap.appendChild(box);

    let current = existing || 1;
    const setValue = (n, write) => {
      const max = approvalsMax(groupNames);
      const clamped = Math.min(Math.max(n, 1), max);
      const changed = clamped !== current;
      current = clamped;
      input.max = String(max);
      input.value = String(clamped);
      minus.disabled = clamped <= 1;
      plus.disabled = clamped >= max;
      if (write && changed) {
        applyRule(currentName(), (r) => {
          r.approvals = clamped;
        });
      }
    };
    minus.addEventListener("click", () => setValue(current - 1, true));
    plus.addEventListener("click", () => setValue(current + 1, true));
    setValue(current, false);
    return {
      el: wrap,
      // The maximum follows the chosen teams, so the number is clamped when
      // they change.
      refresh: () => setValue(current, true),
    };
  }

  // patternList is a small add/remove chip list for patterns (host, login,
  // command, name) with help text.
  function patternList(labelText, initial, onSet, helpText, placeholder, onInput) {
    const wrap = document.createElement("div");
    wrap.className = "form-row";
    const label = document.createElement("label");
    label.className = "muted small";
    label.textContent = labelText;
    wrap.appendChild(label);
    // chipList renders from this array, so it is changed in place.
    const arr = initial.slice();
    const outer = chipList(
      arr,
      (v) => {
        arr.push(v);
        onSet(arr.slice());
      },
      (v) => {
        const i = arr.indexOf(v);
        if (i !== -1) {
          arr.splice(i, 1);
        }
        onSet(arr.slice());
      },
      placeholder,
      onInput,
    );
    wrap.appendChild(outer);
    if (helpText) {
      const help = document.createElement("p");
      help.className = "muted small";
      help.textContent = helpText;
      wrap.appendChild(help);
    }
    return wrap;
  }

  function parseDuration(s) {
    s = (s || "").trim();
    const m = /^([1-9][0-9]{0,5})(s|m|h)$/.exec(s);
    if (!m) {
      return 0;
    }
    const n = parseInt(m[1], 10);
    if (m[2] === "s") {
      return n;
    }
    if (m[2] === "m") {
      return n * 60;
    }
    return n * 3600;
  }

  function toDurationString(secs) {
    if (secs % 3600 === 0) {
      return secs / 3600 + "h";
    }
    if (secs % 60 === 0) {
      return secs / 60 + "m";
    }
    return secs + "s";
  }

  function clearChildren(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function closeForm() {
    formTTL = 0;
    aja.el("form").hidden = true;
    clearChildren(aja.el("form-body"));
    clearChildren(aja.el("form-actions"));
  }

  // ---------------------------------------------------------------------------
  // Edit as text: Check + clickable line:col errors, then Review.

  function openEditAsText() {
    if (!isApprover()) {
      return;
    }
    aja.el("edit").hidden = false;
    aja.el("edit-title").textContent = "Edit as text";
    const ta = aja.el("edit-text");
    // The editor is ALWAYS filled when the tab opens: the draft's canonical
    // text when a draft exists, otherwise the applied policy text. It is
    // never left empty unless the policy text itself is empty.
    if (draft) {
      // When the forms were edited, the textarea must show the form edits:
      // convert the model to text first (the draft's text is the fallback
      // until the conversion arrives).
      ta.value = draft.text;
      draft.dirtyModel = syncModelToText(
        (text) => {
          ta.value = text;
        },
        () => {
          // The model does not check; keep the draft's text, which is the
          // current policy (or the last checked text) — never empty.
          ta.value = draft.text;
        },
      );
    } else {
      ta.value = currentCanonic || "";
    }
    const msg = aja.el("edit-errors");
    msg.hidden = true;
    msg.textContent = "";
    // The edit card opens in its own tab on /rules; only the old
    // /access page needed the scroll (it has no tab-edit element).
    if (!aja.el("tab-edit")) {
      aja.el("edit").scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }

  // showEditAsText shows the "Edit as text" card directly (on /rules it
  // is the Policy text tab, shown without a button to open it). Only the
  // approver view has the card; for everyone else the tab is not on the page.
  function showEditAsText() {
    if (!aja.el("edit")) {
      return;
    }
    openEditAsText();
  }

  // doCheck posts the current text to /api/policy/check and renders the errors
  // inline as "line:col message" (clicking one moves the cursor there). Empty
  // text is never sent (bug 1): it falls back to the draft's text, which is
  // the current policy.
  function doCheck() {
    const ta = aja.el("edit-text");
    const msg = aja.el("edit-errors");
    msg.hidden = false;
    msg.className = "muted small";
    while (msg.firstChild) {
      msg.removeChild(msg.firstChild);
    }
    msg.appendChild(document.createTextNode("Checking\u2026"));
    let textToCheck = ta.value;
    if (textToCheck.trim() === "" && draft) {
      textToCheck = draft.text;
    }
    checkText(textToCheck, (out) => {
      msg.className = out.ok ? "result" : "result error";
      while (msg.firstChild) {
        msg.removeChild(msg.firstChild);
      }
      if (out.ok) {
        const ok = document.createElement("span");
        ok.textContent = "OK \u2014 valid policy.";
        msg.appendChild(ok);
        if (draft) {
          draft.text = out.text;
          recordChange();
        }
        return;
      }
      // When the check call fails, show the server's error message (bug 1).
      if (out.message) {
        msg.appendChild(document.createTextNode(out.message));
        return;
      }
      const errs = out.errors || [];
      if (errs.length === 0) {
        const fe = document.createElement("div");
        fe.className = "err-line";
        fe.textContent = "The check could not be completed.";
        msg.appendChild(fe);
        return;
      }
      aja.errorList(msg, errs, (e) => {
        const line = document.createElement("div");
        line.className = "err-line";
        const pos = document.createElement("span");
        pos.className = "err-pos mono";
        const hasPos = !!(e.line || e.col);
        if (hasPos) {
          pos.textContent = e.line + ":" + e.col;
          pos.title = "Go to " + e.line + ":" + e.col;
          pos.addEventListener("click", () => {
            jumpTo(ta, e.line, e.col);
          });
        }
        const text = document.createElement("span");
        text.textContent = (hasPos ? " " : "") + e.message;
        if (hasPos) {
          line.appendChild(pos);
        }
        line.appendChild(text);
        return line;
      });
    });
  }

  // checkText posts the text (or the model, when given) to /api/policy/check
  // and answers with the canonical text, the summary lines and the compiled
  // model of the checked policy: the model is what the change summary
  // compares, where the summary lines alone do not show a change.
  function checkText(text, cb, model) {
    fetch("/api/policy/check", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Aja": "1" },
      body: JSON.stringify(model !== undefined ? { model } : { text }),
    })
      .then((res) => {
        return res.json().then((j) => {
          // A non-2xx response (e.g. the 400 for an empty text) has no
          // structured error list; surface the server's error message and
          // keep it distinguishable from a policy error list (bug 1: show
          // the message, no diff).
          if (!res.ok) {
            return {
              ok: false,
              errors: null,
              message:
                (j && (j.error || j.message)) || "The check failed (HTTP " + res.status + ").",
            };
          }
          return j;
        });
      })
      .then(cb)
      .catch((e) => {
        cb({ ok: false, errors: null, message: "Could not check: " + e });
      });
  }

  // errPos is the "line:col " prefix of a policy error, or "" when the
  // error has no position (line and column both zero or missing).
  function errPos(e) {
    const l = (e && e.line) || 0;
    const c = (e && e.col) || 0;
    if (!l && !c) {
      return "";
    }
    return l + ":" + c + " ";
  }

  function jumpTo(ta, line, col) {
    const lines = ta.value.split("\n");
    let idx = 0;
    for (let i = 0; i < line - 1 && i < lines.length; i++) {
      idx += lines[i].length + 1;
    }
    const c = Math.min(Math.max(col - 1, 0), lines[line - 1] ? lines[line - 1].length : 0);
    idx += c;
    try {
      ta.focus();
      ta.setSelectionRange(idx, idx);
    } catch {
      ta.focus();
    }
  }

  // ---------------------------------------------------------------------------
  // Review page: diff, plain-English summary, errors (disable Propose), a
  // one-line summary input, then Propose.

  // computeDiff produces [{op, text}] for base -> next (LCS line diff).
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

  function renderDiff(ops, diffEl) {
    while (diffEl.firstChild) {
      diffEl.removeChild(diffEl.firstChild);
    }
    for (let i = 0; i < ops.length; i++) {
      const d = document.createElement("div");
      d.className = "diff-line " + (ops[i].op === "+" ? "add" : ops[i].op === "-" ? "del" : "same");
      const marker = document.createElement("span");
      marker.className = "diff-marker";
      marker.textContent = ops[i].op === "+" ? "+" : ops[i].op === "-" ? "\u2212" : " ";
      const text = document.createElement("span");
      text.className = "mono";
      text.textContent = ops[i].text;
      d.appendChild(marker);
      d.appendChild(text);
      diffEl.appendChild(d);
    }
  }

  // openReview: the draft may be stale when the applied policy has moved on
  // (e.g. a change applied in another tab) — refresh from /api/policy first
  // (initDraft resets a stale draft and keeps a current one), then continue.
  function openReview() {
    fetch("/api/policy")
      .then((res) => {
        return res.json();
      })
      .then((policyData) => {
        initDraft(policyData);
        currentModel = policyData.model;
        currentSummary = policyData.summary;
        currentCanonic = policyData.canonical || policyData.text;
        currentText = policyData.text;
        renderReadonly();
        openReviewInner();
      })
      .catch((e) => {
        const msg = aja.el("review-errors");
        msg.hidden = false;
        msg.className = "result error";
        msg.textContent = "Could not load the policy: " + e;
        aja.el("propose-btn").disabled = true;
      });
  }

  // editorShowing is true when the Policy text editor is what the person is
  // looking at: the editor card (#edit) is not hidden and the tab that holds
  // it (#tab-edit) exists and is not hidden. The tab system hides the tab
  // panel, not the card inside it, so the card on its own says nothing: on
  // /rules the card is un-hidden when the page loads, whatever tab is on
  // screen.
  function editorShowing() {
    const edit = aja.el("edit");
    if (!edit || edit.hidden) {
      return false;
    }
    const tab = aja.el("tab-edit");
    if (!tab) {
      return false;
    }
    return !tab.hidden;
  }

  function openReviewInner() {
    const ta = aja.el("edit-text");
    const fromEditor = ta && editorShowing();
    let textToCheck = fromEditor ? ta.value : draft ? draft.text : "";
    const review = aja.el("review");
    review.hidden = false;
    aja.el("review-title").textContent = "Review";
    clearChildren(aja.el("review-summary"));
    clearChildren(aja.el("review-diff"));
    // When the policy file carries comments, the canonical form drops them;
    // say so. Show the note only once per Review visit (it stays visible
    // after the async check below fills the summary and diff).
    if (currentText !== currentCanonic) {
      const note = aja.el("review-note");
      if (note) {
        note.hidden = false;
      } else {
        const newNote = document.createElement("p");
        newNote.className = "muted small";
        newNote.id = "review-note";
        newNote.textContent =
          "Notes in the policy file (lines starting with #) will be removed when you save.";
        aja.el("review-title").insertAdjacentElement("afterend", newNote);
      }
    }
    const errorsEl = aja.el("review-errors");
    errorsEl.hidden = true;
    errorsEl.textContent = "";
    aja.el("propose-btn").disabled = true;
    aja.el("propose-result").hidden = true;
    review.scrollIntoView({ behavior: "smooth", block: "start" });

    if (!draft) {
      const p0 = document.createElement("p");
      p0.className = "muted small";
      p0.textContent =
        "No changes to review. Make a change in a form or in \u201cEdit as text\u201d, then come back.";
      aja.el("review-summary").appendChild(p0);
      return;
    }

    // Never send Check/Review with an empty text unless the user really
    // emptied it: fall back to the draft's text (the current policy, or the
    // last checked text) when the editor is empty (bug 1).
    if (textToCheck.trim() === "") {
      textToCheck = draft.text;
    }

    // when the editor was used, Review updates the draft and the
    // unsaved-changes banner exactly as Check does (draft.text = the checked
    // canonical text, recordChange) before it reviews.
    if (fromEditor) {
      checkText(textToCheck, (out) => {
        if (out.ok) {
          draft.text = out.text;
          recordChange();
        } else {
          renderReviewErrors(out.errors || [], out.message);
          aja.el("propose-btn").disabled = true;
          return;
        }
        reviewContinue(out.text);
      });
      return;
    }

    // When the text editor is hidden and the forms were edited, convert the
    // model to canonical text first; then continue exactly as today.
    if (!fromEditor && draft.dirtyModel) {
      draft.dirtyModel = syncModelToText(
        (text, summary) => {
          reviewModelChange(text, summary);
        },
        (errors) => {
          renderReviewErrors(errors);
          aja.el("propose-btn").disabled = true;
        },
      );
      if (draft.dirtyModel) {
        return;
      }
    }

    reviewContinue(textToCheck);
  }

  // reviewContinue reviews the (already checked, valid) text: the diff and
  // the plain-English summary, then Propose enabled.
  function reviewContinue(textToCheck) {
    if (textToCheck === draft.base_text) {
      const p = document.createElement("p");
      p.className = "muted small";
      p.textContent =
        "No changes to review. Make a change in a form or in \u201cEdit as text\u201d, then come back.";
      aja.el("review-summary").appendChild(p);
      return;
    }

    checkText(textToCheck, (out) => {
      if (out.ok) {
        const nextText = out.text;
        renderDiff(computeDiff(draft.base_text, nextText), aja.el("review-diff"));
        renderChangeSummary(out.model, aja.el("review-summary"));
        aja.el("propose-btn").disabled = false;
        aja.el("propose-btn").hidden = false;
      } else {
        // When the check call fails, show the server's error message and no
        // diff (bug 1): the diff element stays empty.
        renderReviewErrors(out.errors || [], out.message);
        aja.el("propose-btn").disabled = true;
      }
    });
  }

  // reviewModelChange continues openReview with the model's canonical text
  // already converted (draft.text is set and dirtyModel is false). summary is
  // the new policy's summary lines from the conversion check. The changed
  // model is the one the form edited (draft.model), against the base model.
  function reviewModelChange(text, summary) {
    if (text === draft.base_text) {
      const p = document.createElement("p");
      p.className = "muted small";
      p.textContent =
        "No changes to review. Make a change in a form or in \u201cEdit as text\u201d, then come back.";
      aja.el("review-summary").appendChild(p);
      return;
    }
    renderDiff(computeDiff(draft.base_text, text), aja.el("review-diff"));
    renderChangeSummary(draft.model, aja.el("review-summary"));
    aja.el("propose-btn").disabled = false;
    aja.el("propose-btn").hidden = false;
  }

  // renderReviewErrors shows a check error list in #review-errors and keeps
  // Propose disabled. When message is set (the check call itself failed, e.g.
  // a 400), only that message is shown (no diff is rendered by the caller).
  function renderReviewErrors(errs, message) {
    const errsEl = aja.el("review-errors");
    errsEl.hidden = false;
    errsEl.className = "result error";
    while (errsEl.firstChild) {
      errsEl.removeChild(errsEl.firstChild);
    }
    if (message) {
      errsEl.appendChild(document.createTextNode(message));
      const fix = document.createElement("p");
      fix.className = "muted small";
      fix.textContent = "Fix the errors before proposing.";
      errsEl.appendChild(fix);
      aja.el("propose-btn").disabled = true;
      return;
    }
    aja.errorList(errsEl, errs || [], (e) => {
      const errLine = document.createElement("div");
      errLine.className = "err-line";
      errLine.textContent = errPos(e) + e.message;
      return errLine;
    });
    const fix = document.createElement("p");
    fix.className = "muted small";
    fix.textContent = "Fix the errors before proposing.";
    errsEl.appendChild(fix);
    aja.el("propose-btn").disabled = true;
  }

  // renderChangeSummary shows only the change, one plain sentence per item:
  // added and removed rules (by name), changed rule attributes (the new
  // sentence of the rule), changed teams and changed settings (including
  // two_person and the default reason pattern, which the summary lines do
  // not carry). The compiled models are compared: baseModel is the current
  // policy's model, nextModel the compiled model of the checked text. The
  // server's check response carries nextModel (the compiled model of the
  // checked text); without it (a check that failed) the change cannot be
  // described, so nothing is rendered rather than a wrong list.
  // "No summary changes." is shown only when the models are equal apart
  // from descriptions; a description-only edit says "Descriptions changed."
  function renderChangeSummary(nextModel, summaryEl) {
    const baseModel = currentModel || {};
    if (!nextModel) {
      return;
    }
    const items = changeSummaryItems(baseModel, nextModel);
    renderSummaryItems(items, summaryEl);
  }

  function renderSummaryItems(items, summaryEl) {
    clearChildren(summaryEl);
    if (items.length === 0) {
      const p = document.createElement("p");
      p.className = "muted small";
      p.textContent = "No summary changes.";
      summaryEl.appendChild(p);
      return;
    }
    const ul = document.createElement("ul");
    ul.className = "summary-list";
    for (let k = 0; k < items.length; k++) {
      const li = document.createElement("li");
      li.textContent = items[k];
      ul.appendChild(li);
    }
    summaryEl.appendChild(ul);
  }

  // changeSummaryItems lists the change between two compiled policy models,
  // one plain sentence per item: rules and teams by name, changed rule
  // attributes as the rule's new summary sentence, and settings by name.
  function changeSummaryItems(baseModel, nextModel) {
    const items = [];
    const baseRules = byName(baseModel.rules || []);
    const nextRules = byName(nextModel.rules || []);
    const baseTeams = byName(baseModel.groups || []);
    const nextTeams = byName(nextModel.groups || []);

    (nextModel.rules || []).forEach((r) => {
      if (!baseRules[r.name]) {
        items.push('Adds the rule "' + r.name + '": ' + ruleAddedSentence(r));
      }
    });
    (baseModel.rules || []).forEach((r) => {
      if (!nextRules[r.name]) {
        items.push('Removes the rule "' + r.name + '".');
      }
    });
    (nextModel.rules || []).forEach((r) => {
      const b = baseRules[r.name];
      if (!b) {
        return;
      }
      if (JSON.stringify(r) !== JSON.stringify(b)) {
        if (ruleSameApartFromDescription(r, b)) {
          items.push("Descriptions changed.");
        } else {
          items.push('Changes the rule "' + r.name + '": ' + ruleChangedSentence(b, r));
        }
      }
    });
    (nextModel.groups || []).forEach((g) => {
      const b = baseTeams[g.name];
      if (!b) {
        items.push('Adds the team "' + g.name + '".');
      } else if (JSON.stringify(g) !== JSON.stringify(b)) {
        if (gDescriptionOnlyChange(g, b)) {
          items.push("Descriptions changed.");
        } else {
          items.push('Changes the team "' + g.name + '": ' + teamChangedSentence(b, g));
        }
      }
    });
    (baseModel.groups || []).forEach((g) => {
      if (!nextTeams[g.name]) {
        items.push('Removes the team "' + g.name + '".');
      }
    });

    const baseSettings = baseModel.settings || {};
    const nextSettings = nextModel.settings || {};
    const settingsItems = [];
    if (JSON.stringify(baseSettings) !== JSON.stringify(nextSettings)) {
      if (settingsOnlyDescriptionDiff(baseSettings, nextSettings)) {
        settingsItems.push("the description");
      } else {
        if (notEqual(baseSettings.policy_approvers, nextSettings.policy_approvers)) {
          settingsItems.push("policy_approvers");
        }
        if (notEqual(baseSettings.policy_approvals, nextSettings.policy_approvals)) {
          settingsItems.push("policy_approvals");
        }
        if (notEqual(baseSettings.approval_window, nextSettings.approval_window)) {
          settingsItems.push("approval_window");
        }
        if (notEqual(baseSettings.two_person, nextSettings.two_person)) {
          settingsItems.push("two_person");
        }
        if (notEqual(baseSettings.reason_pattern, nextSettings.reason_pattern)) {
          settingsItems.push("reason_pattern");
        }
        if (notEqual(baseSettings.reason_hint, nextSettings.reason_hint)) {
          settingsItems.push("reason_hint");
        }
      }
      if (settingsItems.length === 0) {
        // Name any other settings key that differs.
        const skeys = {};
        Object.keys(baseSettings)
          .concat(Object.keys(nextSettings))
          .forEach((k) => {
            skeys[k] = true;
          });
        Object.keys(skeys)
          .sort()
          .forEach((k) => {
            if (notEqual(baseSettings[k], nextSettings[k])) {
              settingsItems.push(k);
            }
          });
      }
      if (settingsItems.length === 0) {
        settingsItems.push("the settings");
      }
      items.push("Changes the settings: " + settingsItems.join(", ") + ".");
    }
    return items;
  }

  // teamChangedSentence names what differs between two versions of a team.
  function teamChangedSentence(b, g) {
    const parts = [];
    if (notEqual(b.members, g.members)) {
      parts.push("members " + listText(b.members) + " \u2192 " + listText(g.members));
    }
    if (notEqual(b.agents, g.agents)) {
      parts.push("agents " + listText(b.agents) + " \u2192 " + listText(g.agents));
    }
    if (notEqual(b.description, g.description)) {
      parts.push("the description");
    }
    if (parts.length === 0) {
      parts.push("the team");
    }
    return parts.join("; ") + ".";
  }

  // byName maps a list of named entries to their names.
  function byName(list) {
    const out = {};
    (list || []).forEach((e) => {
      out[e.name] = e;
    });
    return out;
  }

  function notEqual(a, b) {
    return JSON.stringify(a) !== JSON.stringify(b);
  }

  // ruleAddedSentence says what a new rule is: its description when it has
  // one, else its attributes.
  function ruleAddedSentence(r) {
    if (r.decision === "deny") {
      return "Never allowed.";
    }
    if (r.description) {
      return r.description + ".";
    }
    const parts = [];
    if (r.max_ttl) {
      parts.push("max duration " + toDurationString(r.max_ttl));
    }
    if (r.approvals) {
      parts.push(r.approvals + (r.approvals === 1 ? " approval" : " approvals"));
    }
    return parts.length ? parts.join(", ") + "." : "a new rule.";
  }

  // quoteOrNone shows a text value, or "none" when it is empty.
  function quoteOrNone(v) {
    return v ? String(v) : "none";
  }

  function notifyText(v) {
    return v === true ? "on" : v === false ? "off" : "default";
  }

  function listText(v) {
    return (v || []).length ? v.join(", ") : "none";
  }

  // ruleChangedSentence names the attributes that differ between two
  // versions of a rule, old value to new where it is short.
  function ruleChangedSentence(b, r) {
    const parts = [];
    if (notEqual(b.max_ttl, r.max_ttl)) {
      parts.push(
        "max duration " +
          (b.max_ttl ? toDurationString(b.max_ttl) : "none") +
          " \u2192 " +
          (r.max_ttl ? toDurationString(r.max_ttl) : "none"),
      );
    }
    if (b.decision !== r.decision) {
      parts.push("decision " + (b.decision || "approve") + " \u2192 " + (r.decision || "approve"));
    }
    if (notEqual(b.agents, r.agents)) {
      parts.push("agents " + agentsChangeText(b.agents) + " \u2192 " + agentsChangeText(r.agents));
    }
    if (notEqual(b.approvers, r.approvers)) {
      parts.push("approver teams " + listText(b.approvers) + " \u2192 " + listText(r.approvers));
    }
    if (notEqual(b.approvals, r.approvals)) {
      parts.push("approvals needed " + (b.approvals || 0) + " \u2192 " + (r.approvals || 0));
    }
    if (notEqual(b.ssh, r.ssh)) {
      parts.push("the SSH access");
    }
    if (notEqual(b.k8s, r.k8s)) {
      parts.push("the Kubernetes access");
    }
    if (notEqual(b.aws, r.aws)) {
      parts.push("the AWS access");
    }
    if (notEqual(b.description, r.description)) {
      parts.push("the description");
    }
    if (notEqual(b.reason_pattern, r.reason_pattern)) {
      parts.push(
        "reason pattern " +
          quoteOrNone(b.reason_pattern) +
          " \u2192 " +
          quoteOrNone(r.reason_pattern),
      );
    }
    if (notEqual(b.reason_hint, r.reason_hint)) {
      parts.push("hint " + quoteOrNone(b.reason_hint) + " \u2192 " + quoteOrNone(r.reason_hint));
    }
    if (notEqual(b.notify, r.notify)) {
      parts.push("notify " + notifyText(b.notify) + " \u2192 " + notifyText(r.notify));
    }
    // Any other field that differs is named by its key, never lumped under a
    // vague "other settings".
    const known = {
      name: 1,
      description: 1,
      decision: 1,
      agents: 1,
      ssh: 1,
      k8s: 1,
      aws: 1,
      max_ttl: 1,
      approvers: 1,
      approvals: 1,
      notify: 1,
      reason_pattern: 1,
      reason_hint: 1,
    };
    const keys = {};
    Object.keys(b || {})
      .concat(Object.keys(r || {}))
      .forEach((k) => {
        keys[k] = true;
      });
    Object.keys(keys)
      .sort()
      .forEach((k) => {
        if (!known[k] && notEqual(b[k], r[k])) {
          parts.push(k.replace(/_/g, " "));
        }
      });
    if (parts.length === 0) {
      parts.push("the rule");
    }
    return parts.join("; ") + ".";
  }

  // ruleSameApartFromDescription reports whether two rules differ only in
  // their description.
  function ruleSameApartFromDescription(a, b) {
    return JSON.stringify(without(a, "description")) === JSON.stringify(without(b, "description"));
  }

  function gDescriptionOnlyChange(a, b) {
    return JSON.stringify(without(a, "description")) === JSON.stringify(without(b, "description"));
  }

  // settingsOnlyDescriptionDiff reports whether the two settings objects
  // differ only in the description field.
  function settingsOnlyDescriptionDiff(a, b) {
    return JSON.stringify(without(a, "description")) === JSON.stringify(without(b, "description"));
  }

  function without(obj, key) {
    const out = {};
    Object.keys(obj || {}).forEach((k) => {
      if (k !== key) {
        out[k] = obj[k];
      }
    });
    return out;
  }

  function doPropose() {
    // A discarded draft closes the Review card; nothing is left to propose.
    const reviewCard = aja.el("review");
    if (reviewCard && reviewCard.hidden) {
      return;
    }
    const oneLine = aja.el("propose-summary").value.trim();
    if (!oneLine) {
      aja.el("propose-result").hidden = false;
      aja.el("propose-result").className = "result error";
      aja.el("propose-result").textContent = "Write a one-line summary of the change first.";
      return;
    }
    const btn = aja.el("propose-btn");
    btn.disabled = true;
    aja.el("propose-result").hidden = true;
    // When the text editor is hidden and the forms were edited, convert the
    // model to canonical text first (same as Review); then proceed with that
    // text.
    const ta = aja.el("edit-text");
    let fromEditor = ta && editorShowing();
    // Never propose an empty text unless the user really emptied it (bug 1).
    if (fromEditor && ta.value.trim() === "" && draft) {
      fromEditor = false;
    }
    if (!fromEditor && draft && draft.dirtyModel) {
      draft.dirtyModel = syncModelToText(
        () => {
          doProposeWithText(draft.text, oneLine, btn);
        },
        () => {
          // The model does not check: Propose stays disabled; the errors are
          // visible in the Review section.
          btn.disabled = true;
        },
      );
      if (draft && draft.dirtyModel) {
        return;
      }
    }
    doProposeWithText(fromEditor ? ta.value : draft ? draft.text : "", oneLine, btn);
  }

  // doProposeWithText posts text to /api/policy/proposals with the one-line
  // summary.
  function doProposeWithText(textToPropose, oneLine, btn) {
    fetch("/api/policy/proposals", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Aja": "1" },
      body: JSON.stringify({
        text: textToPropose,
        base_version: draft ? draft.base_version : null,
        summary: oneLine,
      }),
    })
      .then((res) => {
        return res.json().then((out) => {
          return { status: res.status, out };
        });
      })
      .then((r) => {
        if (r.status === 201) {
          onProposalCreated(r.out.id, oneLine);
        } else if (r.out.error === "reauth_required") {
          // Keep the button disabled: proposing needs a fresh sign-in (the
          // reauth message in the result links to it).
          const msg = aja.el("propose-result");
          while (msg.firstChild) {
            msg.removeChild(msg.firstChild);
          }
          msg.appendChild(reauthLink());
          msg.hidden = false;
          msg.className = "result error";
        } else {
          btn.disabled = false;
          const msg = aja.el("propose-result");
          msg.hidden = false;
          msg.className = "result error";
          msg.textContent = "";
          if (r.out.errors && r.out.errors.length > 0) {
            aja.errorList(msg, r.out.errors, (e) => {
              const d = document.createElement("div");
              d.className = "err-line";
              d.textContent = errPos(e) + e.message;
              return d;
            });
          } else if (r.out.error) {
            msg.textContent = friendlyErrorText(r.out.error);
          } else {
            msg.textContent = "Could not create the proposal.";
          }
        }
      })
      .catch((e) => {
        btn.disabled = false;
        aja.el("propose-result").hidden = false;
        aja.el("propose-result").className = "result error";
        aja.el("propose-result").textContent =
          "Could not create the proposal: " + friendlyErrorText(String(e));
      });
  }

  // onProposalCreated: the proposal was created; the editor goes back to
  // normal (the draft is discarded, the Review card closes) and the page
  // goes on to the proposal page, where a policy approver approves the
  // change with their passkey. The same for approvers and non-approvers.
  function onProposalCreated(id, oneLine) {
    resetAfterPropose();
    window.location.href = "/access/proposal/" + id;
  }

  // resetAfterPropose puts the editor back to normal after a proposal: the
  // one-line summary is cleared, the draft is discarded (the unsaved-changes
  // banner hides and the count goes to 0), the result line is emptied, the
  // Review card is closed and the Changes tab is shown (the new proposal is
  // in its list). The policy is reloaded, so the Rules and Policy text tabs
  // show the current policy, and the policy history list is reloaded, so a
  // change that was applied shows up as a new version straight away.
  // Propose is disabled again, exactly as on the first page load: it is
  // enabled again when there is a new change to review.
  function resetAfterPropose() {
    const summaryEl = aja.el("propose-summary");
    if (summaryEl) {
      summaryEl.value = "";
    }
    // The draft is discarded like "Discard changes" does.
    discardDraft();
    const result = aja.el("propose-result");
    if (result) {
      while (result.firstChild) {
        result.removeChild(result.firstChild);
      }
      result.textContent = "";
      result.hidden = true;
      result.className = "result";
    }
    // Close the Review card.
    const review = aja.el("review");
    if (review) {
      review.hidden = true;
    }
    const reviewSummary = aja.el("review-summary");
    if (reviewSummary) {
      clearChildren(reviewSummary);
    }
    const reviewDiff = aja.el("review-diff");
    if (reviewDiff) {
      clearChildren(reviewDiff);
      reviewDiff.hidden = true;
    }
    const reviewErrors = aja.el("review-errors");
    if (reviewErrors) {
      clearChildren(reviewErrors);
      reviewErrors.textContent = "";
      reviewErrors.hidden = true;
    }
    // Propose is disabled until there is a new change to review.
    const proposeBtn = aja.el("propose-btn");
    if (proposeBtn) {
      proposeBtn.disabled = true;
      proposeBtn.hidden = false;
    }
    // The new proposal is in the Changes tab's list.
    if (window.ajaTabs) {
      window.ajaTabs.select("changes");
    }
    loadProposals();
    reloadPolicy();
    // An applied change is a new policy version, so the history
    // list (policy_history.js renders it) is reloaded: the new version
    // shows up in the Changes tab without a page reload. The /teams page
    // has no history list, so the entry point may not be there.
    if (typeof window !== "undefined" && typeof window.ajaReloadPolicyHistory === "function") {
      window.ajaReloadPolicyHistory();
    }
  }

  function reloadPolicy() {
    fetch("/api/policy")
      .then((res) => {
        return res.json();
      })
      .then((data) => {
        initDraft(data);
        currentModel = data.model;
        currentSummary = data.summary;
        currentCanonic = data.canonical || data.text;
        currentText = data.text;
        renderReadonly();
      })
      .catch(aja.toastError);
  }

  // ---------------------------------------------------------------------------
  // Page init.

  function load() {
    if (!isApprover()) {
      // Read-only view (everyone): the cards are the API summary lines.
      loadPolicyForReadonly();
      return;
    }
    // Approver view: load the policy (draft source), the catalog (form fields)
    // and the people (member suggestions). The Teams section keeps its
    // skeleton placeholder until the policy arrives.
    loadDraft();
    const teamsEl = aja.el("teams-list");
    Promise.all([
      fetch("/api/policy").then((r) => {
        return r.json();
      }),
      fetch("/api/catalog").then((r) => {
        return r.json();
      }),
      fetch("/api/people").then((r) => {
        return r.json();
      }),
    ])
      .then((res) => {
        const policyData = res[0];
        catalog = res[1];
        people = res[2] || [];
        peopleNames = people.map((p) => {
          return p.person;
        });
        initDraft(policyData);
        currentModel = policyData.model;
        currentSummary = policyData.summary;
        currentCanonic = policyData.canonical || policyData.text;
        currentText = policyData.text;
        // loadDraft called updateBanner before currentModel was
        // set, and initDraft returns early when the draft's base_version
        // matches, so the banner is never recalculated. Call updateBanner
        // again now that currentModel is loaded.
        updateBanner();
        renderReadonly();
        const actions = aja.el("access-actions");
        if (actions) {
          actions.hidden = false;
        }
        // /rules: the Policy text tab shows the editor directly, and
        // the Changes tab lists the pending policy proposals.
        showEditAsText();
        loadProposals();
      })
      .catch((e) => {
        const teamsErr = aja.el("teams-error");
        if (teamsErr) {
          window.ajaShow(teamsErr, "Could not load the policy: " + e);
        }
        const rulesErr = aja.el("rules-error");
        if (rulesErr) {
          window.ajaShow(rulesErr, "Could not load the policy: " + e);
        }
        if (teamsEl) {
          removeSkeletons(teamsEl);
        }
      });
  }

  let people = [];

  // removeSkeletons removes the skeleton rows in container while
  // /api/policy loads (the Teams page shows the same placeholder the
  // Inbox uses).
  function removeSkeletons(container) {
    const rows = container.querySelectorAll(".skeleton-row");
    for (let i = 0; i < rows.length; i++) {
      rows[i].remove();
    }
  }

  function loadPolicyForReadonly() {
    fetch("/api/policy")
      .then((res) => {
        if (res.status === 401) {
          window.location.href = "/signin?next=/rules";
          return null;
        }
        return res.json();
      })
      .then((data) => {
        if (!data) {
          return;
        }
        currentModel = data.model || {};
        currentSummary = data.summary || [];
        renderReadonly();
      })
      .catch((e) => {
        const teamsErr = aja.el("teams-error");
        if (teamsErr) {
          window.ajaShow(teamsErr, "Could not load the policy: " + e);
        }
        const rulesErr = aja.el("rules-error");
        if (rulesErr) {
          window.ajaShow(rulesErr, "Could not load the policy: " + e);
        }
        const teamsEl = aja.el("teams-list");
        if (teamsEl) {
          removeSkeletons(teamsEl);
        }
      });
  }

  function wireButtons() {
    const newTeam = aja.el("new-team");
    if (newTeam) {
      newTeam.addEventListener("click", () => {
        // On /rules the teams tab is not present; navigate to /teams instead.
        if (aja.el("tab-rules") && !aja.el("tab-teams")) {
          window.location.href = "/teams";
          return;
        }
        openTeamForm("");
      });
    }
    const newRule = aja.el("new-rule");
    if (newRule) {
      newRule.addEventListener("click", () => {
        openRuleForm("");
      });
    }
    const editText = aja.el("edit-as-text");
    if (editText) {
      editText.addEventListener("click", () => {
        // On /rules the Policy text tab shows the editor; select it.
        if (aja.el("tab-edit") && window.ajaTabs) {
          window.ajaTabs.select("edit");
        }
        openEditAsText();
      });
    }
    const checkBtn = aja.el("check-btn");
    if (checkBtn) {
      checkBtn.addEventListener("click", doCheck);
    }
    const editReview = aja.el("edit-review-btn");
    if (editReview) {
      editReview.addEventListener("click", openReview);
    }
    const reviewBtn = aja.el("draft-review");
    if (reviewBtn) {
      reviewBtn.addEventListener("click", openReview);
    }
    // "Discard changes": a draft holds real edits, so the button turns in
    // place into "Discard changes? Yes / No" (the passkey Remove pattern; no
    // dialog). Yes discards, No restores the button.
    const discardBtn = aja.el("draft-discard");
    if (discardBtn) {
      const confirm = document.createElement("span");
      confirm.className = "confirm-inline";
      confirm.hidden = true;
      const q = document.createElement("span");
      q.textContent = "Discard changes?";
      const yes = document.createElement("button");
      yes.type = "button";
      yes.className = "danger";
      yes.id = "draft-discard-yes";
      yes.textContent = "Yes";
      const no = document.createElement("button");
      no.type = "button";
      no.id = "draft-discard-no";
      no.textContent = "No";
      confirm.appendChild(q);
      confirm.appendChild(no);
      confirm.appendChild(yes);
      // The confirm sits where the button is, so Review stays the last
      // button of the row.
      if (discardBtn.parentNode && discardBtn.parentNode.insertBefore) {
        discardBtn.parentNode.insertBefore(confirm, discardBtn.nextSibling);
      } else {
        (discardBtn.parentNode || aja.el("draft-banner")).appendChild(confirm);
      }
      const closeConfirm = function () {
        confirm.classList.remove("show");
        confirm.hidden = true;
        discardBtn.hidden = false;
      };
      discardBtn.addEventListener("click", () => {
        discardBtn.hidden = true;
        confirm.hidden = false;
        confirm.classList.add("show");
        yes.focus();
      });
      no.addEventListener("click", () => {
        closeConfirm();
        discardBtn.focus();
      });
      yes.addEventListener("click", () => {
        closeConfirm();
        discardDraft();
      });
    }
    const proposeBtn = aja.el("propose-btn");
    if (proposeBtn) {
      proposeBtn.addEventListener("click", doPropose);
    }
  }

  function renderProposalCard(p) {
    // The Inbox has its own card for the same shape (inbox.js); this is the
    // Rules page's Changes-tab variant: it uses the "policy change"
    // wording and appends the card directly to the list.
    const a = document.createElement("a");
    a.className = "card-link";
    a.href = "/access/proposal/" + p.id;
    const card = document.createElement("div");
    card.className = "card proposal-card";
    const line1 = document.createElement("div");
    const who = document.createElement("span");
    who.className = "head";
    who.textContent = p.proposed_by || "Someone";
    line1.appendChild(who);
    line1.appendChild(document.createTextNode(" proposes a policy change"));
    card.appendChild(line1);
    const summary = document.createElement("p");
    summary.className = "reason";
    summary.textContent = p.summary || "(no summary)";
    card.appendChild(summary);
    // The pending reason, in plain words: owner_approval_required
    // means the change waits for an owner's signature; own_proposal means
    // the two-person rule keeps the proposer from approving it themselves.
    if (p.reason === "owner_approval_required") {
      const reason = document.createElement("p");
      reason.className = "muted small";
      reason.textContent = "Needs an owner's approval";
      card.appendChild(reason);
    } else if (p.reason === "own_proposal") {
      const reason2 = document.createElement("p");
      reason2.className = "muted small";
      reason2.textContent = "You proposed this, so someone else must approve it.";
      card.appendChild(reason2);
    }
    const metaEl = document.createElement("div");
    metaEl.className = "card-meta";
    metaEl.textContent =
      (p.approvals || []).length +
      " of " +
      (p.need || 1) +
      " approval" +
      (p.need === 1 ? "" : "s") +
      " · ";
    const countdown = document.createElement("span");
    countdown.setAttribute("data-deadline", String(p.approval_expires_at));
    countdown.textContent =
      "expires in " + fmtCountdown(p.approval_expires_at - Math.floor(Date.now() / 1000));
    metaEl.appendChild(countdown);
    card.appendChild(metaEl);
    a.appendChild(card);
    return a;
  }

  // loadProposals fills the Rules page's Changes panel with the pending policy
  // proposals (GET /api/policy/proposals), each linking to its proposal page;
  // "No pending changes" when there are none. No-op on pages without the list.
  function loadProposals() {
    const listEl = aja.el("proposals-list");
    if (!listEl) {
      return;
    }
    while (listEl.firstChild) {
      listEl.removeChild(listEl.firstChild);
    }
    fetch("/api/policy/proposals")
      .then((res) => {
        if (res.status === 401) {
          window.location.href = "/signin?next=/rules";
          return null;
        }
        return res.json();
      })
      .then((proposals) => {
        if (!proposals) {
          return;
        }
        if (proposals.length === 0) {
          const empty = document.createElement("p");
          empty.className = "empty";
          empty.textContent = "No pending changes";
          listEl.appendChild(empty);
          return;
        }
        const mine = proposals.filter((p) => {
          return !p.text_name || p.text_name === "rules";
        });
        if (mine.length === 0) {
          const none = document.createElement("p");
          none.className = "empty";
          none.textContent = "No pending changes";
          listEl.appendChild(none);
          return;
        }
        for (let i = 0; i < mine.length; i++) {
          listEl.appendChild(renderProposalCard(mine[i]));
        }
      })
      .catch((e) => {
        const err = aja.el("proposals-error");
        if (err) {
          window.ajaShow(err, "Could not load the pending changes: " + e);
        }
      });
  }

  // ---------------------------------------------------------------------------
  // The second-owner note: an owner, while
  // the policy has fewer than two owners, sees a one-line note on the Teams
  // page. The card is rendered hidden by the server and un-hidden here after
  // the policy has been read (which has no roles block).
  function wireRoleNudges() {
    const ownerNote = aja.el("second-owner-note");
    if (!ownerNote) {
      return;
    }
    fetch("/api/policy", { headers: { "X-Aja": "1" } })
      .then((r) => {
        return r.json();
      })
      .then((pol) => {
        // The server's compiled model answers, not a regex over the text:
        // the text may write the roles block on one line.
        const roles = pol && pol.model ? pol.model.roles : null;
        if (ownerNote && roles) {
          // The note is for a policy with fewer than two owners.
          if ((roles.owners || []).length < 2) {
            ownerNote.hidden = false;
          }
        }
      })
      .catch(() => {
        // The note is a hint on top of the form; when the policy cannot be
        // read the form's own save path reports the problem, so stay quiet.
      });
  }

  document.addEventListener("DOMContentLoaded", () => {
    wireButtons();
    wireRoleNudges();
    // The HCL policy text (diff) sits under a "Show technical details"
    // toggle on both Review cards (Teams and Rules pages).
    const toggles = document.querySelectorAll("#show-technical-details");
    for (let i = 0; i < toggles.length; i++) {
      (function (btn) {
        btn.addEventListener("click", () => {
          const diff = aja.el("review-diff");
          if (!diff) {
            return;
          }
          const open = diff.hidden;
          diff.hidden = !open;
          btn.textContent = open ? "Hide technical details" : "Show technical details";
          btn.setAttribute("aria-expanded", open ? "true" : "false");
        });
      })(toggles[i]);
    }
    load();
  });
})();
