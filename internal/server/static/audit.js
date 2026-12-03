(function () {
  "use strict";
  // Audit tab (/history#audit): the audit log behind GET /api/audit,
  // newest first, with filters, paging ("Load more") and export links.
  // Wrapped in an IIFE like the other page scripts; no top-level names.
  // All event data goes in via textContent, never innerHTML.
  //
  // The dates of the filter bar are the History page's: the bar tells
  // this script when they change, and the audit log is narrowed by the
  // same days as the request list.

  const EVENTS = [
    "requested",
    "approved",
    "denied",
    "issued",
    "issue_failed",
    "auto_approved",
    "expired",
    "revoked",
    "policy_applied",
    "charter_approved",
    "workers_revoked",
  ];

  // auditEventLabel maps every audit event name the server can write to
  // plain English, used for both the row label and the filter list.
  const auditEventLabel = {
    requested: "Agent asked",
    approved: "Approved",
    denied: "Denied",
    expired: "Expired",
    cancelled: "Cancelled",
    auto_approved: "Approved automatically",
    issue_failed: "Could not issue access",
    issued: "Access issued",
    issue_discarded: "Access discarded before the agent got it",
    cleaned: "Cleaned up",
    revoked: "Revoked",
    revoke_unsupported: "Revoked (AWS credentials already issued stay valid until they expire)",
    approve_failed: "Approval failed",
    approval_recorded: "Approval recorded",
    policy_applied: "Policy changed",
    proposal_denied: "Policy change denied",
    proposal_approval_recorded: "Policy change approval recorded",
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
    standing_used: "Automatic approval used",
    standing_revoked: "Automatic approval revoked",
    standing_expired: "Automatic approval expired",
    invite_created: "Invite sent",
    invite_cancelled: "Invite cancelled",
    invite_redeemed: "Invite used",
    passkey_registered: "Passkey added",
    passkey_added: "Passkey added",
    passkey_removed: "Passkey removed",
    passkey_addition_requested: "Passkey addition requested",
    passkey_addition_cancelled: "Passkey addition cancelled",
    person_rekeyed: "Person re-keyed",
    rekey_requested: "Re-key requested",
    rekey_cancelled: "Re-key cancelled",
    sessions_ended: "Sessions ended",
    pause_flag_cleared: "Pause flag cleared",
    site_pause_refused: "Pause refused",
    signed_in: "Signed in",
    agent_enroll_requested: "Agent asked to join",
    agent_enroll_denied: "Agent join refused",
    agent_enrolled: "Agent joined",
    agent_renamed: "Agent renamed",
    agent_labels_changed: "Agent labels changed",
    pool_created: "Agent pool created",
    pool_updated: "Agent pool changed",
    pool_key_exported: "Pool key exported",
    pool_key_rotated: "Pool key replaced",
    pool_revoked: "Agent pool revoked",
    pool_deleted: "Agent pool deleted",
    pool_agents_removed: "Pool agents removed",
    agent_suspended: "Agent suspended",
    agent_resumed: "Agent resumed",
    agent_removed: "Agent removed",
    ca_rotation_staged: "SSH CA rotation staged",
    ca_rotation_switched: "SSH CA switched to the new key",
    ca_rotation_cancelled: "SSH CA rotation cancelled",
    ca_rotation_completed: "SSH CA rotation completed",
    site_paused: "aja paused: no new requests",
    site_resumed: "aja resumed",
    owner_recovery_enabled: "Owner recovery turned on",
    model_migrated: "Policy and targets moved to the 0.4 model",
    oidc_link_missing: "Sign-in with no linked account",
    notify_set: "Notifications set",
    notify_cleared: "Notifications cleared",
    site_webhook_added: "Webhook added",
    site_webhook_changed: "Webhook changed",
    site_webhook_removed: "Webhook removed",
    site_webhook_tested: "Webhook tested",
    slack_channel_added: "Slack channel added",
    slack_channel_changed: "Slack channel changed",
    slack_channel_removed: "Slack channel removed",
    slack_linked: "Slack account linked",
    slack_unlinked: "Slack account unlinked",
  };

  // plainEventLabel: the plain-English label of an audit event name; a
  // name not in the table is shown with "_" replaced by spaces and the
  // first letter capitalised. The cell keeps the raw code in its title.
  const plainEventLabel = (ev) => {
    if (Object.prototype.hasOwnProperty.call(auditEventLabel, ev)) {
      return auditEventLabel[ev];
    }
    const s = String(ev).replace(/_/g, " ");
    return s.charAt(0).toUpperCase() + s.slice(1);
  };

  const state = {
    before: null, // next_before of the last page (null: no more pages)
    loading: false,
    again: false, // a filter changed while a page was loading: load again
    body: null, // the body of the table of the log (null: not built yet)
    dates: { from: "", to: "" }, // the days of the History page's bar
    inst: "", // one agent incarnation, from ?inst=
    instAgent: "", // the agent name that incarnation belongs to
    pool: "", // one agent pool, from ?pool=
    source: false, // the log has a Source column (the events carry source fields)
  };

  // The agents and the people the page has seen: the Agent and Person
  // fields offer them, so nobody has to type a name twice.
  const known = {
    agents: new Set(),
    people: new Set(),
  };

  // The dense table: the audit log is a table, not a list of lines. Every
  // value goes in with textContent, never with innerHTML.

  // dataCell builds one cell: its parts (strings or nodes), the class of the
  // cell and the label the narrow screen shows above the value.
  const dataCell = (parts, className, label) => {
    const td = document.createElement("td");
    if (className) {
      td.className = className;
    }
    if (label) {
      td.setAttribute("data-label", label);
    }
    const list = Array.isArray(parts) ? parts : [parts];
    for (const part of list) {
      if (part === null || part === undefined || part === "") {
        continue;
      }
      if (typeof part === "string") {
        td.appendChild(document.createTextNode(part));
      } else {
        td.appendChild(part);
      }
    }
    return td;
  };

  // dataStatusCell builds the cell of a state: the word and the dot that
  // goes with it, so the state is never the colour alone.
  const dataStatusCell = (word, status, label) => {
    const td = document.createElement("td");
    td.setAttribute("data-label", label);
    td.setAttribute("data-status", status);
    const span = document.createElement("span");
    span.className = "status";
    span.textContent = word;
    td.appendChild(span);
    return td;
  };

  // dataTable builds the table of a list: the header row with the column
  // names and the rows below it.
  const dataTable = (headers, rows) => {
    const table = document.createElement("table");
    table.className = "data-table";
    const thead = document.createElement("thead");
    const headRow = document.createElement("tr");
    for (const head of headers) {
      const th = document.createElement("th");
      th.textContent = head.text || "";
      if (head.aria) {
        // An action column has no visible name: a visually hidden one keeps
        // the header cell from being empty for a screen reader.
        const hidden = document.createElement("span");
        hidden.className = "visually-hidden";
        hidden.textContent = head.aria;
        th.appendChild(hidden);
      }
      headRow.appendChild(th);
    }
    thead.appendChild(headRow);
    table.appendChild(thead);
    const tbody = document.createElement("tbody");
    for (const row of rows) {
      tbody.appendChild(row);
    }
    table.appendChild(tbody);
    return table;
  };

  // dataSection builds the section of a table: the table, in a box that scrolls sideways so the page never does.
  const dataSection = (table) => {
    const section = document.createElement("section");
    section.className = "data-section";
    const wrap = document.createElement("div");
    wrap.className = "data-table-wrap";
    wrap.appendChild(table);
    section.appendChild(wrap);
    return section;
  };

  // auditHeaders are the columns of the table of the audit log.
  const auditHeaders = [
    { text: "When" },
    { text: "Event" },
    { text: "Agent" },
    { text: "Scope" },
    { text: "Who" },
    { text: "", aria: "View" },
  ];

  // eventStatus maps an audit event to the colour of its dot: what went
  // well is fine, what was refused is a danger, what waits is a warning and
  // the rest is quiet.
  const eventStatus = {
    approved: "ok",
    issued: "ok",
    auto_approved: "ok",
    approval_recorded: "ok",
    proposal_approval_recorded: "ok",
    charter_approved: "ok",
    worker_created: "ok",
    standing_used: "ok",
    passkey_added: "ok",
    passkey_registered: "ok",
    invite_redeemed: "ok",
    signed_in: "ok",
    denied: "danger",
    revoked: "danger",
    issue_failed: "danger",
    approve_failed: "danger",
    proposal_denied: "danger",
    charter_denied: "danger",
    charter_revoked: "danger",
    workers_revoked: "danger",
    standing_revoked: "danger",
    requested: "warn",
    charter_requested: "warn",
    policy_applied: "warn",
    invite_created: "warn",
    notify_set: "warn",
    site_webhook_added: "warn",
    site_webhook_changed: "warn",
    site_webhook_removed: "warn",
    slack_channel_added: "warn",
    slack_channel_changed: "warn",
    slack_channel_removed: "warn",
  };

  // readDates reads the from and to parameters of the page's query
  // string: the audit log is filtered by the same days as the request
  // list.
  const readDates = () => {
    const params = new URLSearchParams(window.location.search);
    return { from: params.get("from") || "", to: params.get("to") || "" };
  };

  // readInst reads the inst parameter of the query string: one incarnation
  // of the agent (a name can be used again). The page of a removed agent
  // links its own incarnation that way.
  const readInst = () => new URLSearchParams(window.location.search).get("inst") || "";

  // dayStart and dayEnd are the ends of a day. The audit API takes RFC
  // 3339 times, and the audit times carry a fraction of a second, so
  // the last moment of the day closes the range.
  const dayStart = (day) => day + "T00:00:00Z";
  const dayEnd = (day) => day + "T23:59:59.999999999Z";

  // auditButtons returns the filter-control buttons of the audit tab.
  // They are disabled while a page is in flight (loading) and re-enabled
  // on error so the user can retry.
  const auditButtons = () => {
    const b = aja.el("audit-more");
    if (b) {
      return [b];
    }
    return [];
  };

  const setAuditButtons = (disabled) => {
    for (const b of auditButtons()) {
      b.disabled = disabled;
    }
  };

  // buildQuery returns the query string for the current filter values
  // (empty values omitted). limit and before are appended by the caller.
  const buildQuery = () => {
    const params = new URLSearchParams();
    const ev = aja.el("audit-event").value;
    const agent = aja.el("audit-agent").value.trim();
    const person = aja.el("audit-person").value.trim();
    const q = aja.el("audit-q").value.trim();
    if (ev) {
      params.set("event", ev);
    }
    if (agent) {
      params.set("agent", agent);
    }
    if (person) {
      params.set("person", person);
    }
    if (q) {
      params.set("q", q);
    }
    // The incarnation only holds for the agent it was given with: another
    // name in the agent field drops it.
    if (state.inst && agent && agent === state.instAgent) {
      params.set("inst", state.inst);
    }
    if (state.pool) {
      params.set("pool", state.pool);
    }
    if (state.dates.from) {
      params.set("since", dayStart(state.dates.from));
    }
    if (state.dates.to) {
      params.set("until", dayEnd(state.dates.to));
    }
    return params.toString();
  };

  // updateExportLinks sets the hrefs of both export links to the current
  // filters (the export endpoint takes the same filters as /api/audit).
  const updateExportLinks = () => {
    const qs = buildQuery();
    const base = "/api/audit/export?format=";
    const jsonl = aja.el("audit-export-jsonl");
    const csv = aja.el("audit-export-csv");
    if (qs) {
      jsonl.href = base + "jsonl&" + qs;
      csv.href = base + "csv&" + qs;
    } else {
      jsonl.href = base + "jsonl";
      csv.href = base + "csv";
    }
  };

  // auditTimes returns the plain-English time text and the full ISO time
  // for the element's title.
  const auditTimes = (iso) => {
    const text = fmtWhenFull(iso);
    let title = "";
    const d = new Date(iso);
    if (!isNaN(d.getTime())) {
      title = d.toISOString();
    }
    return { text, title };
  };

  // summary: k8s "verbs resource in namespace on cluster"; ssh
  // "login@host: command"; otherwise the id.
  function summary(ev) {
    if (ev.kind === "k8s") {
      const rules = ev.rules || [];
      const verbs = rules.length > 0 ? (rules[0].verbs || []).join(", ") : "";
      const resource = rules.length > 0 ? rules[0].resource || "" : "";
      let s = verbs + " " + resource + " in " + (ev.namespace || "") + " on " + (ev.cluster || "");
      if (rules.length > 1) {
        s += " (" + (rules.length - 1) + " more rules)";
      }
      return s.replace(/\s+/g, " ").trim();
    }
    if (ev.kind === "aws" && ev.aws) {
      const acts = ev.aws.actions || [];
      const s =
        "AWS " + (ev.aws.account || "") + "/" + (ev.aws.role || "") + ": " + acts.join(", ");
      return s.trim();
    }
    if (ev.kind === "ssh") {
      const c = ev.command === "" ? "FULL SHELL" : ev.command;
      return (ev.login || "") + "@" + (ev.host || "") + ": " + c;
    }
    if (ev.event === "site_paused" || ev.event === "site_resumed") {
      // The reason a person gave for the pause.
      return ev.reason || "";
    }
    // The passkey's name is the row's only credential info; the id never
    // appears in the text (makeRow keeps it in the row's title only).
    return ev.credential_name || "";
  }

  // auditRow builds the row of one audit event: when it happened, what it
  // was, who asked, what it was about and who did it.
  const auditRow = (ev, withSource) => {
    const tr = document.createElement("tr");
    tr.className = "audit-row";

    // When it happened.
    const when = document.createElement("span");
    when.className = "audit-when mono";
    const times = auditTimes(ev.time);
    when.textContent = times.text;
    when.title = times.title;
    tr.appendChild(dataCell(when, "mono", "When"));

    // What happened: a dot and the word.
    const eventCell = dataStatusCell(
      plainEventLabel(ev.event || ""),
      eventStatus[ev.event || ""] || "muted",
      "Event",
    );
    if (ev.event) {
      eventCell.title = ev.event;
    }
    tr.appendChild(eventCell);

    // Who asked.
    const agent = document.createElement("span");
    agent.className = "audit-agent";
    agent.textContent = ev.agent || "";
    let poolChip = null;
    if (ev.pool) {
      poolChip = aja.h(
        "a",
        {
          className: "chip pool-chip small",
          href: "/agents/pools/" + encodeURIComponent(ev.pool),
          title: "Agent pool " + ev.pool,
        },
        "pool " + ev.pool,
      );
    }
    tr.appendChild(dataCell([agent, aja.instChip(ev.agent_inst), poolChip], "mono", "Agent"));

    // What it was about, and what went wrong.
    const sum = document.createElement("span");
    sum.className = "audit-summary mono";
    sum.textContent = summary(ev);
    const scope = [sum];
    if (ev.error) {
      const err = document.createElement("div");
      err.className = "audit-error mono";
      // The plain words of the error code; the raw code stays in the title.
      err.textContent = auditErrorWords(ev.error);
      err.title = ev.error;
      scope.push(err);
    }
    tr.appendChild(dataCell(scope, "mono", "Scope"));

    // Who did it.
    const who = [];
    if (ev.person) {
      const person = document.createElement("span");
      person.className = "audit-person muted small";
      person.textContent = ev.person;
      who.push(person);
    }
    // The passkey's name (credential_name) goes in the row; the raw
    // credential id (ev.id) never appears in the row text — it may live
    // in the row's title attribute only.
    if (ev.credential_name && ev.credential_name !== ev.person) {
      const cred = document.createElement("span");
      cred.className = "audit-cred muted small";
      // The separator only stands between two parts.
      cred.textContent = (ev.person ? " · " : "") + ev.credential_name;
      who.push(cred);
    }
    tr.appendChild(dataCell(who, "", "Who"));

    // Where it came from (admins only: the server leaves the fields out for
    // a member). The address, and the client version below it.
    if (withSource) {
      const src = [];
      const where = aja.sourceWhere(ev.ip, ev.peer);
      if (where) {
        const w = document.createElement("span");
        w.className = "audit-source mono small";
        w.textContent = where;
        src.push(w);
      }
      if (ev.client) {
        const c = document.createElement("div");
        c.className = "audit-client muted small";
        c.textContent = ev.client;
        src.push(c);
      }
      tr.appendChild(dataCell(src, "audit-source-cell", "Source"));
    }

    const rowId = ev.id || "";
    if (rowId && rowId.indexOf("req_") !== 0 && rowId.indexOf("ch_") !== 0) {
      tr.title = rowId;
    }

    // The page of the request or of the charter. The cell is always there,
    // so the rows of the table keep their columns.
    const id = ev.id || "";
    if (id.indexOf("req_") === 0 || id.indexOf("ch_") === 0) {
      const link = document.createElement("a");
      link.href = id.indexOf("req_") === 0 ? "/r/" + id : "/charters/" + id;
      tr.setAttribute("data-href", link.getAttribute("href"));
      link.textContent = "view";
      tr.appendChild(dataCell(link, "col-action", ""));
    } else {
      tr.appendChild(dataCell("", "", ""));
    }

    return tr;
  };

  function showEmpty() {
    const p = document.createElement("p");
    p.className = "empty";
    p.textContent = "No audit events match.";
    aja.el("audit-list").appendChild(p);
  }

  // auditBody returns the body of the table of the audit log, building the
  // table with its header row the first time it is asked for. The "Load
  // more" button adds the rows of the next page to the same table.
  const auditBody = (withSource) => {
    if (state.body) {
      return state.body;
    }
    const heads = auditHeaders.slice();
    if (withSource) {
      // Owners and admins get a Source column (the server sends the
      // source fields to them only), before the View column.
      heads.splice(heads.length - 1, 0, { text: "Source" });
    }
    const table = dataTable(heads, []);
    aja.el("audit-list").appendChild(dataSection(table));
    state.body = table.querySelector("tbody");
    return state.body;
  };

  // rememberEvent records the agent and the person of an event, so the
  // Agent and Person fields can offer the names the page has seen.
  const rememberEvent = (ev) => {
    if (ev.agent) {
      known.agents.add(ev.agent);
    }
    if (ev.person) {
      known.people.add(ev.person);
    }
  };

  // fillDatalist writes the known names into a datalist, sorted and
  // without duplicates.
  const fillDatalist = (id, values) => {
    const list = aja.el(id);
    if (list === null) {
      return;
    }
    list.textContent = "";
    for (const value of Array.from(values).sort()) {
      const option = document.createElement("option");
      option.value = value;
      list.appendChild(option);
    }
  };

  // fetchPage loads the next page of the audit log.
  const fetchPage = async () => {
    if (state.loading) {
      state.again = true;
      return;
    }
    state.loading = true;
    let qs = buildQuery();
    if (qs) {
      qs += "&";
    }
    qs += "limit=100";
    if (state.before !== null) {
      qs += "&before=" + state.before;
    }
    try {
      const res = await fetch("/api/audit?" + qs);
      if (res.status === 401) {
        state.loading = false;
        window.location.href = "/signin?next=/history";
        return;
      }
      const data = await res.json();
      const list = aja.el("audit-list");
      if (state.before === null) {
        // The first page replaces the table; the next pages add their rows
        // to the table that is already there.
        list.textContent = "";
        state.body = null;
      }
      const events = data.events || [];
      if (state.before === null && events.length === 0) {
        showEmpty();
      }
      if (state.before === null) {
        // Owners and admins get the source fields (the server leaves them
        // out for everyone else), so the column follows the viewer's role,
        // not whether the first page happens to carry one.
        const r = meta("role");
        state.source = r === "owner" || r === "admin";
      }
      for (const ev of events) {
        rememberEvent(ev);
        auditBody(state.source).appendChild(auditRow(ev, state.source));
      }
      fillDatalist("audit-agent-list", known.agents);
      fillDatalist("audit-person-list", known.people);
      state.before = data.next_before;
      aja.el("audit-more-row").hidden = state.before === null;
      state.loading = false;
      setAuditButtons(false);
    } catch (e) {
      state.loading = false;
      setAuditButtons(false);
      const err = aja.el("audit-error");
      window.ajaShow(err, "Could not load audit events: " + e);
    }
    if (state.again) {
      // The filters changed during the load: show the log for them.
      state.again = false;
      state.before = null;
      setAuditButtons(true);
      fetchPage();
    }
  };

  // clearAuditFields empties the audit filters of the bar: the Clear
  // button empties every filter of the page.
  const clearAuditFields = () => {
    aja.el("audit-event").value = "";
    aja.el("audit-agent").value = "";
    aja.el("audit-person").value = "";
    aja.el("audit-q").value = "";
  };

  // init fills the event list, wires the filters and loads the log.
  const init = () => {
    // The filter list shows the plain-English labels of every audit
    // event name, in the same order as EVENTS (values are the machine
    // names).
    const sel = aja.el("audit-event");
    while (sel.options.length > 1) {
      sel.remove(1);
    }
    for (let i = 0; i < EVENTS.length; i++) {
      const opt = document.createElement("option");
      opt.value = EVENTS[i];
      opt.textContent = plainEventLabel(EVENTS[i]);
      sel.appendChild(opt);
    }

    state.dates = readDates();
    // A link from a pool's page (?pool=name) shows only that pool's events.
    state.pool = new URLSearchParams(window.location.search).get("pool") || "";
    // A link from an agent's page (?agent=name, with &inst= for one
    // incarnation of that name) opens the log for that agent.
    const agentParam = new URLSearchParams(window.location.search).get("agent");
    if (agentParam) {
      aja.el("audit-agent").value = agentParam;
      state.inst = readInst();
      state.instAgent = agentParam;
      if (state.inst) {
        aja.el("audit-agent").title = "Only this incarnation: " + state.inst;
      }
    }

    // Filter changes apply at once for the event list. The text inputs apply
    // 300 ms after the last key; Enter or leaving the field applies at once.
    // A value that was already applied is not fetched again.
    aja.el("audit-event").addEventListener("change", () => {
      setAuditButtons(true);
      updateExportLinks();
      state.before = null;
      fetchPage();
    });
    const applied = {};
    const debounced = (id) => {
      let t = null;
      const apply = () => {
        if (t) {
          clearTimeout(t);
          t = null;
        }
        const value = aja.el(id).value;
        if (applied[id] === value) {
          return;
        }
        applied[id] = value;
        setAuditButtons(true);
        updateExportLinks();
        state.before = null;
        fetchPage();
      };
      applied[id] = aja.el(id).value;
      aja.el(id).addEventListener("input", () => {
        if (t) {
          clearTimeout(t);
        }
        t = setTimeout(apply, 300);
      });
      aja.el(id).addEventListener("change", apply);
    };
    debounced("audit-agent");
    debounced("audit-person");
    debounced("audit-q");
    const resetApplied = () => {
      ["audit-agent", "audit-person", "audit-q"].forEach((id) => {
        applied[id] = aja.el(id).value;
      });
    };

    aja.el("audit-more").addEventListener("click", () => {
      setAuditButtons(true);
      fetchPage();
    });

    // The dates of the bar: the audit log follows them.
    window.addEventListener("aja-history-dates", (event) => {
      const days = event.detail || {};
      state.dates = { from: days.from || "", to: days.to || "" };
      state.before = null;
      setAuditButtons(true);
      updateExportLinks();
      fetchPage();
    });
    window.addEventListener("aja-history-clear", () => {
      clearAuditFields();
      resetApplied();
      state.dates = { from: "", to: "" };
      state.before = null;
      setAuditButtons(true);
      updateExportLinks();
      fetchPage();
    });

    updateExportLinks();
    fetchPage();
  };

  document.addEventListener("DOMContentLoaded", init);
})();
