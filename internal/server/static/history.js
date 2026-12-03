(function () {
  "use strict";
  // History page (/): all non-pending requests, newest first.
  //
  // The filter bar above the list is shared with the Audit tab: the
  // dates narrow the request list and the audit log the same way. The
  // dates are kept in the page's query string, so a reload or a shared
  // link shows the same days.

  // The dense table: the list of decided requests is a table, not a list of
  // lines. Every value goes in with textContent, never with innerHTML.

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

  // historyHeaders are the columns of the table of the decided requests.
  const historyHeaders = [
    { text: "Agent" },
    { text: "Wants" },
    { text: "Target" },
    { text: "For" },
    { text: "State" },
    { text: "Decided" },
    { text: "", aria: "View" },
  ];

  // readDates reads the from and to parameters of the page's query
  // string.
  const readDates = () => {
    const params = new URLSearchParams(window.location.search);
    return { from: params.get("from") || "", to: params.get("to") || "" };
  };

  // readAgentFilter reads the agent and inst parameters of the query string:
  // one agent, and one incarnation of it (a name can be used again). The
  // list of requests and the audit log are both narrowed to it.
  const readAgentFilter = () => {
    const params = new URLSearchParams(window.location.search);
    return { agent: params.get("agent") || "", inst: params.get("inst") || "" };
  };

  // writeDates puts the dates in the page's query string. The tab of the
  // hash is kept, so the query and the hash live together.
  const writeDates = (from, to) => {
    const params = new URLSearchParams();
    const keep = readAgentFilter();
    if (keep.agent) {
      params.set("agent", keep.agent);
    }
    if (keep.inst) {
      params.set("inst", keep.inst);
    }
    if (from) {
      params.set("from", from);
    }
    if (to) {
      params.set("to", to);
    }
    const query = params.toString();
    const url = window.location.pathname + (query ? "?" + query : "") + window.location.hash;
    history.replaceState(null, "", url);
  };

  // dayString returns a date as the YYYY-MM-DD the date inputs and the
  // API use.
  const dayString = (date) =>
    date.getFullYear() +
    "-" +
    String(date.getMonth() + 1).padStart(2, "0") +
    "-" +
    String(date.getDate()).padStart(2, "0");

  // today returns the viewer's today at midnight. The quick buttons
  // offer the viewer's days; the server applies them as whole days in
  // its own UTC.
  const today = () => {
    const now = new Date();
    return new Date(now.getFullYear(), now.getMonth(), now.getDate());
  };

  // daysAgo returns the day n days before today.
  const daysAgo = (n) => {
    const day = today();
    day.setDate(day.getDate() - n);
    return day;
  };

  // hasDateFilter reports whether a range of days is set.
  const hasDateFilter = () =>
    aja.el("history-from").value !== "" || aja.el("history-to").value !== "";

  // appendApprover appends an approver's name to a node: a person's name
  // as-is; an agent (a name starting with "agent:") without the prefix,
  // followed by the small "agent" label chip. An approval granted through
  // a team-lead permission additionally gets the "via team-lead permission"
  // chip.
  const appendApprover = (node, name, viaCharter) => {
    name = name || "";
    if (name.indexOf("agent:") === 0) {
      node.appendChild(document.createTextNode(name.substring(6)));
      const chip = document.createElement("span");
      chip.className = "chip chip-agent";
      chip.textContent = "agent";
      node.appendChild(chip);
    } else {
      node.appendChild(document.createTextNode(name));
    }
    if (viaCharter) {
      viaCharterChip(node);
    }
  };

  // workerChainLabel shows the delegation chain of a request from a
  // helper agent: "worker-3, delegated by architect (team-lead
  // permission chr_…)"; a plain agent name otherwise. The summary
  // carries agent_name ("<supervisor>/<name>") and via_charter (a raw
  // charter id such as "chr_1").
  const workerChainLabel = (s) => {
    const i = s.agent_name || "";
    const slash = i.indexOf("/");
    if (slash > 0) {
      const sup = i.substring(0, slash);
      const name = i.substring(slash + 1);
      let label = name + ", delegated by " + sup;
      if (s.via_charter) {
        label += " " + "(team-lead permission " + s.via_charter + "\u2026)";
      }
      return label;
    }
    return s.agent || "";
  };

  // historyRow builds the row of a decided request: who asked, what it
  // asked for, the state of the decision and who decided it.
  const historyRow = (s) => {
    const tr = document.createElement("tr");

    // The agent, or the chain that submitted the request.
    const chain = workerChainLabel(s);
    let label = chain;
    if (s.via_charter) {
      // The request is covered by the supervisor's team-lead permission:
      // the supervisor decides it, even when it was not submitted from the
      // helper agent's own rule.
      const slash = s.agent_name ? s.agent_name.indexOf("/") : -1;
      if (slash > 0) {
        label += " (team-lead permission of " + s.agent_name.substring(0, slash) + ")";
      }
    }
    const agentCell = dataCell([label, aja.instChip(s.agent_inst)], "mono col-agent", "Agent");
    agentCell.title = label + (s.agent_inst ? " (" + s.agent_inst + ")" : "");
    tr.appendChild(agentCell);

    // What it asked for.
    tr.appendChild(dataCell(historyScope(s), "mono", "Wants"));

    // The target: the login and the host, or the namespace and the cluster.
    tr.appendChild(dataCell(scopeLabel(s), "mono", "Target"));

    // How long the access was for.
    tr.appendChild(dataCell(s.kind === "legacy" ? "—" : fmtDuration(s.ttl_seconds), "mono", "For"));

    // The state of the decision: a dot and the word.
    const shown = displayState(s.state, s.fail_error);
    tr.appendChild(dataStatusCell(shown || "—", stateStatus(shown), "State"));

    // Who decided it, and when.
    tr.appendChild(dataCell(decidedParts(s), "", "Decided"));

    // The page of the request.
    const link = document.createElement("a");
    link.href = "/r/" + s.id;
    tr.setAttribute("data-href", "/r/" + s.id);
    link.textContent = "view";
    tr.appendChild(dataCell(link, "col-action", ""));
    return tr;
  };

  // awsScopeLabel is the one-line scope of an AWS request: account/role,
  // the first action and how many more there are.
  const awsScopeLabel = (s) => {
    const acts = s.actions || [];
    let text = (s.account || "") + "/" + (s.role || "");
    if (acts.length > 0) {
      text += " " + acts[0];
    }
    if (acts.length > 1) {
      text += " +" + (acts.length - 1);
    }
    return text;
  };

  // historyScope returns the scope of a decided request: the command, the
  // first K8s rule, or nothing for a request from an older version.
  const historyScope = (s) => {
    if (s.kind === "aws") {
      return awsScopeLabel(s);
    }
    if (s.kind === "k8s") {
      const rules = s.rules || [];
      return rules.length > 0 ? k8sRuleLabel(rules[0]) : "";
    }
    if (s.kind === "legacy") {
      return "";
    }
    return s.command === "" ? "FULL SHELL" : s.command;
  };

  // decidedParts builds the cell that says who decided the request and
  // when.
  const decidedParts = (s) => {
    const parts = [];
    if (s.decided_by) {
      const via = (s.approvals || []).some((a) => a.via_charter) ? s.decided_by : "";
      const who = document.createElement("span");
      appendApprover(who, s.decided_by, via);
      parts.push(who);
    }
    const when = decidedWhenSpan(s);
    if (when) {
      if (parts.length > 0) {
        parts.push(" · ");
      }
      parts.push(when);
    }
    return parts;
  };

  // render shows the decided requests.
  const render = (data) => {
    const list = aja.el("history-list");
    list.textContent = "";
    const recents = data.recent || [];
    if (recents.length === 0) {
      const empty = document.createElement("p");
      empty.className = "empty";
      empty.textContent = hasDateFilter()
        ? "No decisions in this date range."
        : "No decisions yet.";
      list.appendChild(empty);
      return;
    }
    const rows = recents.map((s) => historyRow(s));
    list.appendChild(dataSection(dataTable(historyHeaders, rows)));
  };

  // load fetches the decided requests and shows them.
  const load = async () => {
    // Skeleton rows until the data arrives.
    const listEl = aja.el("history-list");
    if (listEl && !listEl.querySelector(".skeleton-row")) {
      const row = document.createElement("div");
      row.className = "skeleton-row";
      row.setAttribute("aria-hidden", "true");
      const b1 = document.createElement("div");
      b1.className = "skeleton w75";
      const b2 = document.createElement("div");
      b2.className = "skeleton w50";
      row.appendChild(b1);
      row.appendChild(b2);
      listEl.appendChild(row);
    }
    const params = new URLSearchParams();
    const from = aja.el("history-from").value;
    const to = aja.el("history-to").value;
    if (from) {
      params.set("since", from);
    }
    if (to) {
      params.set("until", to);
    }
    const only = readAgentFilter();
    if (only.agent) {
      params.set("agent", only.agent);
    }
    if (only.inst) {
      params.set("inst", only.inst);
    }
    const query = params.toString();
    try {
      const res = await fetch("/api/inbox" + (query ? "?" + query : ""));
      if (res.status === 401) {
        window.location.href = "/signin?next=/history";
        return;
      }
      render(await res.json());
    } catch (e) {
      const err = aja.el("history-error");
      if (err) {
        window.ajaShow(err, "Could not load history: " + e);
      }
      toastError(String(e));
    }
  };

  // applyDates takes the dates of the inputs, puts them in the query
  // string and loads the list. The Audit tab filters by the same days,
  // so it is told about the change.
  const applyDates = () => {
    const from = aja.el("history-from").value;
    const to = aja.el("history-to").value;
    writeDates(from, to);
    window.dispatchEvent(new CustomEvent("aja-history-dates", { detail: { from, to } }));
    load();
  };

  // setRange writes a range of days into the inputs and applies it.
  const setRange = (from, to) => {
    aja.el("history-from").value = from;
    aja.el("history-to").value = to;
    applyDates();
  };

  // syncAuditFields shows the audit fields of the bar when the Audit
  // tab is selected and hides them otherwise.
  const syncAuditFields = () => {
    const tab = aja.el("tabbtn-audit");
    const on = tab !== null && tab.getAttribute("aria-selected") === "true";
    for (const field of document.querySelectorAll("[data-audit-filter]")) {
      field.hidden = !on;
    }
  };

  // watchAuditTab follows the selected tab: the tab component marks it
  // with aria-selected.
  const watchAuditTab = () => {
    const tab = aja.el("tabbtn-audit");
    if (tab === null || !window.MutationObserver) {
      return;
    }
    new window.MutationObserver(syncAuditFields).observe(tab, {
      attributes: true,
      attributeFilter: ["aria-selected"],
    });
  };

  // init fills the event list, wires the filters and loads the log.
  const init = () => {
    const dates = readDates();
    aja.el("history-from").value = dates.from;
    aja.el("history-to").value = dates.to;
    syncAuditFields();
    watchAuditTab();

    aja.el("history-from").addEventListener("change", applyDates);
    aja.el("history-to").addEventListener("change", applyDates);
    aja.el("history-today").addEventListener("click", () => {
      setRange(dayString(today()), dayString(today()));
    });
    aja.el("history-7days").addEventListener("click", () => {
      setRange(dayString(daysAgo(6)), dayString(today()));
    });
    aja.el("history-30days").addEventListener("click", () => {
      setRange(dayString(daysAgo(29)), dayString(today()));
    });
    aja.el("history-all").addEventListener("click", () => {
      setRange("", "");
    });
    aja.el("history-clear").addEventListener("click", () => {
      // The Clear button empties every filter of the bar: the dates here,
      // the audit fields in the audit script.
      aja.el("history-from").value = "";
      aja.el("history-to").value = "";
      writeDates("", "");
      window.dispatchEvent(new CustomEvent("aja-history-clear"));
      load();
    });

    load();
  };

  document.addEventListener("DOMContentLoaded", init);
})();
