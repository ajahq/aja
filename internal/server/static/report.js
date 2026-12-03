(() => {
  "use strict";
  // Report page (/report): the weekly access report for owners and admins.
  //
  // The page asks GET /api/report for a window (the last 7 days, the last 30
  // days or a range of dates) and draws the sections. Every value goes in
  // with text nodes (aja.h), never with innerHTML. The two download links
  // carry the same window.

  const h = aja.h;
  const el = aja.el;
  const topCount = 10;

  const pad = (n) => String(n).padStart(2, "0");
  const dateValue = (d) => d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate());
  const localDate = (value) => {
    const parts = value.split("-").map(Number);
    return new Date(parts[0], parts[1] - 1, parts[2]);
  };

  // when shows a UTC time from the server in the browser's local time.
  const when = (iso) => {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) {
      return iso || "";
    }
    return dateValue(d) + " " + pad(d.getHours()) + ":" + pad(d.getMinutes());
  };

  // span turns seconds into a short length of time.
  const span = (seconds) => {
    if (!seconds) {
      return "0 min";
    }
    const mins = Math.round(seconds / 60);
    if (mins < 60) {
      return mins + " min";
    }
    const hours = Math.floor(mins / 60);
    const rest = mins % 60;
    if (hours < 48) {
      return hours + " h" + (rest ? " " + rest + " min" : "");
    }
    return Math.round(hours / 24) + " days";
  };

  const cell = (text, label, className) =>
    h(
      "td",
      { "data-label": label, className: className || null },
      text === null || text === undefined ? "" : String(text),
    );

  // table builds a data table: heads are the column names, rows are arrays of
  // cell nodes.
  const table = (heads, rows) =>
    h(
      "div",
      { className: "data-table-wrap" },
      h(
        "table",
        { className: "data-table" },
        h("thead", null, h("tr", null, ...heads.map((t) => h("th", null, t)))),
        h("tbody", null, ...rows.map((cells) => h("tr", null, ...cells))),
      ),
    );

  const empty = (text) => h("p", { className: "muted small" }, text);

  const section = (id, title, note, ...kids) =>
    h(
      "section",
      { className: "card report-section", id },
      h("h2", null, title),
      note ? h("p", { className: "muted small" }, note) : null,
      ...kids,
    );

  const caption = (text) => h("p", { className: "data-caption" }, text);

  const grantRows = (rows) =>
    rows.map((r) => [
      cell(r.agent, "Agent", "col-agent"),
      cell(r.kind, "Kind"),
      cell(r.target, "Target", "mono"),
      cell(r.count, "Grants"),
      cell(span(r.seconds), "Time"),
      cell(r.approvers.join(", "), "Approvers"),
    ]);
  const grantHeads = ["Agent", "Kind", "Target", "Grants", "Time", "Approvers"];

  const grantedSection = (data) => {
    const g = data.granted;
    const kids = [];
    if (g.rows.length === 0) {
      kids.push(empty("No access was granted in this window."));
    } else {
      kids.push(caption("Top " + Math.min(topCount, g.rows.length) + " by number of grants"));
      kids.push(table(grantHeads, grantRows(g.rows.slice(0, topCount))));
      if (g.rows.length > topCount) {
        const details = h(
          "details",
          { className: "report-full" },
          h("summary", null, "Full table (" + g.rows.length + " rows)"),
          table(grantHeads, grantRows(g.rows)),
        );
        kids.push(details);
      }
    }
    return section(
      "report-granted",
      "Access granted",
      g.total +
        " grants, " +
        span(g.total_seconds) +
        " of access in all. Time is the time each grant allowed, not the time it was used.",
      ...kids,
    );
  };

  const approversSection = (data) =>
    section(
      "report-approvers",
      "Who approved",
      "Approvals and denials by person.",
      data.approvers.length === 0
        ? empty("Nobody approved or denied a request in this window.")
        : table(
            ["Person", "Approvals", "Denials"],
            data.approvers.map((a) => [
              cell(a.person, "Person"),
              cell(a.approvals, "Approvals"),
              cell(a.denials, "Denials"),
            ]),
          ),
    );

  const aliveSection = (data) => {
    const a = data.alive;
    const kids = [];
    kids.push(caption("Active grants (" + a.grants.length + ")"));
    kids.push(
      a.grants.length === 0
        ? empty("None.")
        : table(
            ["Agent", "Kind", "Target", "Approvers", "Expires"],
            a.grants.map((g) => [
              cell(g.agent, "Agent", "col-agent"),
              cell(g.kind, "Kind"),
              cell(g.target, "Target", "mono"),
              cell(g.approvers.join(", "), "Approvers"),
              cell(when(g.expires_at), "Expires", "col-nowrap"),
            ]),
          ),
    );
    kids.push(caption("Standing approvals (" + a.standing.length + ")"));
    kids.push(
      a.standing.length === 0
        ? empty("None.")
        : table(
            ["Agent", "Kind", "Target", "Approved by", "Uses", "Expires"],
            a.standing.map((g) => [
              cell(g.agent, "Agent", "col-agent"),
              cell(g.kind, "Kind"),
              cell(g.target, "Target", "mono"),
              cell(g.approved_by, "Approved by"),
              cell(g.uses, "Uses"),
              cell(when(g.expires_at), "Expires", "col-nowrap"),
            ]),
          ),
    );
    kids.push(caption("Charters (" + a.charters.length + ")"));
    kids.push(
      a.charters.length === 0
        ? empty("None.")
        : table(
            ["Supervisor", "Rules", "Workers", "Expires"],
            a.charters.map((c) => [
              cell(c.supervisor, "Supervisor", "col-agent"),
              cell(c.rules.join(", "), "Rules"),
              cell(c.workers + " of " + c.max_workers, "Workers"),
              cell(when(c.expires_at), "Expires", "col-nowrap"),
            ]),
          ),
    );
    return section("report-alive", "Still alive now", "The state now, not in the window.", ...kids);
  };

  const refusalsSection = (data) => {
    const r = data.refusals;
    return section(
      "report-refusals",
      "Refusals",
      r.total + " refusals. A refusal that aja counted in a summary is included.",
      r.rows.length === 0
        ? empty("No refusals in this window.")
        : table(
            ["Code", "Agent", "Count"],
            r.rows.map((x) => [
              cell(x.code, "Code", "mono"),
              cell(x.agent, "Agent", "col-agent"),
              cell(x.count, "Count"),
            ]),
          ),
    );
  };

  const categoryNames = {
    agents: "Agents",
    pools: "Pools",
    policy: "Policy",
    passkeys: "Passkeys",
    keys: "Keys and CA",
    pause: "Emergency pause",
  };

  const changesSection = (data) => {
    const c = data.changes;
    const total = Object.values(c.counts).reduce((a, b) => a + b, 0);
    const kids = [];
    if (total > 0) {
      const parts = Object.keys(c.counts)
        .sort()
        .map((k) => (categoryNames[k] || k) + ": " + c.counts[k]);
      kids.push(h("p", { className: "muted small" }, parts.join(" · ")));
    }
    if (c.items.length === 0) {
      kids.push(empty("No changes in this window."));
    } else {
      kids.push(
        table(
          ["When", "Group", "What", "About", "By", "Note"],
          c.items.map((x) => [
            cell(when(x.time), "When", "col-nowrap"),
            cell(categoryNames[x.category] || x.category, "Group"),
            cell(x.label, "What"),
            cell(x.subject, "About"),
            cell(x.by, "By"),
            cell(x.detail, "Note"),
          ]),
        ),
      );
    }
    if (c.truncated) {
      kids.push(
        empty(
          "The list is cut at " + c.items.length + " rows. Download the audit log for the rest.",
        ),
      );
    }
    return section(
      "report-changes",
      "Changes worth a look",
      "New agents and pools, removals and suspensions, policy changes (an owner signed the ones marked so), passkeys, key pins and pauses.",
      ...kids,
    );
  };

  const firstSection = (data) =>
    section(
      "report-first",
      "Unusual: first time",
      "Agent and target pairs that got access for the first time in the audit log during this window.",
      data.first_time.length === 0
        ? empty("No new agent and target pairs in this window.")
        : table(
            ["Agent", "Kind", "Target", "First access"],
            data.first_time.map((f) => [
              cell(f.agent, "Agent", "col-agent"),
              cell(f.kind, "Kind"),
              cell(f.target, "Target", "mono"),
              cell(when(f.first_at), "First access", "col-nowrap"),
            ]),
          ),
    );

  const render = (data) => {
    const body = el("report-body");
    body.replaceChildren(
      grantedSection(data),
      approversSection(data),
      aliveSection(data),
      refusalsSection(data),
      changesSection(data),
      firstSection(data),
    );
    const win = data.window;
    el("report-window").textContent =
      "Window: " +
      when(win.from) +
      " to " +
      when(win.to) +
      " (" +
      win.days +
      " days). Read " +
      data.scan.lines +
      " audit lines" +
      (data.scan.skipped ? ", " + data.scan.skipped + " skipped" : "") +
      ".";
  };

  // query builds the from and to parameters. A custom range is the whole of
  // both days in the browser's time zone.
  const query = (range) => {
    const params = new URLSearchParams();
    if (range.from) {
      params.set("from", range.from.toISOString());
    }
    if (range.to) {
      params.set("to", range.to.toISOString());
    }
    return params;
  };

  const showError = (text) => {
    const box = el("report-error");
    box.textContent = text;
    box.hidden = !text;
  };

  const load = async (range) => {
    const params = query(range);
    const qs = params.toString();
    const exp = (format) => {
      const p = new URLSearchParams(params);
      p.set("format", format);
      return "/api/report/export?" + p.toString();
    };
    el("report-export-csv").setAttribute("href", exp("csv"));
    el("report-export-json").setAttribute("href", exp("json"));
    showError("");
    try {
      const data = await aja.api("/api/report" + (qs ? "?" + qs : ""));
      render(data);
    } catch (err) {
      el("report-body").replaceChildren();
      showError(err && err.message ? err.message : "The report could not be loaded.");
    }
  };

  const lastDays = (n) => ({ from: new Date(Date.now() - n * 24 * 3600 * 1000), to: null });

  const setDates = (range) => {
    el("report-from").value = range.from ? dateValue(range.from) : "";
    el("report-to").value = range.to ? dateValue(new Date(range.to.getTime() - 1)) : "";
  };

  const init = () => {
    const fromInput = el("report-from");
    const toInput = el("report-to");
    const preset = (n) => () => {
      const range = lastDays(n);
      setDates(range);
      load(range);
    };
    el("report-7days").addEventListener("click", preset(7));
    el("report-30days").addEventListener("click", preset(30));
    el("report-apply").addEventListener("click", () => {
      if (!fromInput.value && !toInput.value) {
        load(lastDays(7));
        return;
      }
      const range = { from: null, to: null };
      if (fromInput.value) {
        range.from = localDate(fromInput.value);
      }
      if (toInput.value) {
        // The whole of the last day: the window ends at the start of the next.
        const end = localDate(toInput.value);
        end.setDate(end.getDate() + 1);
        range.to = end;
      }
      load(range);
    });
    const first = lastDays(7);
    setDates(first);
    load(first);
  };

  init();
})();
