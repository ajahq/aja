(function () {
  "use strict";
  // Inbox page (/): three sections — Needs you, Waiting on others, Recent.
  // Polls /api/inbox every 3 s while the tab is visible.

  // An older Review link of an enrollment card points at
  // /teams/agents. There is no page of its own at that path (the catch-all
  // serves the Inbox there), so the Inbox passes it on to the Waiting to join
  // tab of the Agents page, where the agent that asked to join waits to be
  // approved.
  if (window.location && window.location.pathname === "/teams/agents") {
    window.location.replace("/agents#waiting");
    return;
  }

  // The dense table: the lists of the console are tables, not cards. The
  // helpers below build one: the header row with the column names and the
  // rows below it. Every value goes in with textContent, never with
  // innerHTML.

  // dataCell builds one cell: its parts (strings or nodes), the class of
  // the cell and the label the narrow screen shows above the value.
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

  // quietSpan builds a quiet span: the words around the machine-shaped
  // ones.
  const quietSpan = (text, className) => {
    const span = document.createElement("span");
    span.className = className || "muted";
    span.textContent = text;
    return span;
  };

  // dataLine builds the second line of a cell: a block of its own.
  const dataLine = (text, className) => {
    const div = document.createElement("div");
    if (className) {
      div.className = className;
    }
    div.textContent = text;
    return div;
  };

  // reviewLink builds the link to the page where the decision is made.
  const reviewLink = (href, text) => {
    const link = document.createElement("a");
    link.href = href;
    link.textContent = text;
    return link;
  };

  // pendingHeaders are the columns of the tables of the requests that wait
  // for a decision.
  const pendingHeaders = [
    { text: "Agent" },
    { text: "Wants" },
    { text: "Target" },
    { text: "For" },
    { text: "Risk" },
    { text: "Expires" },
    { text: "", aria: "Review" },
  ];

  // decidedHeaders are the columns of the tables of the requests that are
  // decided already.
  const decidedHeaders = [
    { text: "Agent" },
    { text: "Wants" },
    { text: "Target" },
    { text: "For" },
    { text: "State" },
    { text: "Decided" },
    { text: "", aria: "View" },
  ];

  // inUseHeaders are the columns of the table of the access in use now.
  const inUseHeaders = [
    { text: "Agent" },
    { text: "Wants" },
    { text: "Target" },
    { text: "For" },
    { text: "Approved by" },
    { text: "Time left" },
    { text: "", aria: "View" },
  ];

  // endsAt returns the end of the access of a request as unix seconds (0
  // when the summary has no valid_before).
  const endsAt = (s) => {
    const t = s.valid_before ? Date.parse(s.valid_before) : NaN;
    return Number.isNaN(t) ? 0 : Math.floor(t / 1000);
  };

  // inUseItems returns the requests whose access is in use now: approved,
  // with an end in the future. The server lists them in data.active (all of
  // them, not only the last 50 decisions); the page checks the end again,
  // because the access can end between two refreshes.
  const inUseItems = (data) => {
    const nowSec = Math.floor(Date.now() / 1000);
    return ((data && data.active) || []).filter((s) => {
      return s.state === "approved" && endsAt(s) > nowSec;
    });
  };

  // timeLeftParts builds the Time left cell: a live countdown (tickCountdowns
  // keeps it current) and, under it, the time the access ends.
  const timeLeftParts = (s) => {
    const ends = endsAt(s);
    const left = document.createElement("span");
    left.setAttribute("data-ends", String(ends));
    left.textContent = fmtCountdown(ends - Math.floor(Date.now() / 1000)) + " left";
    const at = dataLine("ends " + fmtWhen(ends), "muted small");
    at.title = fmtWhenTitle(ends);
    return [left, at];
  };

  // approvedByParts builds the Approved by cell: the person, or the rule
  // that approved the request on its own.
  const approvedByParts = (s) => {
    if (s.allow_rule) {
      return [quietSpan("Automatic approval")];
    }
    if (!s.decided_by) {
      return ["—"];
    }
    const via = (s.approvals || []).some((a) => a.via_charter) ? s.decided_by : "";
    const who = document.createElement("span");
    appendApprover(who, s.decided_by, via);
    return [who];
  };

  // inUseRow builds the row of a request whose access is in use now.
  const inUseRow = (s) => {
    const tr = document.createElement("tr");
    tr.appendChild(agentCell(s));
    // Wants and Target may wrap: the table sits beside the side column, and
    // a long command or host must not push Time left out of view.
    tr.appendChild(dataCell(recentScope(s), "mono col-wants", "Wants"));
    tr.appendChild(dataCell(scopeLabel(s), "mono col-nowrap", "Target"));
    tr.appendChild(
      dataCell(s.kind === "legacy" ? "—" : fmtDuration(s.ttl_seconds), "mono col-nowrap", "For"),
    );
    tr.appendChild(dataCell(approvedByParts(s), "", "Approved by"));
    tr.appendChild(dataCell(timeLeftParts(s), "mono col-nowrap", "Time left"));
    tr.setAttribute("data-href", "/r/" + s.id);
    tr.appendChild(dataCell(reviewLink("/r/" + s.id, "view"), "col-action", ""));
    return tr;
  };

  // riskStatus maps the risk of a request to the colour of the dot: low is
  // fine, medium is a warning, high is a danger, and a row with no risk of
  // its own (a join request, a policy change) is quiet.
  const riskStatus = (risk) => {
    if (risk === "low") {
      return "ok";
    }
    if (risk === "medium") {
      return "warn";
    }
    if (risk === "high") {
      return "danger";
    }
    return "muted";
  };

  function sectionEmpty(text) {
    const p = document.createElement("p");
    p.className = "empty";
    p.textContent = text;
    return p;
  }

  // setTabCounts writes the per-tab badge counts: "needs" counts the
  // requests needing you plus the charters waiting plus the agents that
  // asked to join and that the viewer may approve, "waiting" the requests
  // on others, "active" the active charters plus the active pre-approvals
  // plus the requests whose access is in use now.
  // No count on Recent. Called after every refresh; the selected tab is not
  // touched, so the periodic refresh keeps the user on their tab.
  function setTabCounts(needsN, waitingN, activeN) {
    if (window.ajaTabs) {
      window.ajaTabs.setCount("needs", needsN);
      window.ajaTabs.setCount("waiting", waitingN);
      window.ajaTabs.setCount("active", activeN);
    }
  }

  // requestRow builds the row of a pending request: the agent that asked,
  // what it asks for, the target, how long the access would last, the risk
  // and the time the decision has to be made by. A request from an older
  // version carries no readable grant: it shows the agent and the summary
  // text "Request from an older version".
  const requestRow = (s) => {
    const tr = document.createElement("tr");

    // The agent, and how long ago it asked.
    const agent = document.createElement("span");
    agent.textContent = s.agent || "";
    const asked = quietSpan("· " + fmtRelative(s.created_at || 0), "muted small");
    asked.title = fmtWhenTitle(s.created_at || 0);
    tr.appendChild(dataCell([agent, aja.instChip(s.agent_inst), asked], "mono col-token", "Agent"));

    // What it asks for, and why.
    tr.appendChild(dataCell(wantsParts(s), "mono col-wants", "Wants"));

    // The target: the login and the host, or the namespace and the cluster.
    tr.appendChild(dataCell(scopeLabel(s), "mono col-nowrap", "Target"));

    // How long the access would last.
    tr.appendChild(
      dataCell(s.kind === "legacy" ? "—" : fmtDuration(s.ttl_seconds), "mono col-nowrap", "For"),
    );

    // The risk: a dot and the word.
    tr.appendChild(dataStatusCell(s.risk || "—", riskStatus(s.risk), "Risk"));

    // When the decision has to be made.
    tr.appendChild(dataCell(expiresParts(s), "mono col-token", "Expires"));

    // The page where the decision is made.
    tr.setAttribute("data-href", "/r/" + s.id);
    tr.appendChild(dataCell(reviewLink("/r/" + s.id, "Review"), "col-action", ""));
    return tr;
  };

  // wantsParts builds the parts of the "wants" cell: the scope (in mono)
  // and, under it, the reason the agent gave.
  const wantsParts = (s) => {
    const parts = [];
    if (s.kind === "legacy") {
      parts.push(s.reason || "Request from an older version");
      return parts;
    }
    if (s.kind === "aws") {
      parts.push(quietSpan("aws"));
      parts.push(" ");
      parts.push(awsScopeLabel(s));
    } else if (s.kind === "k8s") {
      const rules = s.rules || [];
      if (rules.length > 0) {
        parts.push(k8sRuleLabel(rules[0]));
      }
      if (rules.length > 1) {
        parts.push(quietSpan("+" + (rules.length - 1) + " more"));
      }
    } else if (s.command === "") {
      parts.push(quietSpan("ssh"));
      parts.push(" ");
      parts.push(fullShellBadge());
    } else {
      parts.push(quietSpan("ssh"));
      parts.push(" ");
      parts.push(s.command);
    }
    if (s.reason) {
      parts.push(dataLine(s.reason, "muted small"));
    }
    return parts;
  };

  // fullShellBadge builds the badge that says the request asks for a whole
  // shell.
  const fullShellBadge = () => {
    const span = document.createElement("span");
    span.className = "badge-fullshell";
    span.textContent = "FULL SHELL";
    return span;
  };

  // expiresParts builds the cell that counts down to the end of the
  // decision window.
  const expiresParts = (s) => {
    if (s.kind === "legacy" || !s.approval_expires_at) {
      return "—";
    }
    const span = document.createElement("span");
    span.setAttribute("data-deadline", String(s.approval_expires_at));
    span.textContent = "expires in 0:00";
    return span;
  };

  // appendApprover appends an approver's name to a node: a person's name
  // as-is; an agent (a name starting with "agent:") without the prefix,
  // followed by the small "agent" label chip. An
  // approval granted through a team-lead permission
  // additionally gets the "via team-lead permission" chip.
  function appendApprover(node, name, viaCharter) {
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
  }

  // workerChainLabel shows the delegation chain of a request from a helper
  // agent: "worker-3, delegated by architect (team-lead
  // permission chr_…)"; a plain agent name otherwise. The summary carries
  // agent_name ("<supervisor>/<name>") and via_charter (a raw charter id such
  // as "chr_1").
  function workerChainLabel(s) {
    const i = s.agent_name || "";
    const slash = i.indexOf("/");
    if (slash > 0) {
      const sup = i.substring(0, slash);
      const name = i.substring(slash + 1);
      let label = name + ", delegated by " + sup;
      if (s.via_charter) {
        label += " (team-lead permission " + s.via_charter + "\u2026)";
      }
      return label;
    }
    return s.agent || "";
  }

  // recentRow builds the row of a decided request: who asked, what it asked
  // for, the state of the decision and who decided it.
  // agentCell builds the Agent cell of a decided request: the agent, or the
  // rule that approved the request on its own.
  const agentCell = (s) => {
    const who = document.createElement("span");
    if (s.allow_rule) {
      // The rule that auto-approved the request is shown instead of an
      // approver ("automatic approval" wording).
      who.appendChild(quietSpan("Automatic approval: "));
      const rule = document.createElement("span");
      rule.className = "mono";
      rule.textContent = s.allow_rule;
      who.appendChild(rule);
    } else {
      who.textContent = workerChainLabel(s);
    }
    const cell = dataCell(
      [who, s.allow_rule ? null : aja.instChip(s.agent_inst)],
      "mono col-agent",
      "Agent",
    );
    cell.title = who.textContent + (s.agent_inst ? " (" + s.agent_inst + ")" : "");
    return cell;
  };

  const recentRow = (s) => {
    const tr = document.createElement("tr");
    tr.appendChild(agentCell(s));

    // What it asked for.
    tr.appendChild(dataCell(recentScope(s), "mono col-nowrap", "Wants"));

    // The target.
    tr.appendChild(dataCell(scopeLabel(s), "mono col-nowrap", "Target"));

    // How long the access was for.
    tr.appendChild(
      dataCell(s.kind === "legacy" ? "—" : fmtDuration(s.ttl_seconds), "mono col-nowrap", "For"),
    );

    // The state of the decision: a dot and the word.
    const shown = displayState(s.state, s.fail_error);
    tr.appendChild(dataStatusCell(shown || "—", stateStatus(shown), "State"));

    // Who decided it, and when.
    tr.appendChild(dataCell(decidedParts(s), "", "Decided"));

    // The page of the request.
    tr.setAttribute("data-href", "/r/" + s.id);
    tr.appendChild(dataCell(reviewLink("/r/" + s.id, "view"), "col-action", ""));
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

  // recentScope returns the scope of a decided request: the command, the
  // first K8s rule, or nothing for a request from an older version.
  const recentScope = (s) => {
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
    if (s.decided_by && !s.allow_rule) {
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
    // A cancelled request says why it was cancelled ("Cancelled", or
    // "Cancelled · policy changed" when a policy change cancelled it).
    if (s.state === "cancelled") {
      let why = "Cancelled";
      if (s.cancel_reason === "policy_changed") {
        why = "Cancelled · policy changed";
      } else if (s.cancel_reason === "agent_cancelled") {
        why = "Cancelled · by the agent";
      }
      parts.push(dataLine(why, "muted small"));
    }
    return parts;
  };

  // proposalRow renders a pending policy proposal as a row in the Inbox:
  // who proposes it, what it changes and how many people still have to
  // approve it.
  const proposalRow = (p) => {
    const tr = document.createElement("tr");

    // Who proposes the change.
    const who = document.createElement("span");
    who.textContent = p.proposed_by || "Someone";
    tr.appendChild(dataCell(who, "mono", "Agent"));

    // What it wants, and how many approvals it still needs.
    const need = p.need || 1;
    const approvals =
      (p.approvals || []).length + " of " + need + " " + plural(need, "approval", "approvals");
    tr.appendChild(
      dataCell([quietSpan("change policy"), dataLine(approvals, "muted small")], "", "Wants"),
    );

    // A policy change has no target of its own.
    tr.appendChild(dataCell("—", "", "Target"));

    // What the change does.
    tr.appendChild(dataCell(p.summary || "(no summary)", "col-text", "For"));

    // A policy change carries no risk of its own.
    tr.appendChild(dataStatusCell("—", "muted", "Risk"));

    // When the decision has to be made.
    const expires = document.createElement("span");
    expires.setAttribute("data-deadline", String(p.approval_expires_at || 0));
    expires.textContent = "expires in 0:00";
    tr.appendChild(dataCell(expires, "mono col-token", "Expires"));

    // The page of the proposal.
    tr.setAttribute("data-href", "/access/proposal/" + p.id);
    tr.appendChild(dataCell(reviewLink("/access/proposal/" + p.id, "Review"), "col-action", ""));
    return tr;
  };

  // enrollmentRow renders an agent that asked to join as a row in the
  // Inbox: its name, that it wants to join and what it says it is for. The
  // link goes to the Teams page, where the owner approves it with their
  // passkey.
  const enrollmentRow = (e) => {
    const tr = document.createElement("tr");

    // The agent, and how long ago it asked.
    const name = document.createElement("span");
    name.textContent = e.name || "";
    const asked = quietSpan("· " + fmtRelative(e.requested_at || 0), "muted small");
    asked.title = fmtWhenTitle(e.requested_at || 0);
    tr.appendChild(dataCell([name, asked], "mono", "Agent"));

    // What it wants.
    tr.appendChild(dataCell(quietSpan("join as agent"), "", "Wants"));

    // An agent that asks to join has no target yet.
    tr.appendChild(dataCell("—", "", "Target"));

    // What the agent says it is for, and the labels it asks for (approving
    // the join approves exactly these).
    let askedLabels = (e.labels || []).length ? " · labels " + e.labels.join(", ") : "";
    // The rules those labels put the agent under (an allow rule gives access
    // without approval).
    const putIn = (e.rules || []).map((r) => {
      const note =
        r.decision === "allow"
          ? "access without approval"
          : r.decision === "deny"
            ? "refused"
            : "needs approval";
      return r.decision + " rule " + r.name + " (" + note + ")";
    });
    if (putIn.length > 0) {
      askedLabels += " · these labels put the agent in: " + putIn.join(", ");
    }
    tr.appendChild(dataCell((e.description || "—") + askedLabels, "col-text", "For"));

    // An agent that asks to join carries no risk of its own.
    tr.appendChild(dataStatusCell("—", "muted", "Risk"));

    // The agent waits for a decision, not for an expiry.
    tr.appendChild(dataCell("—", "", "Expires"));

    // The way to the approval.
    tr.appendChild(dataCell(reviewLink("/agents#waiting", "Review"), "col-action", ""));
    return tr;
  };

  // scopeText renders the scope of an automatic approval as one line:
  // ssh "echo hello as readonly on web1", k8s
  // "get pods in aja-lab (cluster prod)".
  function standingScopeText(st) {
    if (st.kind === "k8s") {
      const rules = st.rules_scope || [];
      const bits = [];
      for (let i = 0; i < rules.length; i++) {
        const r = rules[i];
        const verbs = (r.verbs || []).join(", ") || "read";
        const res = r.resource || "";
        const names = r.names || [];
        bits.push(verbs + " " + res + (names.length > 0 ? "/" + names.join(",") : ""));
      }
      let line = bits.join(" · ");
      if (st.namespace) {
        line += " in " + st.namespace;
      }
      if (st.cluster) {
        line += " (cluster " + st.cluster + ")";
      }
      return line;
    }
    const cmd = st.command === "" ? "a full shell" : "run " + st.command;
    return cmd + " as " + (st.login || "") + " on " + (st.host || "");
  }

  // renderStandingItem renders one active automatic approval with its Revoke
  // button (agent, scope, approver, expires,
  // uses).
  function renderStandingItem(st) {
    const item = document.createElement("div");
    item.className = "standing-item";

    const head = document.createElement("span");
    head.className = "head";
    head.textContent = st.agent || "";
    item.appendChild(head);

    const chip = document.createElement("span");
    chip.className = "chip chip-approved";
    chip.textContent = st.kind === "k8s" ? "k8s" : "ssh";
    item.appendChild(chip);

    const scope = document.createElement("span");
    scope.className = "mono muted small standing-scope";
    scope.textContent = standingScopeText(st);
    item.appendChild(scope);

    const meta = document.createElement("span");
    meta.className = "muted small standing-meta";
    appendApprover(meta, st.approved_by && st.approved_by.person ? st.approved_by.person : "");
    meta.appendChild(document.createTextNode(" · until "));
    meta.appendChild(document.createTextNode(fmtWhen(st.expires_at || 0)));
    meta.appendChild(document.createTextNode(" · "));
    meta.appendChild(
      document.createTextNode((st.uses || 0) + " " + plural(st.uses || 0, "use", "uses")),
    );
    item.appendChild(meta);

    if (st.can_revoke) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.textContent = "Revoke";
      let armed = false;
      btn.addEventListener("click", () => {
        if (!armed) {
          // First tap: arm the button (the second tap confirms).
          armed = true;
          btn.textContent = "Tap again to revoke";
          btn.classList.add("confirm");
          setTimeout(() => {
            armed = false;
            btn.textContent = "Revoke";
            btn.classList.remove("confirm");
          }, 4000);
          return;
        }
        armed = false;
        btn.textContent = "Revoke";
        btn.classList.remove("confirm");
        btn.disabled = true;
        fetch("/api/standing/" + st.id + "/revoke", {
          method: "POST",
          headers: { "X-Aja": "1" },
        })
          .then((res) => {
            return res.json().then((out) => {
              return { ok: res.ok, error: out.error || null };
            });
          })
          .then((out) => {
            if (out.ok) {
              toast("Automatic approval revoked.");
              load();
            } else {
              btn.disabled = false;
              toastError(out.error || "unknown");
            }
          })
          .catch((e) => {
            btn.disabled = false;
            toastError(String(e));
          });
      });
      item.appendChild(btn);
    }
    return item;
  }

  // ruleSentenceFor returns the plain-English summary line of the rule with
  // the given name. The /api/policy payload carries the policy model, whose
  // rules carry the rule names in the same order as the summary's rule lines
  // (the non-team, non-settings lines of summary), so the rule is found by
  // name in the model and its sentence is taken from that position in the
  // summary. This matches the Go endpoint handleCharterRules, which looks the
  // rule up by name in the policy model. Returns "" when the rule is no
  // longer in the policy (a policy change revokes the charter, so this only
  // matters for the brief window before the sweep runs).
  function ruleSentenceFor(name, summary, model) {
    const rules = (model && model.rules) || [];
    let idx = -1;
    for (let r = 0; r < rules.length; r++) {
      if (rules[r].name === name) {
        idx = r;
        break;
      }
    }
    if (idx < 0) {
      return "";
    }
    let n = 0;
    for (let j = 0; j < (summary || []).length; j++) {
      const line = summary[j];
      if (line.indexOf("Team ") === 0 || line.indexOf("Policy changes") === 0) {
        continue;
      }
      if (n === idx) {
        return line;
      }
      n++;
    }
    return "";
  }

  // renderCharterWaitingCard builds one "Team-lead permissions waiting" card:
  // supervisor, rules, max helper agents, hours, reason, and a link to the
  // charter page. A pending card is not a permit card, so it
  // has no risk rail.
  function renderCharterWaitingCard(c, summary, model) {
    const a = document.createElement("a");
    a.className = "card-link";
    a.href = "/charters/" + c.id;

    const card = document.createElement("div");
    card.className = "card permit";

    // Line 1: supervisor in bold, relative time, state chip.
    const line1 = document.createElement("div");
    line1.className = "row";
    const who = document.createElement("span");
    who.className = "head";
    who.textContent = c.supervisor;
    line1.appendChild(who);
    const rel = document.createElement("span");
    rel.className = "muted small";
    rel.textContent = "\u00b7 " + fmtRelative(c.created_at || 0);
    rel.title = fmtWhenTitle(c.created_at || 0);
    line1.appendChild(rel);
    const chip = document.createElement("span");
    chip.className = "chip chip-pending";
    chip.textContent = "team-lead permission";
    line1.appendChild(chip);
    card.appendChild(line1);

    // Line 2: the rules, each with its plain-English summary line below
    // (the card shows the rules in plain English).
    const waitingRulesEl = document.createElement("div");
    const waitingRuleList = c.rules || [];
    for (let wr = 0; wr < waitingRuleList.length; wr++) {
      const wrrow = document.createElement("div");
      wrrow.className = "rule-line";
      const wrchip = document.createElement("span");
      wrchip.className = "chip";
      wrchip.textContent = waitingRuleList[wr];
      wrrow.appendChild(wrchip);
      const wsent = ruleSentenceFor(waitingRuleList[wr], summary, model);
      if (wsent) {
        const wrspan = document.createElement("span");
        wrspan.className = "muted small";
        wrspan.textContent = " \u2014 " + wsent;
        wrrow.appendChild(wrspan);
      }
      waitingRulesEl.appendChild(wrrow);
    }
    card.appendChild(waitingRulesEl);

    // Line 3: max helper agents and hours.
    const line3 = document.createElement("div");
    line3.className = "card-meta";
    line3.textContent =
      "up to " +
      c.max_workers +
      " " +
      plural(c.max_workers, "helper agent", "helper agents") +
      " \u00b7 " +
      c.hours +
      " h";
    card.appendChild(line3);

    // Line 4: the supervisor's reason.
    if (c.reason) {
      const reason = document.createElement("p");
      reason.className = "reason";
      reason.textContent = c.reason;
      card.appendChild(reason);
    }

    a.appendChild(card);
    return a;
  }

  // renderActiveCharterItem builds one "Active team-lead permissions" row:
  // supervisor, rules, expires, live helper agent names, and the Revoke
  // button: the first tap arms it ("Tap again"), the second confirms (no
  // browser confirm dialog, which the page never uses).
  function renderActiveCharterItem(c, summary, model) {
    const item = document.createElement("div");
    item.className = "standing-item";

    const head = document.createElement("span");
    head.className = "head";
    head.textContent = c.supervisor;
    item.appendChild(head);

    const chip = document.createElement("span");
    chip.className = "chip chip-approved";
    chip.textContent = "team-lead permission";
    item.appendChild(chip);

    const activeRulesEl = document.createElement("div");
    const activeRuleList = c.rules || [];
    for (let ar = 0; ar < activeRuleList.length; ar++) {
      const arrow = document.createElement("div");
      arrow.className = "rule-line";
      const archip = document.createElement("span");
      archip.className = "chip";
      archip.textContent = activeRuleList[ar];
      arrow.appendChild(archip);
      const asent = ruleSentenceFor(activeRuleList[ar], summary, model);
      if (asent) {
        const arspan = document.createElement("span");
        arspan.className = "muted small";
        arspan.textContent = " \u2014 " + asent;
        arrow.appendChild(arspan);
      }
      activeRulesEl.appendChild(arrow);
    }
    item.appendChild(activeRulesEl);

    const workersEl = document.createElement("span");
    workersEl.className = "mono muted small standing-scope";
    const workers = c.workers || [];
    if (workers.length === 0) {
      workersEl.textContent = "no live helper agents";
    } else {
      workersEl.textContent = workers.join(", ");
    }
    item.appendChild(workersEl);

    const meta = document.createElement("span");
    meta.className = "muted small standing-meta";
    meta.textContent = "until " + fmtWhen(c.expires_at || 0);
    meta.title = fmtWhenTitle(c.expires_at || 0);
    const countdown = document.createElement("span");
    countdown.setAttribute("data-deadline", String(c.expires_at));
    countdown.textContent = "expires in 0:00";
    meta.appendChild(document.createTextNode(" \u00b7 "));
    meta.appendChild(countdown);
    item.appendChild(meta);

    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = "Revoke";
    let armed = false;
    btn.addEventListener("click", () => {
      if (!armed) {
        // First tap: arm the button (the second tap confirms).
        armed = true;
        btn.textContent = "Tap again to revoke";
        btn.classList.add("confirm");
        setTimeout(() => {
          armed = false;
          btn.textContent = "Revoke";
          btn.classList.remove("confirm");
        }, 4000);
        return;
      }
      armed = false;
      btn.textContent = "Revoke";
      btn.classList.remove("confirm");
      btn.disabled = true;
      fetch("/api/charters/" + c.id + "/revoke", {
        method: "POST",
        headers: { "X-Aja": "1" },
      })
        .then((res) => {
          return res.json().then((out) => {
            return { ok: res.ok, error: out.error || null };
          });
        })
        .then((out) => {
          if (out.ok) {
            toast("Team-lead permission revoked.");
            load();
          } else {
            btn.disabled = false;
            toastError(out.error || "unknown");
          }
        })
        .catch((e) => {
          btn.disabled = false;
          toastError(String(e));
        });
    });
    item.appendChild(btn);
    return item;
  }

  // fillSection fills the list element el with rendered items. When there
  // are no items it shows the empty-state line, and — when the section has a
  // title — hides the whole section (title + hint) instead
  // (hide empty sections). titleId is the section's <h2> id ("" for sections
  // with no title); hintId is the id of the section-hint <p> above the list
  // ("" when there is none).
  function fillSection(el, items, render, emptyText, titleId, hintId, hideEmpty) {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
    const empty = items.length === 0;
    if (empty && !hideEmpty) {
      el.appendChild(sectionEmpty(emptyText));
    } else if (!empty) {
      for (let i = 0; i < items.length; i++) {
        el.appendChild(render(items[i]));
      }
    }
    if (titleId) {
      const title = document.getElementById(titleId);
      if (title) {
        title.hidden = empty;
      }
      const hint = hintId ? document.getElementById(hintId) : null;
      if (hint) {
        hint.hidden = empty;
      }
    }
  }

  // fillTable fills the list element el with a table: the header row with the column names and one row per item. When there are
  // no items it shows the empty-state line instead of the table.
  const fillTable = (el, items, renderRow, headers, emptyText, titleId, hintId, hideEmpty) => {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
    const empty = items.length === 0;
    if (empty && !hideEmpty) {
      el.appendChild(sectionEmpty(emptyText));
    } else if (!empty) {
      const rows = items.map((item) => renderRow(item));
      el.appendChild(dataSection(dataTable(headers, rows)));
    }
    if (titleId) {
      const title = document.getElementById(titleId);
      if (title) {
        title.hidden = empty;
      }
      const hint = hintId ? document.getElementById(hintId) : null;
      if (hint) {
        hint.hidden = empty;
      }
    }
  };

  // renderInbox fills the six sections from the /api/inbox, /api/policy/proposals
  // and /api/standing data plus the pending and active charters and the agents that asked to join.
  function renderInbox(
    data,
    proposals,
    standings,
    pendingCharters,
    activeCharters,
    policyData,
    enrollments,
  ) {
    const needs = document.getElementById("needs-list");
    const waiting = document.getElementById("waiting-list");
    const recent = document.getElementById("recent-list");
    const standingsEl = document.getElementById("standing-list");

    const items = data.pending || [];
    const needsItems = [];
    const waitingItems = [];
    for (let i = 0; i < items.length; i++) {
      // "Needs you" is pending, can_approve. "Waiting on
      // others" is pending, you cannot approve or you have already approved:
      // can_approve stays true after you approve, so detect that from the
      // approvals list.
      const s = items[i];
      const alreadyApproved = (s.approvals || []).some((a) => {
        return a.person === meta("person");
      });
      if (s.can_approve && !alreadyApproved) {
        needsItems.push(s);
      } else {
        waitingItems.push(s);
      }
    }

    // pending proposals appear in the Inbox under "Needs
    // you" for policy approvers, as cards "<person> proposes a policy change:
    // <summary>", opening the proposal page. (For non-approvers they wait on
    // someone else.)
    const propNeeds = (proposals || []).filter((p) => {
      return p.can_approve && !p.already_approved;
    });
    const propWaiting = (proposals || []).filter((p) => {
      return !(p.can_approve && !p.already_approved);
    });

    // The agents that asked to join. The server says who may
    // approve them (can_approve: an owner may, an admin may not): those
    // cards are in "Needs you", the others wait on an owner.
    const enrollList = enrollments || [];
    const enrollNeeds = [];
    const enrollWaiting = [];
    for (let en = 0; en < enrollList.length; en++) {
      const enroll = { kind: "enrollment", enrollment: enrollList[en] };
      if (enrollList[en].can_approve) {
        enrollNeeds.push(enroll);
      } else {
        enrollWaiting.push(enroll);
      }
    }

    // When nothing needs you at all (no requests, no proposals,
    // no team-lead permissions waiting, no agent waiting to join), the tab
    // shows only one line.
    const nothingNeedsYou =
      needsItems.length + propNeeds.length + (pendingCharters || []).length === 0 &&
      enrollNeeds.length === 0;

    fillTable(
      needs,
      needsItems.concat(propNeeds).concat(enrollNeeds),
      inboxRow,
      pendingHeaders,
      "Nothing waiting. Requests from agents appear here" +
        (notifyOn
          ? ", and you'll get a notification."
          : ". Notifications are off. Keep this page open, or set them up in Your settings."),
      null,
      null,
      nothingNeedsYou,
    );
    const needsEmptyEl = document.getElementById("needs-empty");
    const needsHintEl = document.getElementById("needs-hint");
    if (needsEmptyEl) {
      needsEmptyEl.hidden = !nothingNeedsYou;
    }
    if (needsHintEl) {
      needsHintEl.hidden = nothingNeedsYou;
    }
    fillTable(
      waiting,
      waitingItems.concat(propWaiting).concat(enrollWaiting),
      inboxRow,
      pendingHeaders,
      "Nothing is waiting on others. If a request needs more than your approval, it shows up here.",
    );
    fillTable(recent, data.recent || [], recentRow, decidedHeaders, "No decisions yet.");
    const inUseEl = document.getElementById("active-use-list");
    const inUse = inUseItems(data);
    if (inUseEl) {
      fillTable(inUseEl, inUse, inUseRow, inUseHeaders, "No access in use now.");
    }
    fillSection(
      standingsEl,
      standings || [],
      renderStandingItem,
      "No active automatic approvals. Approve a request with a duration to add one.",
    );
    // Charters waiting: pending charters (for the people in policy_approvers).
    const waitingChartersEl = document.getElementById("charter-waiting-list");
    // Active charters: supervisor, rules, expires, live workers, Revoke.
    const activeChartersEl = document.getElementById("charter-active-list");
    const summary = policyData ? policyData.summary : null;
    const model = policyData ? policyData.model : null;
    if (waitingChartersEl) {
      fillSection(
        waitingChartersEl,
        pendingCharters || [],
        (c) => {
          return renderCharterWaitingCard(c, summary, model);
        },
        "No team-lead permissions waiting for approval.",
        "charter-waiting-title",
        "charter-waiting-hint",
        true,
      );
    }
    if (activeChartersEl) {
      fillSection(
        activeChartersEl,
        activeCharters || [],
        (c) => {
          return renderActiveCharterItem(c, summary, model);
        },
        "No active team-lead permissions. Approve one to give a supervisor a limited permission over its helper agents.",
        "charter-active-title",
      );
    }

    // The Inbox count in the menu comes from the server (GET /api/attention,
    // refreshed with every load above): it counts what needs this person.
    // Tab counts: "needs" is the requests needing you plus the charters
    // waiting plus the agents that asked to join and that the viewer may
    // approve, "waiting" the requests waiting on others, "active" the active
    // charters plus the active pre-approvals. No count on Recent.
    const needsTotal =
      needsItems.length + enrollNeeds.length + propNeeds.length + (pendingCharters || []).length;
    const leadsN = (activeCharters || []).length;
    const autoN = (standings || []).length;
    setTabCounts(
      needsTotal,
      waitingItems.length + enrollWaiting.length,
      leadsN + autoN + inUse.length,
    );
    tickCountdowns();
  }

  // inboxRow dispatches to the right row builder: a policy proposal and an
  // agent that asked to join are rows of the same table as the requests.
  const inboxRow = (item) => {
    if (item.kind === "policy_proposal" || item.proposed_by) {
      return proposalRow(item);
    }
    if (item.kind === "enrollment") {
      return enrollmentRow(item.enrollment);
    }
    return requestRow(item);
  };

  function tickCountdowns() {
    const nowSec = Math.floor(Date.now() / 1000);
    const ending = document.querySelectorAll("[data-ends]");
    for (let e = 0; e < ending.length; e++) {
      const left = parseInt(ending[e].getAttribute("data-ends"), 10) - nowSec;
      ending[e].textContent = left > 0 ? fmtCountdown(left) + " left" : "ended";
    }
    const nodes = document.querySelectorAll("[data-deadline]");
    for (let i = 0; i < nodes.length; i++) {
      const deadline = parseInt(nodes[i].getAttribute("data-deadline"), 10);
      const remaining = deadline - nowSec;
      nodes[i].textContent = "expires in " + fmtCountdown(remaining);
      if (remaining < 60) {
        nodes[i].classList.add("countdown-urgent");
      }
    }
  }

  function showSkeleton() {
    // Skeleton rows in the two card sections and the recent list, removed
    // again once the real content renders.
    const ids = ["needs-list", "waiting-list", "recent-list"];
    for (let i = 0; i < ids.length; i++) {
      const el = document.getElementById(ids[i]);
      if (!el) {
        continue;
      }
      const existing = el.querySelector(".skeleton-row");
      if (existing) {
        continue;
      }
      const row = document.createElement("div");
      row.className = "skeleton-row";
      row.setAttribute("aria-hidden", "true");
      const b1 = document.createElement("div");
      b1.className = "skeleton w75";
      const b2 = document.createElement("div");
      b2.className = "skeleton w50";
      const b3 = document.createElement("div");
      b3.className = "skeleton w25";
      row.appendChild(b1);
      row.appendChild(b2);
      row.appendChild(b3);
      el.appendChild(row);
    }
  }

  // removeSkeletons removes the skeleton rows added by showSkeleton.
  function removeSkeletons() {
    const rows = document.querySelectorAll(".skeleton-row");
    for (let i = 0; i < rows.length; i++) {
      rows[i].remove();
    }
  }

  let notifyOn = false; // true once /api/notify/prefs reports a configured channel

  // The page refreshes itself every 3 s and the refresh must not
  // flash. Three rules keep the page steady:
  //   - the grey placeholders belong to the first load only (loadedOnce),
  //   - a refresh that brings the same data leaves the page alone
  //     (lastRendered holds the data that is on screen),
  //   - a failed refresh keeps the content on screen and stays quiet; the
  //     error is shown only when 3 refreshes in a row have failed
  //     (refreshFailures).
  let loadedOnce = false; // true after the first successful render
  let lastRendered = null; // the data on screen, as a string
  let refreshFailures = 0; // refreshes in a row that failed
  let refreshErrorShown = false; // the error of the current streak was shown

  // refreshFailed handles a failed background refresh: the content on
  // screen stays, no toast is shown and the page says nothing until 3
  // refreshes in a row have failed.
  function refreshFailed(message) {
    refreshFailures++;
    if (refreshFailures < 3 || refreshErrorShown) {
      return;
    }
    // A failed background refresh never shows a toast. The error in
    // the page is shown only when 3 refreshes in a row have failed.
    refreshErrorShown = true;
    const err = document.getElementById("inbox-error");
    if (err) {
      window.ajaShow(err, message);
    }
  }

  // clearRefreshError takes the quiet error away again and starts the count
  // of failed refreshes over.
  function clearRefreshError() {
    refreshFailures = 0;
    refreshErrorShown = false;
    const err = document.getElementById("inbox-error");
    if (err && err.textContent) {
      window.ajaShow(err, "");
    }
  }

  // The side column (#inbox-side) explains the page while it waits:
  // a "How aja works" sequence
  // and a "Getting started" checklist ticked from real data. It is built
  // once, then updated in place by renderSide on every refresh: a number is
  // touched only when it changes (no flashing).
  let sideBuilt = false; // true once buildSide has populated #inbox-side

  // The side column follows the width of the window. A phone (below
  // 700px) shows one "How aja works" link and the
  // checklist as a single line; a wider window shows the whole column.
  // The media query is read live, so a resize is picked up.
  const phoneMedia = window.matchMedia ? window.matchMedia("(max-width: 699px)") : null;

  // isPhoneLayout reports whether the window is a phone's width.
  function isPhoneLayout() {
    return !!(phoneMedia && phoneMedia.matches);
  }

  // buildSide populates the empty #inbox-side: the "How aja works"
  // card (numbered steps + a "Read the docs"
  // link) and the "Getting started" card (the checklist, the "N of 5 done"
  // progress line and the one-line "Setup complete" fold). On phones the
  // steps and the checklist (incomplete only) are hidden by CSS; the
  // checklist's hidden state is set by renderSide.
  function buildSide() {
    const side = document.getElementById("inbox-side");
    if (!side) {
      return null;
    }
    sideBuilt = true;

    // How aja works: the three numbered steps and a "Read the docs" link.
    // The steps live inside a <details> toggle so a phone can expand them
    // from the one-line "How aja works →" link; on a wide screen (from
    // 1100px) the summary line is hidden by CSS, so the toggle is opened
    // there and the steps show inline next to the card title.
    const how = document.createElement("div");
    how.className = "card";
    how.id = "inbox-how-card";
    const howH2 = document.createElement("h2");
    // On a phone the heading is hidden: the one-line
    // "How aja works →" link carries the name.
    howH2.className = "inbox-how-title";
    howH2.id = "inbox-how-title";
    howH2.textContent = "How aja works";
    how.appendChild(howH2);
    const toggle = document.createElement("details");
    toggle.className = "inbox-steps-toggle";
    toggle.id = "inbox-steps-toggle";
    const toggleSum = document.createElement("summary");
    toggleSum.textContent = "How aja works";
    const steps = document.createElement("ol");
    steps.className = "inbox-steps";
    const stepTexts = [
      "An agent asks for access: what, where, why and for how long.",
      "You check it and approve with your passkey, or a rule approves routine requests.",
      "aja creates the access for that job only. It ends by itself, and everything is in History.",
    ];
    for (let st = 0; st < stepTexts.length; st++) {
      const li = document.createElement("li");
      li.textContent = stepTexts[st];
      steps.appendChild(li);
    }
    const docs = document.createElement("p");
    docs.className = "inbox-docs small";
    const docsA = document.createElement("a");
    docsA.href = "/docs";
    docsA.textContent = "Read the docs";
    docs.appendChild(docsA);
    toggle.appendChild(toggleSum);
    toggle.appendChild(steps);
    toggle.appendChild(docs);
    how.appendChild(toggle);
    side.appendChild(how);

    // On a wide screen the steps are always visible. The
    // summary line is hidden by CSS there, so a closed <details> would
    // hide the steps with it: the toggle is therefore opened whenever the
    // screen is wide (and closed again when it is not). This does not
    // depend on localStorage. A phone keeps its own choice there (the
    // steps start collapsed).
    const STEPS_KEY = "aja.inbox.stepsExpanded";
    const wideMedia = window.matchMedia ? window.matchMedia("(min-width: 1100px)") : null;
    let wideScreen = !!(wideMedia && wideMedia.matches);

    // stepsExpanded reads the phone's last choice (defaulting to
    // collapsed). localStorage may be unavailable (private mode): the
    // toggle then works for this visit only.
    function stepsExpanded() {
      try {
        return localStorage.getItem(STEPS_KEY) === "1";
      } catch {
        return false;
      }
    }

    // applySteps opens the toggle on a wide screen (the steps are always
    // visible there) and restores the phone's choice on a narrow screen.
    function applySteps() {
      toggle.open = wideScreen ? true : stepsExpanded();
    }

    applySteps();
    toggle.addEventListener("toggle", () => {
      if (wideScreen) {
        // The wide screen always shows the steps: there is nothing to
        // remember.
        return;
      }
      try {
        localStorage.setItem(STEPS_KEY, toggle.open ? "1" : "0");
      } catch {
        // Ignore: nothing to remember.
      }
    });
    if (wideMedia) {
      const onWideChange = function (e) {
        wideScreen = !!e.matches;
        applySteps();
      };
      if (typeof wideMedia.addEventListener === "function") {
        wideMedia.addEventListener("change", onWideChange);
      } else if (typeof wideMedia.addListener === "function") {
        wideMedia.addListener(onWideChange);
      }
    }

    // Getting started: the checklist. Each item links where to do it and is
    // ticked by renderSide from the data the page already loads.
    const start = document.createElement("div");
    start.className = "card";
    start.id = "inbox-check-card";
    const startH2 = document.createElement("h2");
    // On a phone the heading is hidden: the one-line
    // "Getting started: N of 5 done ›" carries the name.
    startH2.className = "inbox-check-title";
    startH2.id = "inbox-check-title";
    startH2.textContent = "Getting started";
    start.appendChild(startH2);
    // The phone line: "Getting started: N of 5 done ›". On a phone the
    // checklist is one line until it is expanded.
    const phoneLine = document.createElement("button");
    phoneLine.type = "button";
    phoneLine.className = "inbox-check-summary";
    phoneLine.id = "inbox-check-summary";
    phoneLine.setAttribute("aria-expanded", "false");
    phoneLine.setAttribute("aria-controls", "inbox-checklist");
    phoneLine.textContent = "Getting started: 0 of 5 done \u203a";
    start.appendChild(phoneLine);
    const progress = document.createElement("p");
    progress.className = "inbox-check-progress small";
    progress.id = "inbox-check-progress";
    progress.textContent = "0 of 5 done";
    start.appendChild(progress);
    const list = document.createElement("ul");
    list.className = "inbox-checklist";
    list.id = "inbox-checklist";
    const checkItems = [
      {
        id: "inbox-check-connect",
        label: "Connect a server or cluster",
        href: "/docs/add-ssh-host",
      },
      { id: "inbox-check-team", label: "Create a team with members", href: "/teams" },
      { id: "inbox-check-rule", label: "Add a rule", href: "/rules" },
      {
        id: "inbox-check-request",
        label: "An agent made its first request",
        href: "/docs/connect-agent",
      },
      { id: "inbox-check-notify", label: "Turn on notifications", href: "/settings#notifications" },
    ];
    for (let k = 0; k < checkItems.length; k++) {
      const item = document.createElement("li");
      item.id = checkItems[k].id;
      const box = document.createElement("span");
      box.className = "inbox-check-box";
      box.setAttribute("aria-hidden", "true");
      box.textContent = "";
      const lab2 = document.createElement("a");
      lab2.className = "inbox-check-label";
      lab2.href = checkItems[k].href;
      lab2.textContent = checkItems[k].label;
      item.appendChild(box);
      item.appendChild(lab2);
      list.appendChild(item);
    }
    start.appendChild(list);

    // The one-line fold, shown when all 5 are done: "Setup complete" with
    // a "Show" button (and a "Hide" button when the list is unfolded).
    const complete = document.createElement("div");
    complete.id = "inbox-check-complete";
    complete.hidden = true;
    const completeP = document.createElement("p");
    completeP.className = "small";
    completeP.textContent = "Setup complete";
    const show = document.createElement("button");
    show.type = "button";
    show.id = "inbox-check-show";
    show.textContent = "Show";
    const hide = document.createElement("button");
    hide.type = "button";
    hide.id = "inbox-check-hide";
    hide.textContent = "Hide";
    hide.hidden = true;
    // Show and Hide take turns: one button of the row is visible at a time.
    const completeRow = document.createElement("div");
    completeRow.className = "btnrow";
    completeRow.appendChild(show);
    completeRow.appendChild(hide);
    complete.appendChild(completeP);
    complete.appendChild(completeRow);
    start.appendChild(complete);
    side.appendChild(start);

    // The fold of the completed checklist: "Show" brings the list back,
    // "Hide" folds it away again. Both remember the choice,
    // so the list is where the person left it after the next reload.
    show.addEventListener("click", () => {
      checkState.folded = false;
      rememberChecklistFolded(false);
      applyChecklist();
    });
    hide.addEventListener("click", () => {
      checkState.folded = true;
      rememberChecklistFolded(true);
      applyChecklist();
    });
    // The phone line expands the checklist.
    phoneLine.addEventListener("click", () => {
      checkState.phoneOpen = !checkState.phoneOpen;
      applyChecklist();
    });

    return side;
  }

  // The last refresh's data, kept so the "Show" fold can re-render.
  let sideLastData = null;
  let sideLastPolicy = null;
  let sideLastPrefs = null;
  let sideLastCatalog = null;

  // checkState holds what the checklist shows right now: whether all 5
  // items are done, whether the completed checklist is folded (the one-line
  // "Setup complete") and whether the phone line is expanded.
  const checkState = { allDone: false, wasAllDone: false, folded: true, phoneOpen: false };

  // FOLD_KEY is where the fold of the completed checklist is remembered
  // ("1" = folded, "0" = unfolded).
  const FOLD_KEY = "aja.inbox.checklistFolded";

  // checklistFolded reads the remembered fold. Without a memory (a first
  // visit, or private mode) the completed checklist is folded to its one
  // line.
  function checklistFolded() {
    try {
      const v = localStorage.getItem(FOLD_KEY);
      if (v === null || v === "") {
        return true;
      }
      return v === "1";
    } catch {
      // localStorage unavailable (private mode): the fold works for this
      // visit only.
      return true;
    }
  }

  // rememberChecklistFolded writes the fold (or the unfolding) so the list
  // is where the person left it after the next reload.
  function rememberChecklistFolded(folded) {
    try {
      localStorage.setItem(FOLD_KEY, folded ? "1" : "0");
    } catch {
      // Ignore: nothing to remember.
    }
  }

  // setHidden shows or hides an element, but only when the state changed
  // (no flashing).
  function setHidden(el, hidden) {
    if (!el) {
      return;
    }
    if (!!el.hidden === !!hidden) {
      return;
    }
    el.hidden = !!hidden;
  }

  // applyChecklist writes the checklist's state on the screen: the list,
  // the progress line, the phone line and the "Setup complete" fold. Every
  // element is touched only when its state changed (no flashing).
  //
  // On a phone the checklist is one line ("Getting started: N of 5 done ›")
  // until it is expanded, and it is not there at all once all 5 are done.
  // On a wider screen the list is shown until it is
  // folded away behind "Setup complete".
  function applyChecklist() {
    const card = document.getElementById("inbox-check-card");
    const list = document.getElementById("inbox-checklist");
    if (!card || !list) {
      return;
    }
    const phone = isPhoneLayout();
    const done = checkState.allDone;
    const folded = checkState.folded;
    const listHidden = phone ? done || !checkState.phoneOpen : done && folded;
    setHidden(card, phone && done);
    // Once setup is complete nothing here needs explaining any more.
    setHidden(document.getElementById("inbox-how-card"), done);
    setHidden(list, listHidden);
    setHidden(document.getElementById("inbox-check-progress"), phone || (done && folded));
    setHidden(document.getElementById("inbox-check-complete"), phone || !done);
    setHidden(document.getElementById("inbox-check-show"), phone || !done || !folded);
    setHidden(document.getElementById("inbox-check-hide"), phone || !done || folded);
    const summary = document.getElementById("inbox-check-summary");
    if (summary) {
      const expanded = phone && checkState.phoneOpen ? "true" : "false";
      if (summary.getAttribute("aria-expanded") !== expanded) {
        summary.setAttribute("aria-expanded", expanded);
      }
    }
  }

  // sideState holds the values renderSide has last put on screen, so a
  // refresh that brings the same data touches nothing (no flashing).
  const sideState = {
    checks: { connect: false, team: false, rule: false, request: false, notify: false },
  };

  // renderSide updates the side column from one refresh's data. A checklist item is touched only
  // when its tick state changed. When all 5 are done, the list folds to the
  // one-line "Setup complete" (re-remembered from localStorage); the
  // checklist then shows on phones only while incomplete.
  function renderSide(data, policyData, prefs, catalog) {
    const side = document.getElementById("inbox-side");
    if (!side) {
      return;
    }
    if (!sideBuilt) {
      buildSide();
    }
    // Keep the last refresh's data so the "Show" fold can re-render.
    sideLastData = data;
    sideLastPolicy = policyData;
    sideLastPrefs = prefs;
    sideLastCatalog = catalog;

    const all = (data.pending || []).concat(data.recent || []);

    // The checklist, ticked from real data: the catalog (a connected host
    // or cluster), the policy (a team with a member, a rule) and the inbox
    // (any request at all). Notifications come from the same settings API
    // the Notifications tab reads: a channel that is configured counts, with
    // or without a token (the token is optional).
    const checks = {
      connect: !!(
        catalog &&
        ((catalog.hosts && catalog.hosts.length) || (catalog.clusters && catalog.clusters.length))
      ),
      team: false,
      rule: false,
      request: all.length > 0,
      notify: !!(prefs && prefs.ntfy),
    };
    const model = policyData ? policyData.model : null;
    if (model) {
      const groups = model.groups || [];
      for (let g = 0; g < groups.length; g++) {
        if ((groups[g].members || []).length > 0) {
          checks.team = true;
          break;
        }
      }
      checks.rule = (model.rules || []).length > 0;
    }

    setCheck("inbox-check-connect", checks.connect, sideState.checks.connect);
    setCheck("inbox-check-team", checks.team, sideState.checks.team);
    setCheck("inbox-check-rule", checks.rule, sideState.checks.rule);
    setCheck("inbox-check-request", checks.request, sideState.checks.request);
    setCheck("inbox-check-notify", checks.notify, sideState.checks.notify);
    sideState.checks = checks;

    // "N of 5 done", the phone line, and the fold when all 5 are done.
    let done = 0;
    for (const key in checks) {
      if (checks[key]) {
        done++;
      }
    }
    const want = done + " of 5 done";
    const progress = document.getElementById("inbox-check-progress");
    if (progress) {
      if (progress.textContent !== want) {
        progress.textContent = want;
      }
    }
    const summary = document.getElementById("inbox-check-summary");
    if (summary) {
      const wantLine = "Getting started: " + want + " \u203a";
      if (summary.textContent !== wantLine) {
        summary.textContent = wantLine;
      }
    }
    // The fold: while all 5 are done the checklist folds to the one line
    // "Setup complete" (the person brings the list back with "Show"). The
    // choice is remembered and read when the checklist
    // becomes complete.
    const allDone = done === 5;
    if (allDone && !checkState.wasAllDone) {
      checkState.folded = checklistFolded();
    }
    checkState.allDone = allDone;
    checkState.wasAllDone = allDone;
    applyChecklist();
  }

  // setCheck ticks (or unticks) one checklist item, only when its state
  // changed (no flashing).
  // setCheckState writes the state of a checklist item as a visually hidden
  // word after the label (aria-checked is not allowed on a list item).
  function setCheckState(item, word) {
    let state = item.querySelector(".inbox-check-state");
    if (!state) {
      state = document.createElement("span");
      state.className = "visually-hidden inbox-check-state";
      item.appendChild(state);
    }
    state.textContent = ", " + word;
  }

  function setCheck(id, on, wasOn) {
    if (on === wasOn) {
      return;
    }
    const item = document.getElementById(id);
    if (!item) {
      return;
    }
    const box = item.querySelector(".inbox-check-box");
    if (box) {
      box.textContent = on ? "\u2713" : "";
    }
    if (on) {
      item.classList.add("inbox-check-done");
      setCheckState(item, "done");
    } else {
      item.classList.remove("inbox-check-done");
      setCheckState(item, "not done");
    }
  }

  // ---------------------------------------------------------------------------
  // Finish setup: while the model has no roles block,
  // the bootstrap person sees one card at the top of the Inbox that creates
  // the one bootstrap proposal and takes them to approve it with their
  // passkey. The proposal is a proposal for the People text: the People text
  // in force plus a roles block that names the person as the only owner. The
  // UI reuses the propose flow: the proposal is created here, the page
  // navigates to the proposal page, and the confirmation of the approval is
  // the toast there. The card is rendered hidden by the server (only for the
  // signed-in person when the model has no roles block; a model with no roles
  // block has no owner, so the signed-in person is a member) and un-hidden
  // here after the policy has been read. It fails closed: no policy, or a
  // model with a roles block, or a person who is not an approver -> the card
  // stays hidden. Only the bootstrap person can create the bootstrap proposal
  // in the first place (the server refuses it for everybody else), so the
  // card is harmless for the other members of a model with no roles block.

  // bootstrapText returns the bootstrap proposal's text: the People text in
  // force plus the roles block naming the signed-in person the only owner, or
  // null when the People text already has a roles block (the card would then
  // be hidden). The proposal must differ from the People text in force by
  // nothing but the roles block (the server's mayProposeRoles check), except
  // in a one-person install (fewer than two distinct people in the approver
  // teams, counted by the server and given to the page as
  // policy_approver_count): there the same proposal also writes two_person =
  // false into the governance block explicitly, so the single approver may approve their own proposals once
  // the roles block exists.
  function bootstrapText(currentText) {
    const t = (currentText || "").replace(/\r\n/g, "\n");
    if (/^roles\s*\{/m.test(t)) {
      return null;
    }
    const person = meta("person") || "";
    let body = t.replace(/\s+$/, "");
    if (policyApproverCount(t) < 2 && /^governance\s*\{/m.test(body)) {
      // A one-person install: write two_person = false explicitly in the
      // governance block, in place of a value that is there already.
      body = body.replace(/^( {2}two_person\s*=.*)\n/m, "");
      body = body.replace(/^(governance\s*\{[^}]*?)\s*\n\}/m, "$1\n  two_person = false\n}");
    }
    return 'roles {\n  owners = ["' + person + '"]\n}\n' + (body ? "\n" + body + "\n" : "");
  }

  // mePolicyApproverCount holds the policy_approver_count the server sent
  // in /api/me (the distinct people in the policy_approvers groups,
  // counted by the server exactly as the bootstrap exception counts them
  // in distinctPolicyApproverCount). The page reads it
  // here instead of parsing the policy text.
  let mePolicyApproverCount = NaN;

  // policyApproverCount returns the number of distinct people in the
  // policy_approvers groups, as the server counts it (the bootstrap
  // exception's two-person check): the value the server computed under
  // its own lock (distinctPolicyApproverCount, owner_approval.go) and sent
  // to the page in /api/me. Fails closed to 0 when the
  // server has not sent it.
  function policyApproverCount(t) {
    const n = parseInt(mePolicyApproverCount, 10);
    return isNaN(n) ? 0 : n;
  }

  // createBootstrapProposal creates the one bootstrap proposal (POST
  // /api/policy/proposals with the current base version) and, on success,
  // navigates to the proposal page to approve it with the passkey. Every
  // failure path shows its error in the card's result line and re-enables
  // the button (the first click must work and show any error).
  function createBootstrapProposal(btn) {
    // The one-person check reads the count the server computed for this
    // session, so fetch /api/me first; if it fails the
    // page's meta tag value is used.
    const meP = fetch("/api/me")
      .then((res) => {
        if (res.ok) {
          return res.json();
        }
        return null;
      })
      .catch(() => {
        return null;
      });
    return Promise.all([meP, fetch("/api/policy?text=people", { headers: { "X-Aja": "1" } })])
      .then((results) => {
        const me = results[0];
        const res = results[1];
        if (res.status === 401) {
          throw new Error("unauthenticated");
        }
        if (me) {
          mePolicyApproverCount = me.policy_approver_count;
        }
        return res.json().then((p) => {
          return { status: res.status, p };
        });
      })
      .then((r) => {
        if (!r || !r.p) {
          throw new Error("unknown");
        }
        const text = bootstrapText(r.p.text);
        if (!text) {
          // The policy has a roles block now: the card is out of date.
          window.location.reload();
          return null;
        }
        return fetch("/api/policy/proposals", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-Aja": "1" },
          body: JSON.stringify({
            text_name: "people",
            text,
            base_version: r.p.version,
            summary: "Make myself the owner",
          }),
        }).then((resp) => {
          return resp.json().then((out) => {
            return { status: resp.status, out };
          });
        });
      })
      .then((r) => {
        if (!r) {
          return;
        }
        if (r.status === 201 && r.out && r.out.id) {
          window.location.href = "/access/proposal/" + r.out.id;
        } else {
          showBootstrapError(
            (r.out &&
              (r.out.error || (r.out.errors && r.out.errors[0] && r.out.errors[0].message))) ||
              "unknown",
            btn,
          );
        }
      })
      .catch((e) => {
        showBootstrapError(String(e), btn);
      });
  }

  // showBootstrapError shows the error of a failed bootstrap proposal in
  // the card's result line (mapped to plain words where possible) and
  // re-enables the button, so the person can try again.
  function showBootstrapError(code, btn) {
    const msg = aja.el("finish-setup-result");
    if (msg) {
      msg.textContent = "Could not create the proposal: " + friendlyErrorText(code || "unknown");
      msg.hidden = false;
      msg.classList.add("error");
    }
    if (btn) {
      btn.disabled = false;
    }
  }

  // wireFinishSetup wires the Finish setup card (only the Inbox carries
  // the card; elsewhere this is a no-op). The card is shown when the
  // policy has no roles block (the bootstrap person is the only one who
  // may create the bootstrap proposal, and the server refuses it for
  // everybody else), and hidden when the policy has a roles block.
  function wireFinishSetup() {
    const btn = aja.el("finish-setup-btn");
    if (!btn) {
      return;
    }
    btn.addEventListener("click", () => {
      btn.disabled = true;
      const msg = aja.el("finish-setup-result");
      if (msg) {
        msg.hidden = true;
      }
      createBootstrapProposal(btn);
    });
  }

  // showFinishSetupCard shows or hides the Finish setup card based on
  // the policy's roles block. Called from load() after the policy has
  // been read. The card is rendered hidden by the server (only for the
  // bootstrap person while the policy has no roles block); it is shown
  // here when the policy still has no roles block, and stays hidden when
  // the policy has a roles block (setup is finished).
  function showFinishSetupCard(policyData) {
    const finishCard = aja.el("finish-setup");
    if (!finishCard) {
      return;
    }
    const roles = policyData && policyData.model ? policyData.model.roles : null;
    if (roles) {
      finishCard.hidden = true;
    } else {
      finishCard.hidden = false;
    }
  }

  // The card that asks a person who signed in with the company
  // sign-in to add their first passkey. It is shown at the top of the
  // Inbox when the session came from the provider (signed_in_via "oidc")
  // and the person owns no passkey yet (passkey_count 0): every approval
  // needs their own passkey, so without one they approve nothing.
  let firstPasskeyCard = null; // the card on the page (null when there is none)

  // oidcProviderName returns the name of the company sign-in provider: the
  // label of the SSO button without its "Sign in with " prefix ("Sign in
  // with Authentik" -> "Authentik").
  function oidcProviderName() {
    const label = meta("oidc_label") || "";
    const prefix = "Sign in with ";
    if (label.indexOf(prefix) === 0) {
      return label.substring(prefix.length);
    }
    return label;
  }

  // buildFirstPasskeyCard builds the card: the heading, the sentence that
  // names the provider, and the button to the passkey settings.
  function buildFirstPasskeyCard(provider) {
    const card = document.createElement("section");
    card.className = "card";
    card.id = "first-passkey-card";
    const heading = document.createElement("h2");
    heading.textContent = "Add a passkey to approve things";
    card.appendChild(heading);
    const text = document.createElement("p");
    text.textContent = firstPasskeyText(provider);
    card.appendChild(text);
    const row = document.createElement("div");
    row.className = "btnrow";
    const link = document.createElement("a");
    link.className = "btn primary";
    link.href = "/settings#passkeys";
    link.textContent = "Add a passkey";
    row.appendChild(link);
    card.appendChild(row);
    return card;
  }

  // firstPasskeyText is the sentence of the card, with the name of the
  // company sign-in provider in the {provider} place.
  function firstPasskeyText(provider) {
    return "You signed in with {provider}. To approve or deny anything you need a passkey on this device. You have 10 minutes from sign-in to add your first one.".replace(
      "{provider}",
      provider,
    );
  }

  // showFirstPasskeyCard shows the card at the top of the Inbox when the
  // person signed in with the provider and owns no passkey yet, and takes
  // it away otherwise. It is called on every refresh; the card is built
  // once and then left alone, so the page does not flash.
  function showFirstPasskeyCard(me) {
    const wanted = !!me && me.signed_in_via === "oidc" && me.passkey_count === 0;
    if (!wanted) {
      if (firstPasskeyCard && firstPasskeyCard.parentNode) {
        firstPasskeyCard.parentNode.removeChild(firstPasskeyCard);
      }
      firstPasskeyCard = null;
      return;
    }
    if (firstPasskeyCard) {
      return;
    }
    const main = document.querySelector("main");
    if (!main) {
      return;
    }
    firstPasskeyCard = buildFirstPasskeyCard(oidcProviderName());
    main.insertBefore(firstPasskeyCard, main.firstChild);
  }

  // lastEnrollments is the list of agents that asked to join the page read
  // last. A read that fails keeps the list: the cards stay on
  // the screen (no flashing) and the page says nothing.
  let lastEnrollments = [];

  function load() {
    // The menu counts follow the same refresh as the page (nav.js owns the
    // counts and starts no timer of its own on this page).
    if (typeof window.refreshAttention === "function") {
      window.refreshAttention();
    }
    if (!loadedOnce) {
      // The grey placeholders belong to the first load only: showing
      // them on every refresh makes them pop up and vanish again.
      showSkeleton();
    }
    // A source that fails must not empty the page on a refresh:
    // failed is set by the fetches below and read once they have all
    // answered. On the first load the answers are used as they are, as
    // before.
    let failed = null;
    // fetchSource fetches one of the page's sources. When the fetch fails
    // during a background refresh, the failure is recorded and the fallback
    // is used, so the refresh keeps the content on screen. The catalog is
    // only a side-column enhancement: its failure must not mark the
    // whole refresh as failed.
    const fetchSource = function (url, fallback) {
      return fetch(url)
        .then((res) => {
          if (res.status === 401) {
            return null;
          }
          if (res.ok === false && loadedOnce && url !== "/api/catalog") {
            failed = failed || new Error("the server answered " + res.status);
            return fallback;
          }
          return res.json();
        })
        .catch(() => {
          if (loadedOnce && url !== "/api/catalog") {
            failed = failed || new Error("the request failed");
          }
          return fallback;
        });
    };
    const inboxP = fetch("/api/inbox").then((res) => {
      if (res.status === 401) {
        window.location.href = "/signin?next=/";
        return null;
      }
      if (res.ok === false && loadedOnce) {
        failed = failed || new Error("the server answered " + res.status);
        return null;
      }
      return res.json();
    });
    const proposalsP = fetchSource("/api/policy/proposals", []);
    const standingsP = fetchSource("/api/standing", []);
    const chartersP = fetchSource("/api/charters", []);
    const policyP = fetchSource("/api/policy", null);
    const notifyP = fetchSource("/api/me/notifications", null);
    // The side column's "Connect a server or cluster" item is ticked
    // from the catalog the pages already use for their forms (no new API).
    // Tolerated when unavailable: the item simply stays unticked (a
    // background refresh that did not get the catalog keeps the rest of the
    // side column on screen).
    const catalogP = fetchSource("/api/catalog", null);
    // the Finish setup card's one-person check reads the
    // policy_approver_count the server computes (distinctPolicyApprover
    // Count), so it is fetched with the page's other sources. Tolerated
    // when unavailable: the count then fails closed to 0 (the one-person
    // text is used), as before.
    const meP = fetchSource("/api/me", null).then((me) => {
      if (me && me.policy_approver_count !== undefined) {
        mePolicyApproverCount = me.policy_approver_count;
      }
      return me;
    });
    // The agents that asked to join. The endpoint is for admins
    // and above, so a member gets 403: that means "show nothing" (no card
    // and no error). Any other failure keeps the last list, so the cards
    // stay on the screen and the page says nothing.
    // It is only fetched once /api/me says the person is an admin or an
    // owner, so a member's console is not filled with 403s every refresh.
    const enrollmentsP = meP
      .then((me) => {
        if (!me || !me.is_admin) {
          lastEnrollments = [];
          return null;
        }
        return fetch("/api/agents/enrollments");
      })
      .then((res) => {
        if (!res) {
          return [];
        }
        if (res.status === 401 || res.status === 403) {
          return [];
        }
        if (!res.ok) {
          throw new Error("the server answered " + res.status);
        }
        return res.json();
      })
      .then((list) => {
        lastEnrollments = list || [];
        return lastEnrollments;
      })
      .catch(() => {
        return lastEnrollments;
      });
    Promise.all([
      inboxP,
      proposalsP,
      standingsP,
      chartersP,
      policyP,
      notifyP,
      catalogP,
      meP,
      enrollmentsP,
    ])
      .then((results) => {
        if (failed) {
          // A background refresh that did not get everything keeps
          // the content on screen and stays quiet.
          refreshFailed("Could not load the inbox: " + failed);
          return;
        }
        const data = results[0];
        if (!data) {
          removeSkeletons();
          return;
        }
        // The card for a person who signed in with the company
        // sign-in and owns no passkey yet. It follows the session, not the
        // inbox data, so it is updated before the "nothing changed" check
        // below.
        showFirstPasskeyCard(results[7]);
        const prefs = results[5];
        const catalog = results[6];
        // The agents that asked to join (the list the server
        // answered with: the pending ones only).
        const enrollments = results[8] || [];
        const charters = results[3] || [];
        const pendingCharters = [];
        const activeCharters = [];
        for (let c = 0; c < charters.length; c++) {
          const ch = charters[c];
          if (ch.state === "pending") {
            // The server reports a charter past its approval window as
            // "lapsed", so every pending one here can still be decided.
            pendingCharters.push(ch);
          } else if (ch.state === "active") {
            activeCharters.push(ch);
          }
        }
        // The signature of everything the page shows. When the
        // refresh brings the same data, the DOM is left alone: the page
        // does not flash.
        const signature = JSON.stringify([
          data,
          results[1] || [],
          results[2] || [],
          pendingCharters,
          activeCharters,
          results[4],
          prefs,
          catalog,
          enrollments,
        ]);
        if (loadedOnce && signature === lastRendered) {
          // Nothing changed: the page stays exactly as it is.
          clearRefreshError();
          return;
        }
        // The placeholders are gone when the real content is drawn.
        removeSkeletons();
        // A channel that is configured means the notifications
        // are on; the access token is optional.
        notifyOn = !!(prefs && prefs.ntfy);
        renderInbox(
          data,
          results[1] || [],
          results[2] || [],
          pendingCharters,
          activeCharters,
          results[4],
          enrollments,
        );
        // the Finish setup card (rendered
        // hidden by the server while the policy has no roles block) is
        // shown/hidden from the policy just read.
        showFinishSetupCard(results[4]);
        // The side column (numbers, "How aja works", the checklist)
        // updates with the same 3-second refresh, in place, only when a
        // value changes.
        renderSide(data, results[4], prefs, catalog);
        // The first render is done: from now on the page refreshes in
        // place, without the placeholders.
        lastRendered = signature;
        loadedOnce = true;
        clearRefreshError();
      })
      .catch((e) => {
        if (loadedOnce) {
          // A failed background refresh is quiet: the content on
          // screen stays and nothing is shown until 3 refreshes in a row have
          // failed.
          refreshFailed("Could not load the inbox: " + e);
          return;
        }
        removeSkeletons();
        const err = document.getElementById("inbox-error");
        if (err) {
          window.ajaShow(err, "Could not load the inbox: " + e);
        }
        toastError(String(e));
      });
  }

  // The side column's layout follows the width of the window. When
  // the window becomes a phone's width (or stops being one), the checklist
  // is laid out again: on a phone it is one line until it is expanded, and
  // it is not there at all once all 5 are done.
  if (phoneMedia) {
    const onPhoneChange = function () {
      if (sideLastData) {
        renderSide(sideLastData, sideLastPolicy, sideLastPrefs, sideLastCatalog);
      } else {
        applyChecklist();
      }
    };
    if (typeof phoneMedia.addEventListener === "function") {
      phoneMedia.addEventListener("change", onPhoneChange);
    } else if (typeof phoneMedia.addListener === "function") {
      phoneMedia.addListener(onPhoneChange);
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    wireFinishSetup();
    load();
    setInterval(() => {
      if (document.visibilityState === "visible") {
        load();
      }
    }, 3000);
    setInterval(tickCountdowns, 1000);
  });
})();
