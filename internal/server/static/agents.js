(function () {
  "use strict";
  // The Agents page (/agents): two tabs.
  //
  //   1. Agents: the agent list from GET /api/agents?show=active|inactive|all.
  //      The filter Active / Inactive / All is in the query string
  //      (?show=inactive), so it survives a reload and can be linked. An
  //      agent that stopped being active stays in the list under Inactive,
  //      with when, who and why: suspended by a person, suspended for being
  //      unused, removed, or a helper agent whose team-lead
  //      permission ended. Each row opens the agent's page.
  //   2. Waiting to join: the pending enrollments (GET
  //      /api/agents/enrollments). An owner sees Approve (passkey over the
  //      document bytes, GET /api/agents/enrollments/{id}/document, then POST
  //      .../approve: the document-then-sign pattern of the rest of the app)
  //      and Deny (POST .../deny); everyone else sees "An owner approves new
  //      agents." The count on the tab is the menu count (nav.js).
  //
  // Loaded only on /agents; it renders only when the page's elements exist
  // and must not throw when they are missing. The detail page itself is
  // agent.js.

  // role returns the signed-in person's role from the aja-role meta tag.
  function role() {
    return meta("role") || "member";
  }

  // mePromise is the single in-flight /api/me fetch (the owner/admin
  // decision for this page). If it resolves to null (not an owner) the
  // viewer is treated as not an owner, fail closed.
  let mePromise = null;
  function fetchMe() {
    if (!mePromise) {
      mePromise = fetch("/api/me")
        .then((res) => {
          if (res.status === 401) {
            window.location.href = "/signin?next=" + signinNext();
            return null;
          }
          if (!res.ok) {
            throw new Error("http " + res.status);
          }
          return res.json();
        })
        .catch(() => {
          return null;
        });
    }
    return mePromise;
  }

  // ---------------------------------------------------------------------
  // Waiting to join

  // loadEnrollments renders the Waiting to join section. For a member the
  // enrollments API answers 403, so it is not called at all: the section
  // header is shown with "An owner approves new agents." and no list.
  // For an owner the pending enrollments are fetched and rendered (the
  // section is hidden when there are none).
  function loadEnrollments() {
    fetchMe().then((me) => {
      if (!me || !me.is_owner) {
        renderMemberView();
        return;
      }
      fetch("/api/agents/enrollments")
        .then((res) => {
          if (res.status === 401) {
            window.location.href = "/signin?next=" + signinNext();
            return null;
          }
          if (!res.ok) {
            throw new Error("http " + res.status);
          }
          return res.json();
        })
        .then((list) => {
          renderEnrollments(list || []);
        })
        .catch((e) => {
          window.ajaShow(
            aja.el("enrollments-error"),
            "Could not load the waiting agents: " + friendlyErrorText(String(e)),
          );
        });
    });
  }

  // renderMemberView shows "An owner approves new agents." and no list:
  // members are not allowed to see the enrollments (the API returns 403 for
  // them, so it is not called).
  function renderMemberView() {
    const section = aja.el("waiting-section");
    if (!section) {
      return;
    }
    // With no owner yet, the bootstrap person's page carries the setup note
    // (a link to the Inbox card "make yourself the owner"): it replaces the
    // owner note, which would leave them with nothing to do.
    const setup = aja.el("waiting-setup-note");
    if (setup) {
      setup.hidden = false;
      aja.el("waiting-owner-note").hidden = true;
    } else {
      aja.el("waiting-owner-note").hidden = false;
    }
    aja.el("waiting-empty").hidden = true;
    const listEl = aja.el("waiting-list");
    while (listEl.firstChild) {
      listEl.removeChild(listEl.firstChild);
    }
  }

  function renderEnrollments(list) {
    const section = aja.el("waiting-section");
    if (!section) {
      return;
    }
    // With none waiting the tab says so in one line.
    aja.el("waiting-empty").hidden = list.length !== 0;

    // Non-owners (admins included) see the list read-only with one sentence
    // that says who acts on it.
    aja.el("waiting-owner-note").hidden = role() === "owner";

    const listEl = aja.el("waiting-list");
    while (listEl.firstChild) {
      listEl.removeChild(listEl.firstChild);
    }
    for (let i = 0; i < list.length; i++) {
      listEl.appendChild(enrollmentCard(list[i]));
    }
  }

  // labelChips builds a row of label chips (a click on one filters the
  // Agents list by it when onPick is given). Nothing for an empty list.
  function labelChips(labels, onPick, picked) {
    if (!labels || labels.length === 0) {
      return null;
    }
    const row = document.createElement("span");
    row.className = "label-chips";
    for (let i = 0; i < labels.length; i++) {
      const chip = document.createElement(onPick ? "button" : "span");
      chip.className = "label-chip";
      chip.textContent = labels[i];
      if (onPick) {
        chip.type = "button";
        chip.setAttribute("aria-pressed", picked === labels[i] ? "true" : "false");
        chip.title = "Show only agents labelled " + labels[i];
        chip.addEventListener(
          "click",
          (
            (l) => () =>
              onPick(l)
          )(labels[i]),
        );
      }
      row.appendChild(chip);
    }
    return row;
  }

  // ruleRefsText says which rules the requested labels put the agent under:
  // "allow rule ci-deploys (access without approval), approve rule ci-prod
  // (needs approval)". Empty when no rule names the labels.
  function ruleRefsText(rules) {
    const parts = [];
    for (let i = 0; i < (rules || []).length; i++) {
      const r = rules[i];
      const note =
        r.decision === "allow"
          ? "access without approval"
          : r.decision === "deny"
            ? "refused"
            : "needs approval";
      parts.push(r.decision + " rule " + r.name + " (" + note + ")");
    }
    return parts.join(", ");
  }

  function enrollmentCard(e) {
    const li = document.createElement("li");
    const card = document.createElement("div");
    card.className = "people-card";

    const who = document.createElement("span");
    who.className = "who";
    who.textContent = e.name;
    card.appendChild(who);

    // Key fingerprint, age and source address, all in one muted line.
    const meta = document.createElement("span");
    meta.className = "muted";
    meta.textContent =
      "key " +
      (e.token_fingerprint || "…") +
      " · asked " +
      fmtWhen(e.requested_at) +
      " · from " +
      (e.ip || "unknown address");
    meta.title = fmtWhenTitle(e.requested_at);
    card.appendChild(meta);

    if (e.description) {
      const desc = document.createElement("span");
      desc.className = "muted small";
      desc.textContent = e.description;
      card.appendChild(desc);
    }

    // The labels it asks for: approving the join approves exactly these.
    const asked = labelChips(e.labels);
    if (asked) {
      const line = document.createElement("span");
      line.className = "muted small";
      line.appendChild(document.createTextNode("Asks for the labels "));
      line.appendChild(asked);
      card.appendChild(line);
    }

    // Approving a join with a label puts the agent under every rule that
    // names the label, at once. Say which, and for an allow rule ask first.
    const rules = e.rules || [];
    if (rules.length > 0) {
      const line = document.createElement("span");
      line.className = "muted small";
      line.textContent = "These labels put the agent in: " + ruleRefsText(rules);
      card.appendChild(line);
    }
    const allowNames = rules.filter((r) => r.decision === "allow").map((r) => r.name);

    if (role() === "owner") {
      const actions = document.createElement("div");
      actions.className = "btnrow";
      const approve = document.createElement("button");
      approve.type = "button";
      approve.className = "primary";
      approve.textContent = "Approve";
      const warn = document.createElement("p");
      warn.className = "muted small";
      warn.hidden = true;
      warn.textContent =
        "This agent will get access without approval under: " +
        allowNames.join(", ") +
        ". Approve only if you trust the labels it asked for.";
      card.appendChild(warn);
      let armed = false;
      approve.addEventListener("click", () => {
        if (allowNames.length > 0 && !armed) {
          armed = true;
          warn.hidden = false;
          approve.textContent = "Yes, approve";
          return;
        }
        approveEnrollment(e, approve);
      });
      const deny = document.createElement("button");
      deny.type = "button";
      deny.className = "danger";
      deny.textContent = "Deny";
      deny.addEventListener("click", () => {
        denyEnrollment(e.id, e.name, deny);
      });
      actions.appendChild(deny);
      actions.appendChild(approve);
      card.appendChild(actions);
    }

    li.appendChild(card);
    return li;
  }

  // approveEnrollment signs the enrollment document bytes with the passkey
  // (the document-then-sign pattern: fetch the exact bytes, hash them
  // locally, sign the hash) and posts the assertion to .../approve.
  function approveEnrollment(e, btn) {
    btn.disabled = true;
    fetch("/api/agents/enrollments/" + encodeURIComponent(e.id) + "/document")
      .then((res) => {
        if (res.status === 401) {
          window.location.href = "/signin?next=" + signinNext();
          return null;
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
        return getPasskey(meta("rp_id"), digest, JSON.parse(meta("credential_ids") || "[]"));
      })
      .then((cred) => {
        if (cred == null) {
          window.ajaShow(aja.el("enrollments-error"), friendlyErrorText("NotAllowedError"));
          btn.disabled = false;
          return;
        }
        return postAssertion(
          "/api/agents/enrollments/" + encodeURIComponent(e.id) + "/approve",
          cred,
        );
      })
      .then((out) => {
        if (!out) {
          return;
        }
        if (out.ok) {
          toast(e.name + " is now an agent.");
          loadEnrollments();
          loadAgents();
          refreshMenuCounts();
        } else if (out.error === "reauth_required") {
          const box = aja.el("enrollments-error");
          while (box.firstChild) {
            box.removeChild(box.firstChild);
          }
          box.appendChild(reauthLink());
          box.hidden = false;
          btn.disabled = false;
        } else if (out.error === "not_pending") {
          toastError("not_pending");
          window.ajaShow(
            aja.el("enrollments-error"),
            "That agent is no longer waiting for a decision.",
          );
          loadEnrollments();
        } else {
          window.ajaShow(
            aja.el("enrollments-error"),
            "Could not approve: " + friendlyErrorText(out.error || "unknown"),
          );
          toastError(out.error);
          btn.disabled = false;
        }
      })
      .catch((err) => {
        window.ajaShow(
          aja.el("enrollments-error"),
          "Could not approve: " + friendlyErrorText(String(err)),
        );
        toastError(String(err));
        btn.disabled = false;
      });
  }

  // denyEnrollment refuses the enrollment (no passkey: a denial grants
  // nothing).
  function denyEnrollment(id, name, btn) {
    btn.disabled = true;
    fetch("/api/agents/enrollments/" + encodeURIComponent(id) + "/deny", {
      method: "POST",
      headers: { "X-Aja": "1" },
    })
      .then((res) => {
        const out = res.json();
        return out.then((body) => {
          return { status: res.status, body: body || {} };
        });
      })
      .then((result) => {
        if (result.status === 200) {
          toast("The request from " + name + " was refused.");
          loadEnrollments();
          refreshMenuCounts();
        } else {
          const text =
            result.body.error === "not_pending"
              ? "That agent is no longer waiting for a decision."
              : "Could not refuse the request: " +
                friendlyErrorText(result.body.error || "unknown");
          window.ajaShow(aja.el("enrollments-error"), text);
          toastError(result.body.error);
          btn.disabled = false;
        }
      })
      .catch((e) => {
        window.ajaShow(
          aja.el("enrollments-error"),
          "Could not refuse the request: " + friendlyErrorText(String(e)),
        );
        toastError(String(e));
        btn.disabled = false;
      });
  }

  // refreshMenuCounts asks nav.js for the menu counts again, after a
  // decision changed them.
  function refreshMenuCounts() {
    if (typeof window.refreshAttention === "function") {
      window.refreshAttention();
    }
  }

  // ---------------------------------------------------------------------
  // Agent list

  const SHOWS = ["active", "inactive", "all"];

  // currentShow reads the filter from the query string (?show=): an unknown
  // value is the default, Active.
  function currentShow() {
    const v = new URLSearchParams(window.location.search).get("show");
    return SHOWS.indexOf(v) >= 0 ? v : "active";
  }

  // setShow writes the filter to the query string (the default is left out)
  // and keeps the other parameters and the tab in the fragment.
  function setShow(show) {
    const params = new URLSearchParams(window.location.search);
    if (show === "active") {
      params.delete("show");
    } else {
      params.set("show", show);
    }
    const q = params.toString();
    history.replaceState(
      null,
      "",
      window.location.pathname + (q ? "?" + q : "") + window.location.hash,
    );
  }

  // currentLabel reads the label filter from the query string (?label=); ""
  // means every label.
  function currentLabel() {
    return new URLSearchParams(window.location.search).get("label") || "";
  }

  // setLabel writes the label filter to the query string (empty leaves it
  // out), like setShow.
  function setLabel(label) {
    const params = new URLSearchParams(window.location.search);
    if (label) {
      params.set("label", label);
    } else {
      params.delete("label");
    }
    const q = params.toString();
    history.replaceState(
      null,
      "",
      window.location.pathname + (q ? "?" + q : "") + window.location.hash,
    );
  }

  // lastAgents is the answer drawn last, so a click on a label chip redraws
  // without asking again.
  let lastAgents = null;

  // fillLabelFilter lists the labels of the agents in the answer (and the
  // one in the URL) in the label filter. It stays hidden when no agent has
  // a label and none is chosen.
  function fillLabelFilter(agents) {
    const sel = aja.el("agents-label-filter");
    if (!sel) {
      return;
    }
    const seen = {};
    const chosen = currentLabel();
    if (chosen) {
      seen[chosen] = true;
    }
    for (let i = 0; i < agents.length; i++) {
      const ls = agents[i].labels || [];
      for (let j = 0; j < ls.length; j++) {
        seen[ls[j]] = true;
      }
    }
    const names = Object.keys(seen).sort();
    while (sel.firstChild) {
      sel.removeChild(sel.firstChild);
    }
    const all = document.createElement("option");
    all.value = "";
    all.textContent = "Any label";
    sel.appendChild(all);
    for (let k = 0; k < names.length; k++) {
      const o = document.createElement("option");
      o.value = names[k];
      o.textContent = names[k];
      sel.appendChild(o);
    }
    sel.value = chosen;
    aja.el("agents-label-filter-row").hidden = names.length === 0;
  }

  function pickLabel(label) {
    setLabel(currentLabel() === label ? "" : label);
    if (lastAgents) {
      renderAgents(lastAgents.data, lastAgents.show);
    }
  }

  // markFilter shows which filter is on: the segment that is chosen has
  // aria-checked="true".
  function markFilter(show) {
    const btns = document.querySelectorAll("#agents-filter [data-show]");
    for (let i = 0; i < btns.length; i++) {
      btns[i].setAttribute(
        "aria-checked",
        btns[i].getAttribute("data-show") === show ? "true" : "false",
      );
    }
  }

  // emptyText is the line shown when the filter matches no agent.
  function emptyText(show) {
    if (show === "inactive") {
      return "No inactive agents. An agent that is suspended or removed appears here.";
    }
    if (show === "all") {
      return "No agents yet. Agents come from the server's config file or ask to join.";
    }
    return "No active agents. Agents come from the server's config file or ask to join.";
  }

  // renderAgents fills #agents-list with one row per agent of the answer.
  function renderAgents(data, show) {
    const list = aja.el("agents-list");
    if (!list) {
      return;
    }
    while (list.firstChild) {
      list.removeChild(list.firstChild);
    }
    lastAgents = { data, show };
    let agents = (data && data.agents) || [];
    fillLabelFilter(agents);
    const label = currentLabel();
    if (label) {
      agents = agents.filter((a) => (a.labels || []).indexOf(label) >= 0);
    }
    if (agents.length === 0) {
      const empty = document.createElement("p");
      empty.className = "empty";
      empty.textContent = label
        ? "No " + (show === "all" ? "" : show + " ") + "agents have the label " + label + "."
        : emptyText(show);
      list.appendChild(empty);
      return;
    }

    const wrap = document.createElement("div");
    wrap.className = "data-table-wrap agents-wrap";
    const table = document.createElement("table");
    table.className = "data-table agents-table";
    const thead = document.createElement("thead");
    const hr = document.createElement("tr");
    const heads = ["Agent", "Status", "Source", "Last seen"];
    for (let h = 0; h < heads.length; h++) {
      const th = document.createElement("th");
      th.textContent = heads[h];
      hr.appendChild(th);
    }
    thead.appendChild(hr);
    table.appendChild(thead);
    const tbody = document.createElement("tbody");
    table.appendChild(tbody);
    wrap.appendChild(table);
    for (let i = 0; i < agents.length; i++) {
      tbody.appendChild(agentRow(agents[i], data.inactive_days));
    }
    list.appendChild(wrap);
  }

  // sourceLabel names where an agent comes from.
  function sourceLabel(a) {
    if (a.source === "worker") {
      return "helper agent";
    }
    if (a.joined_via === "pool" && a.pool) {
      return "joined via pool " + a.pool;
    }
    return a.source === "enrolled" ? "enrolled" : "config file";
  }

  // agentRow builds the table row of one agent: name (mono, a link to its
  // page) with the display name and, for an inactive agent, what happened
  // below it; the status chip, the source and the last seen. The whole row
  // opens the page.
  function agentRow(a, inactiveDays) {
    const href = a.href || "/agents/" + encodeURIComponent(a.name);

    const tr = document.createElement("tr");
    tr.className = "agent-row clickable";
    tr.setAttribute("data-href", href);
    tr.setAttribute("data-state", (a.status && a.status.state) || "active");
    const cell = function (label, className) {
      const td = document.createElement("td");
      td.setAttribute("data-label", label);
      if (className) {
        td.className = className;
      }
      tr.appendChild(td);
      return td;
    };

    const nameTd = cell("Agent", "mono agent-name");
    const link = document.createElement("a");
    link.className = "agent-name-text";
    link.href = href;
    link.textContent = a.name;
    nameTd.appendChild(link);
    if (a.display_name && a.display_name !== a.name) {
      const dn = document.createElement("div");
      dn.className = "muted agent-desc";
      dn.textContent = a.display_name;
      nameTd.appendChild(dn);
    }
    const chips = labelChips(a.labels, pickLabel, currentLabel());
    if (chips) {
      const row = document.createElement("div");
      row.className = "agent-desc";
      row.appendChild(chips);
      nameTd.appendChild(row);
    }
    // An inactive agent says when, by whom and why it stopped being active.
    const note = stoppedNote(a, inactiveDays);
    if (note) {
      const why = document.createElement("div");
      why.className = "muted agent-desc agent-stopped";
      why.textContent = note;
      if (a.status && a.status.at) {
        why.title = fmtWhenTitle(a.status.at);
      }
      nameTd.appendChild(why);
    }

    // The status: a dot and the word.
    const statusTd = cell("Status", "");
    statusTd.setAttribute("data-status", statusKind(a));
    const chip = document.createElement("span");
    chip.className = "status";
    chip.textContent = statusLabel(a);
    statusTd.appendChild(chip);

    const src = cell("Source", "");
    src.textContent = sourceLabel(a);

    const seen = cell("Last seen", "");
    if (a.last_seen) {
      const ts = Math.floor(new Date(a.last_seen).getTime() / 1000);
      seen.textContent = fmtWhen(ts);
      seen.title = fmtWhenTitle(ts);
    } else {
      seen.textContent = "\u2014";
    }

    tr.addEventListener("click", (ev) => {
      if (ev && ev.target && ev.target.closest && ev.target.closest("a, button")) {
        return;
      }
      window.location.href = href;
    });
    return tr;
  }

  // statusKind is the data-status of the status cell: ok (active), danger
  // (suspended or removed), muted (a helper agent whose permission ended).
  function statusKind(a) {
    const st = a && a.status ? a.status.state : "active";
    if (st === "suspended" || st === "removed") {
      return "danger";
    }
    if (st === "ended") {
      return "muted";
    }
    return "ok";
  }

  // statusLabel is the word of the status chip.
  function statusLabel(a) {
    const st = a && a.status ? a.status.state : "active";
    if (st === "suspended") {
      return "Suspended";
    }
    if (st === "removed") {
      return "Removed";
    }
    if (st === "ended") {
      return "Ended";
    }
    return "Active";
  }

  // stoppedNote says what happened to an inactive agent: when, who and why.
  // It is empty for an active agent.
  function stoppedNote(a, inactiveDays) {
    if (!a || !a.inactive || !a.status) {
      return "";
    }
    const st = a.status;
    const when = st.at ? " " + fmtWhen(st.at) : "";
    const why =
      st.reason && a.cause !== "charter_expired" && a.cause !== "charter_revoked"
        ? ": " + st.reason
        : "";
    if (a.cause === "inactivity") {
      const days = parseInt(inactiveDays, 10);
      return (
        "Suspended automatically" +
        (days > 0 ? " after " + days + " days without use" : " for not being used") +
        (when ? "," + when : "")
      );
    }
    if (a.cause === "removed") {
      return "Removed" + (st.by ? " by " + st.by : "") + (when ? "," + when : "") + why;
    }
    if (a.cause === "charter_expired") {
      return "Its team-lead permission ended" + (when ? "," + when : "");
    }
    if (a.cause === "charter_revoked") {
      return (
        "Its team-lead permission was revoked" +
        (st.by ? " (" + st.by.replace(/_/g, " ") + ")" : "")
      );
    }
    return "Suspended" + (st.by ? " by " + st.by : "") + (when ? "," + when : "") + why;
  }

  // loadAgents fetches the list for the filter that is on.
  function loadAgents() {
    const show = currentShow();
    markFilter(show);
    fetch("/api/agents?show=" + encodeURIComponent(show))
      .then((res) => {
        if (res.status === 401) {
          window.location.href = "/signin?next=" + signinNext();
          return null;
        }
        if (!res.ok) {
          throw new Error("http " + res.status);
        }
        return res.json();
      })
      .then((data) => {
        if (!data) {
          return;
        }
        // A newer click may have changed the filter while this was in
        // flight: draw only the answer of the filter that is on.
        if (show !== currentShow()) {
          return;
        }
        window.ajaShow(aja.el("agents-error"), "");
        renderAgents(data, show);
      })
      .catch((e) => {
        window.ajaShow(
          aja.el("agents-error"),
          "Could not load the agents: " + friendlyErrorText(String(e)),
        );
      });
  }

  // wireFilter makes the three segments change the filter and reload the
  // list.
  function wireFilter() {
    const sel = aja.el("agents-label-filter");
    if (sel) {
      sel.addEventListener("change", () => {
        setLabel(sel.value);
        if (lastAgents) {
          renderAgents(lastAgents.data, lastAgents.show);
        }
      });
    }
    const btns = document.querySelectorAll("#agents-filter [data-show]");
    for (let i = 0; i < btns.length; i++) {
      btns[i].addEventListener("click", () => {
        setShow(btns[i].getAttribute("data-show"));
        loadAgents();
      });
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    if (!aja.el("agents-list")) {
      return;
    }
    wireFilter();
    loadEnrollments();
    loadAgents();
  });
})();
