(function () {
  "use strict";
  // Request page (/r/{id}): display the grant, approve or deny with a
  // passkey. The WebAuthn challenge is the SHA-256 digest of the fetched grant
  // bytes, computed locally — a value from the server is never used as a
  // challenge.
  //
  // the page shows a headline sentence, a "What this allows"
  // checklist, the reason quote, the approvals progress, the policy rules that
  // allow the request, and — when you cannot approve — an explanation instead
  // of the buttons.

  const id = meta("id");
  const rpId = meta("rp_id");
  const allowIds = JSON.parse(meta("credential_ids") || "[]");

  let digest = null; // Uint8Array, computed locally from the grant bytes
  let summary = null; // the /api/inbox summary for this request, when signed in
  let inboxDenied = false; // /api/inbox answered 401: the viewer has no session, so the page asks no more
  let requestMode = null; // operator_mode from the fetched grant
  // bytes: null = unknown (nothing may be signed)
  let digestExpanded = false;

  // isK8sGrant reports whether the grant is a Kubernetes grant: the direct
  // format ("aja-poc/k8s/…") or the operator-mode format 3
  // ("aja/k8s-grant/…", grant.K8sGrantVersion3). Both carry the same k8s
  // fields (cluster, namespace, rbac_rules, …).
  function isK8sGrant(g) {
    return g.version.indexOf("aja-poc/k8s/") === 0 || g.version.indexOf("aja/k8s-grant/") === 0;
  }

  // isAWSGrant reports whether the grant is an AWS grant ("aja/aws-grant/…").
  function isAWSGrant(g) {
    return g.version.indexOf("aja/aws-grant/") === 0;
  }

  // scopeLines builds a value made of one mono line per item (an AWS
  // action, resource or region), each set as text.
  function scopeLines(items) {
    const wrap = document.createElement("span");
    for (let i = 0; i < items.length; i++) {
      const line = document.createElement("span");
      line.className = "scope-line mono";
      line.textContent = items[i];
      wrap.appendChild(line);
    }
    return wrap;
  }

  function allowItem(mark, text, mono) {
    const li = document.createElement("li");
    const m = document.createElement("span");
    m.className = "mark ok";
    m.textContent = mark;
    const txt = document.createElement("span");
    if (mono) {
      txt.className = "mono";
    }
    txt.textContent = text;
    li.appendChild(m);
    li.appendChild(txt);
    return li;
  }

  // disallowItem builds a ✗ line: something the grant does not allow. The
  // caller appends it to the not-allowed list so multiple items accumulate.
  function disallowItem(text, mono) {
    const li = document.createElement("li");
    const m = document.createElement("span");
    m.className = "mark no";
    m.textContent = "\u2717";
    const txt = document.createElement("span");
    if (mono) {
      txt.className = "mono";
    }
    txt.textContent = text;
    li.appendChild(m);
    li.appendChild(txt);
    return li;
  }

  // appendApprover appends an approver's name to a node: a person's name
  // as-is; an agent (a name starting with "agent:") without the prefix,
  // followed by the small "agent" label chip.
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
      const via = document.createElement("span");
      via.className = "chip";
      via.textContent = "via team-lead permission";
      node.appendChild(via);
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
        label += " " + "(team-lead permission " + s.via_charter + "\u2026)";
      }
      return label;
    }
    return s.agent || "";
  }

  // endsAt renders the time the grant stops working. The TTL is measured from
  // the grant's created_at, not from the viewer's current time (4.2: '✓ ends
  // at 14:32' is the expiry recorded on the grant, so it must not drift while
  // the request is pending).
  function endsAt(g) {
    const ms = ((g.created_at || Date.now() / 1000) + (g.ttl_seconds || 0)) * 1000;
    const d = new Date(ms);
    const h = d.getHours();
    const m = d.getMinutes();
    return (h < 10 ? "0" + h : h) + ":" + (m < 10 ? "0" + m : m);
  }

  // WRITE_VERBS are the K8s verbs that mutate state (write verbs are shown as red chips).
  const WRITE_VERBS = ["delete", "patch", "create", "update"];

  // showGrantSections reveals the parts of the page that describe the
  // grant: the kind, the scope, the reason and the check code.
  function showGrantSections() {
    // the grant sections are hidden in the static markup so an
    // unknown id can show nothing but the "couldn't find" message; the first
    // successful grant render reveals them (and only it does).
    aja.el("state-chip").hidden = false;
    aja.el("req-id").hidden = false;
    aja.el("kind-label").hidden = false;
    aja.el("scope-title").hidden = false;
    aja.el("scope-block").hidden = false;
    aja.el("allowed-title").hidden = false;
    aja.el("allows-allowed").hidden = false;
    aja.el("reason").hidden = false;
    aja.el("check-code").hidden = false;
  }

  // scopeRuleNames are the policy rules that let the agent ask (the grant
  // carries their names).
  const scopeRuleNames = (g) => {
    const names = g.rules || [];
    return names.join(", ");
  };

  // scopeRow builds one row of the scope list: the label (a dt) and the
  // value (a dd). The value goes into the page as text, never as markup.
  const scopeRow = (label, value, mono) => {
    const dt = document.createElement("dt");
    dt.className = "k";
    dt.textContent = label;
    const dd = document.createElement("dd");
    if (mono) {
      dd.className = "mono";
    }
    if (typeof value === "string") {
      dd.textContent = value;
    } else {
      dd.appendChild(value);
    }
    return [dt, dd];
  };

  // scopeVerbs builds the verbs of a Kubernetes rule: the verbs that
  // change something are marked, so they can be told apart at a glance.
  const scopeVerbs = (verbs) => {
    const wrap = document.createElement("span");
    for (let i = 0; i < verbs.length; i++) {
      const chip = document.createElement("span");
      chip.className = WRITE_VERBS.indexOf(verbs[i]) >= 0 ? "verb-write" : "verb-read";
      chip.textContent = verbs[i];
      wrap.appendChild(chip);
    }
    return wrap;
  };

  // renderScopeBlock fills the request page's scope list: the host, the
  // login, the time and the rule of an SSH request, or the cluster, the
  // namespace, the resources, the verbs and the names of a Kubernetes
  // request.
  const renderScopeBlock = (g) => {
    const block = aja.el("scope-block");
    if (!block) {
      return;
    }
    while (block.firstChild) {
      block.removeChild(block.firstChild);
    }

    const add = (label, value, mono) => {
      const row = scopeRow(label, value, mono);
      block.appendChild(row[0]);
      block.appendChild(row[1]);
    };

    if (isAWSGrant(g)) {
      add("Account", (g.account || "") + (g.account_id ? " (" + g.account_id + ")" : ""), true);
      add("Role", (g.role || "") + (g.role_arn ? " (" + g.role_arn + ")" : ""), true);
      if (g.saml_provider_arn) add("SAML provider", g.saml_provider_arn, true);
      add("Actions", scopeLines(g.actions || []), false);
      add("Resources", scopeLines(g.resources || []), false);
      add("Regions", (g.regions || []).length > 0 ? scopeLines(g.regions) : "any region", true);
    } else if (isK8sGrant(g)) {
      add("Cluster", g.cluster || "", true);
      add("Namespace", g.namespace || "", true);
      const rules = g.rbac_rules || [];
      for (let i = 0; i < rules.length; i++) {
        add("Resource", rules[i].resource || "", true);
        add("Verbs", scopeVerbs(rules[i].verbs || []), false);
        const names = rules[i].names || [];
        add("Names", names.length > 0 ? names.join(", ") : "all names", true);
      }
    } else {
      add("Host", g.host || "", true);
      add("Login", g.login || "", true);
    }

    // The time the access would last.
    const dt = document.createElement("dt");
    dt.className = "k";
    dt.textContent = "For";
    const dd = document.createElement("dd");
    dd.id = "duration-row";
    const ttl = document.createElement("span");
    ttl.id = "ttl";
    ttl.textContent = fmtDuration(g.ttl_seconds || 0);
    dd.appendChild(ttl);
    block.appendChild(dt);
    block.appendChild(dd);

    if (!isK8sGrant(g) && !isAWSGrant(g)) {
      const rule = scopeRuleNames(g);
      if (rule) {
        add("Rule", rule, true);
      }
    }
  };

  // renderKindLabel says what kind of request this is ("SSH request",
  // "Kubernetes request"), above the headline.
  const renderKindLabel = (g) => {
    const label = aja.el("kind-label");
    if (!label) {
      return;
    }
    label.textContent = isAWSGrant(g)
      ? "AWS request"
      : isK8sGrant(g)
        ? "Kubernetes request"
        : "SSH request";
  };

  // expiresText is the time left to decide, as the header shows it:
  // "expires 8:42" (or "expired" when the window has closed).
  const expiresText = (remaining) => {
    const text = fmtCountdown(remaining);
    return text === "expired" ? text : "expires " + text;
  };

  // renderGrant fills the headline sentence, the grant details and the two
  // checklists ("Allowed" ✓ and "Not allowed" ✗) from the fetched grant
  // bytes.
  // renderEndTimeRow shows the one end-time line: pending requests
  // say "If approved, access lasts N min (until about HH:MM)" (estimated
  // from the grant's created_at + ttl); approved requests say "Access until
  // HH:MM" from the summary's valid_before (the real issued expiry). No
  // end-time line for any other state — and there is no second "Ends at"
  // line anywhere in the checklist. When the summary has not loaded yet the
  // approved line is filled in by showDecision once it does.
  // shownState is the state the page shows: the server's own state (it says
  // "expired" once valid_before has passed), with a revoked failure worded as
  // revoked.
  function shownState(state) {
    return displayState(state, summary && summary.fail_error);
  }

  // endedAccess reports whether the request is an approved one whose access
  // has run out: the server says "expired" and the summary has the access
  // end (a request nobody decided in time has none).
  function endedAccess(state, s) {
    return state === "expired" && !!(s && s.valid_before);
  }

  function renderEndTimeRow(g, state) {
    const row = aja.el("end-time-row");
    if (!row) {
      return;
    }
    const v = aja.el("end-time-value");
    if (!v) {
      return;
    }
    if (state === "pending") {
      row.hidden = false;
      v.textContent =
        "If approved, access lasts " +
        fmtDuration(g.ttl_seconds || 0) +
        " (until about " +
        endsAt(g) +
        ")";
    } else if (state === "approved" || endedAccess(state, summary)) {
      row.hidden = false;
      if (endedAccess(state, summary)) {
        v.textContent =
          "Access expired at " + fmtWhen(new Date(summary.valid_before).getTime() / 1000);
      } else if (summary && summary.valid_before) {
        v.textContent = "Access until " + fmtWhen(new Date(summary.valid_before).getTime() / 1000);
      } else {
        // Summary not loaded yet: use the estimate; showDecision rewrites
        // this with valid_before once the summary arrives.
        v.textContent = "Access until " + endsAt(g);
      }
    } else {
      row.hidden = true;
      v.textContent = "";
    }
  }

  // renderQuorumRow shows "Needs N approvals" from the signed grant bytes
  // (operator-mode grants carry approvals_required, aja/k8s-grant/4). Other
  // grants have no such field and the row stays hidden.
  function renderQuorumRow(g) {
    const row = aja.el("quorum-row");
    if (!row) {
      return;
    }
    const v = aja.el("quorum-value");
    const n = g.approvals_required;
    if (!v || typeof n !== "number" || !isFinite(n) || n < 1 || Math.floor(n) !== n) {
      row.hidden = true;
      return;
    }
    v.textContent = "Needs " + n + " " + plural(n, "approval", "approvals");
    row.hidden = false;
  }

  let renderGrantState = "pending"; // state for the end-time row; set by the callers

  function renderGrant(g) {
    showGrantSections();
    aja.el("req-id").textContent = g.id;
    renderKindLabel(g);
    aja.el("countdown-deadline").setAttribute("data-deadline", String(g.approval_expires_at || 0));
    aja.el("countdown-deadline").textContent = expiresText(
      (g.approval_expires_at || 0) - Math.floor(Date.now() / 1000),
    );
    renderEndTimeRow(g, renderGrantState);
    renderQuorumRow(g);
    renderScopeBlock(g);

    const list = aja.el("allows-allowed");
    while (list.firstChild) {
      list.removeChild(list.firstChild);
    }
    const notList = aja.el("allows-not-allowed");
    if (notList) {
      while (notList.firstChild) {
        notList.removeChild(notList.firstChild);
      }
      notList.hidden = true;
    }
    const notTitle = aja.el("not-allowed-title");
    if (notTitle) {
      notTitle.hidden = true;
    }

    if (isAWSGrant(g)) {
      // AWS grant: the scope is the account, role, actions, resources and
      // regions; the credentials are a time-limited STS session.
      aja.el("cmd-row").hidden = true;
      aja.el("cmd-block").hidden = true;
      aja.el("copy-cmd").hidden = true;
      aja.el("fullshell").hidden = true;

      while (aja.el("headline").firstChild) {
        aja.el("headline").removeChild(aja.el("headline").firstChild);
      }
      aja.el("headline").appendChild(awsHeadline(g));

      list.appendChild(
        allowItem("\u2713", "Assume role " + g.role + " in account " + g.account, true),
      );
      const acts = g.actions || [];
      for (let ai = 0; ai < acts.length; ai++) {
        list.appendChild(allowItem("\u2713", acts[ai], true));
      }
      const ress = g.resources || [];
      for (let ri = 0; ri < ress.length; ri++) {
        list.appendChild(allowItem("\u2713", "On " + ress[ri], true));
      }
      list.appendChild(
        allowItem(
          "\u2713",
          (g.regions || []).length > 0 ? "Only in " + g.regions.join(", ") : "In any region",
          true,
        ),
      );
      if (notList) {
        notList.hidden = false;
        if (notTitle) {
          notTitle.hidden = false;
        }
        notList.appendChild(disallowItem("Other actions or resources", false));
        notList.appendChild(disallowItem("Other roles or accounts", false));
        notList.appendChild(disallowItem("IAM, STS or Organizations actions", false));
      }
    } else if (isK8sGrant(g)) {
      // K8s grant: the scope is the cluster, namespace and RBAC rules. The
      // grant's RBAC rules live in rbac_rules; g.rules is the list of policy
      // requirement rule names.
      aja.el("cmd-row").hidden = true;
      aja.el("cmd-block").hidden = true;
      aja.el("copy-cmd").hidden = true;
      aja.el("fullshell").hidden = true;

      while (aja.el("headline").firstChild) {
        aja.el("headline").removeChild(aja.el("headline").firstChild);
      }
      aja.el("headline").appendChild(k8sHeadline(g));

      list.appendChild(allowItem("\u2713", "Cluster " + g.cluster, true));
      list.appendChild(allowItem("\u2713", "Namespace " + g.namespace, true));
      const rules = g.rbac_rules || [];
      for (let i = 0; i < rules.length; i++) {
        const verbs = (rules[i].verbs || []).join(", ");
        const names = rules[i].names || [];
        const scope =
          rules[i].resource +
          (names.length > 0 ? " (names: " + names.join(", ") + ")" : " (all names)");
        list.appendChild(allowItem("\u2713", verbs + " " + scope, true));
      }
      list.appendChild(allowItem("\u2713", "No terminal or shell access", false));
      // Not allowed: positive statements of what is outside the grant.
      if (notList) {
        notList.hidden = false;
        if (notTitle) {
          notTitle.hidden = false;
        }
        notList.appendChild(disallowItem("Other resources or verbs in " + g.namespace, false));
        notList.appendChild(
          disallowItem("Access outside " + g.namespace + " on " + g.cluster, false),
        );
      }
    } else {
      if (g.command === "") {
        aja.el("cmd-row").hidden = true;
        aja.el("cmd-block").hidden = true;
        aja.el("copy-cmd").hidden = true;
        aja.el("fullshell").hidden = false;
        list.appendChild(allowItem("\u2713", "A full interactive shell", false));
      } else {
        aja.el("cmd-row").hidden = false;
        aja.el("cmd-block").hidden = false;
        aja.el("copy-cmd").hidden = false;
        aja.el("fullshell").hidden = true;
        aja.el("cmd").textContent = g.command;
        list.appendChild(allowItem("\u2713", "Only this command:", false));
        list.appendChild(allowItem("\u2023", g.command, true));
      }
      list.appendChild(allowItem("\u2713", "Log in as " + g.login, true));
      list.appendChild(allowItem("\u2713", "On host " + g.host, true));
      // Not allowed: positive statements of what is outside the grant.
      if (notList) {
        notList.hidden = false;
        if (notTitle) {
          notTitle.hidden = false;
        }
        notList.appendChild(disallowItem("Other logins or hosts", false));
        notList.appendChild(disallowItem("Other commands", false));
      }

      while (aja.el("headline").firstChild) {
        aja.el("headline").removeChild(aja.el("headline").firstChild);
      }
      aja.el("headline").appendChild(sshHeadline(g));
    }
    // The reason the agent gave: the text goes after the label of the
    // blockquote.
    const reasonText = aja.el("reason-text");
    if (reasonText) {
      reasonText.textContent = g.reason || "";
    }
  }

  // sshHeadline builds the one-sentence headline for an SSH grant:
  // "<agent> wants to run one command on <host> as
  // <login>" or "<agent> wants a full shell on <host> as <login>", with the
  // agent name in mono. Everything is set with textContent/createElement.
  const sshHeadline = (g) => {
    const span = document.createElement("span");
    const agent = document.createElement("span");
    agent.className = "agent mono";
    agent.textContent = workerChainLabel(summary || g);
    const instChip = aja.instChip((summary || g).agent_inst);
    const action = g.command === "" ? "wants a full shell on " : "wants to run one command on ";
    span.appendChild(agent);
    if (instChip) {
      span.appendChild(instChip);
    }
    span.appendChild(document.createTextNode(" " + action + g.host + " as " + g.login));
    return span;
  };

  // awsHeadline builds the headline for an AWS grant: "<agent> wants AWS
  // access to <account>/<role>", with the agent name in mono.
  const awsHeadline = (g) => {
    const span = document.createElement("span");
    const agent = document.createElement("span");
    agent.className = "agent mono";
    agent.textContent = workerChainLabel(summary || g);
    const instChip = aja.instChip((summary || g).agent_inst);
    span.appendChild(agent);
    if (instChip) {
      span.appendChild(instChip);
    }
    span.appendChild(document.createTextNode(" wants AWS access to " + g.account + "/" + g.role));
    return span;
  };

  // k8sHeadline builds the one-sentence headline for a Kubernetes grant:
  // the FIRST rule is named — "<agent> wants to
  // <verbs> <resource>/<names> in <namespace> on <cluster>" ("<verbs>
  // <resource>" when the rule has no names) — and when there is more than
  // one rule, " (+N more rules)" is appended. The agent name is in mono.
  const k8sHeadline = (g) => {
    const rules = g.rbac_rules || [];
    const span = document.createElement("span");
    const agent = document.createElement("span");
    agent.className = "agent mono";
    agent.textContent = workerChainLabel(summary || g);
    const instChip = aja.instChip((summary || g).agent_inst);
    let text = " wants to ";
    if (rules.length > 0) {
      const verbs = (rules[0].verbs || []).join(", ");
      const names = rules[0].names || [];
      const res = rules[0].resource || "";
      text += verbs + " " + res + (names.length > 0 ? "/" + names.join(", ") : "");
    }
    text += " in " + g.namespace + " on " + g.cluster;
    if (rules.length > 1) {
      text += " (" + (rules.length - 1) + " more rules)";
    }
    span.appendChild(agent);
    if (instChip) {
      span.appendChild(instChip);
    }
    span.appendChild(document.createTextNode(text));
    return span;
  };

  // renderHeadline rebuilds only the headline sentence from the grant and the
  // (already fetched) summary, so the worker's delegation chain can be shown
  // once the summary (agent_name, via_charter) arrives without re-rendering the
  // whole grant.
  function renderHeadline(g) {
    const hl = aja.el("headline");
    if (!hl) {
      return;
    }
    while (hl.firstChild) {
      hl.removeChild(hl.firstChild);
    }
    hl.appendChild(
      isAWSGrant(g) ? awsHeadline(g) : isK8sGrant(g) ? k8sHeadline(g) : sshHeadline(g),
    );
  }

  // renderDigest shows the digest: collapsed, the first 8 bytes in 4 groups
  // of 4 hex chars; expanded, the full digest.
  function renderDigest(d) {
    const span = aja.el("digest");
    span.textContent = digestExpanded ? digestFullHex(d || digest) : digestShort(d || digest);
    span.setAttribute("aria-expanded", digestExpanded ? "true" : "false");
  }

  // renderRiskChip shows the risk chip ("Low risk", …) on the request page
  // and colours the left rail of the request details with the risk colour.
  // The chip carries a title explaining what makes the risk what it is.
  function renderRiskChip(risk, kind) {
    const chip = aja.el("risk-chip");
    if (!chip || !risk) {
      return;
    }
    const labels = { low: "Low risk", medium: "Medium risk", high: "High risk" };
    const titles = {
      low: "Low risk: the request stays within an allow rule, is short-lived, and only changes what the rule already covers.",
      medium:
        "Medium risk: broader than a typical low-risk request — read the details below before you approve.",
      high: "High risk: broad or long-lived access — read the details below carefully before you approve.",
    };
    chip.textContent = labels[risk] || risk;
    chip.title = titles[risk] || "";
    if (kind === "aws") {
      // AWS credentials cannot be revoked before they expire, so a read-only
      // request is never "low".
      titles.medium =
        "Medium risk: AWS credentials cannot be revoked before they expire. This request only reads.";
      titles.high =
        "High risk: the request can change things in AWS, or covers every resource. The credentials cannot be revoked before they expire.";
      chip.title = titles[risk] || "";
    }
    chip.hidden = false;
    // The Go risk value is "medium" but the CSS classes are risk-med
    // (--risk-med), so map it. The risk
    // colour only appears on the chip and the card's left rail.
    const riskCls = risk === "medium" ? "med" : risk;
    chip.classList.add("chip", "risk-" + riskCls);
    // The rail on the left of the request details takes the risk colour.
    const details = aja.el("req-details");
    if (details) {
      details.classList.add("permit", "risk-" + riskCls);
    }
  }

  // renderProgress fills the approvals progress ("2 of 3 approvals" plus the
  // names of the people who approved) from the request summary.
  function renderProgress() {
    const line = aja.el("approvals-line");
    const who = aja.el("approvals-who");
    while (line.firstChild) {
      line.removeChild(line.firstChild);
    }
    while (who.firstChild) {
      who.removeChild(who.firstChild);
    }
    if (!summary) {
      return;
    }
    aja.el("progress-card").hidden = false;
    aja.el("signin-hint").hidden = true;
    const reqs = summary.requirements || [];
    if (reqs.length === 0) {
      line.textContent = "No policy requirements were recorded for this request.";
      return;
    }
    let need = 0;
    let have = 0;
    for (let i = 0; i < reqs.length; i++) {
      need += reqs[i].approvals;
      have += reqs[i].have;
    }
    if (reqs.length === 1) {
      line.textContent =
        have +
        " of " +
        need +
        " " +
        plural(need, "approval", "approvals") +
        (reqs[0].approvers && reqs[0].approvers.length > 0
          ? " from " + reqs[0].approvers.join(", ")
          : "");
    } else {
      const teams = [];
      for (let i = 0; i < reqs.length; i++) {
        for (let t = 0; t < reqs[i].approvers.length; t++) {
          const team = reqs[i].approvers[t];
          if (teams.indexOf(team) === -1) {
            teams.push(team);
          }
        }
      }
      line.textContent =
        have +
        " of " +
        need +
        " " +
        plural(need, "approval", "approvals") +
        (teams.length > 0 ? " from " + teams.join(", ") : "") +
        " (" +
        reqs.length +
        " " +
        plural(reqs.length, "requirement", "requirements") +
        ")";
    }
    const approvals = summary.approvals || [];
    if (approvals.length > 0) {
      who.textContent = "Approved by";
      for (let a = 0; a < approvals.length; a++) {
        who.appendChild(document.createTextNode(a === 0 ? " " : " · "));
        appendApprover(who, approvals[a].person, approvals[a].via_charter);
        if (approvals[a].at) {
          who.appendChild(document.createTextNode(" · "));
          who.appendChild(document.createTextNode(fmtWhen(approvals[a].at)));
          who.title = fmtWhenTitle(approvals[a].at);
        }
      }
    }
  }

  // renderRules fills the "Rules that let the agent ask" card with the policy
  // rules that allow the request (from the summary, stored at submission) and
  // a plain-English sentence per rule (from the current policy summary). When
  // not signed in (summary is null) the card and the Approvals card are hidden
  // and a sign-in hint is shown in their place.
  function renderRules() {
    const list = aja.el("rules-list");
    while (list.firstChild) {
      list.removeChild(list.firstChild);
    }
    if (!summary) {
      aja.el("progress-card").hidden = true;
      aja.el("rule-card").hidden = true;
      renderSigninHint();
      return;
    }
    aja.el("progress-card").hidden = false;
    aja.el("rule-card").hidden = true;
    aja.el("signin-hint").hidden = true;
    const reqs = summary.requirements || [];
    if (reqs.length === 0) {
      return;
    }
    const names = reqs.map((r) => {
      return r.rule;
    });
    aja.el("rule-card").hidden = false;
    for (let i = 0; i < names.length; i++) {
      const li = document.createElement("li");
      const text = document.createTextNode("Rule that lets the agent ask: ");
      const strong = document.createElement("strong");
      strong.textContent = names[i];
      li.appendChild(text);
      li.appendChild(strong);
      list.appendChild(li);
    }
  }

  // renderSigninHint shows "Sign in to see who has approved" with a link to
  // /signin?next=/r/<id> in place of the empty Approvals and "Rules that let
  // the agent ask" cards when not signed in. Everything is set with
  // textContent/createElement.
  function renderSigninHint() {
    const hint = aja.el("signin-hint");
    while (hint.firstChild) {
      hint.removeChild(hint.firstChild);
    }
    hint.appendChild(document.createTextNode("Sign in to see who has approved "));
    const link = document.createElement("a");
    link.href = "/signin?next=/r/" + encodeURIComponent(id);
    link.textContent = "here";
    hint.appendChild(link);
    hint.hidden = false;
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
    node.textContent = expiresText(remaining);
    if (remaining < 60 && remaining > 0) {
      node.classList.add("countdown-urgent");
    }
    if (remaining <= 0) {
      // The approval window closed while the page was open, with the request
      // still shown as pending: hide the action bar and the standing choice,
      // say the window has closed in the decision area, and stop polling and
      // the countdown. If the viewer decided at the same moment, the
      // server's answer wins: the next fetch renders a non-pending state as
      // today. Stop only once.
      if (!windowClosed) {
        windowClosed = true;
        aja.el("actions").hidden = true;
        aja.el("actions-spacer").hidden = true;
        const box = aja.el("standing-choice");
        if (box) {
          box.hidden = true;
        }
        aja.el("cannot-approve").hidden = true;
        const decided = aja.el("decided");
        decided.hidden = false;
        aja.el("decided-text").textContent =
          "The approval window has closed. The agent must ask again.";
        aja.el("countdown-row").hidden = true;
        stopPolling();
      }
    }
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

  // renderCannotApprove shows an explanation in place of the Approve button
  // when the viewer cannot (or no longer can) approve the request.
  function renderCannotApprove() {
    const actions = aja.el("actions");
    const spacer = aja.el("actions-spacer");
    const cannot = aja.el("cannot-approve");
    if (!summary) {
      return;
    }
    if (summary.state !== "pending") {
      // The request is decided: hide the buttons and the "cannot approve"
      // explanation, but keep the approvals progress card visible (4.2: the
      // page shows the approvals progress, e.g. "1 of 2 approvals from ops").
      actions.hidden = true;
      spacer.hidden = true;
      cannot.hidden = true;
      return;
    }
    // when you cannot (or no longer need to) approve, show
    // an explanation instead of the buttons. can_approve alone is not enough:
    // it is still true after the viewer has approved, so hide the buttons
    // once the viewer's own approval is recorded.
    const already = (summary.approvals || []).some((a) => {
      return a.person === meta("person");
    });
    if (summary.can_approve && !already) {
      cannot.hidden = true;
      return;
    }
    let text;
    if (already) {
      text =
        "You already approved this request. It is waiting for the remaining approvers before it is approved.";
    } else if (summary.requirements && summary.requirements.length === 0) {
      text =
        "This request was evaluated under a policy that no longer exists. It cannot be approved or changed until it is resubmitted.";
    } else {
      const teams = [];
      for (let i = 0; i < summary.requirements.length; i++) {
        for (let t = 0; t < (summary.requirements[i].approvers || []).length; t++) {
          const team = summary.requirements[i].approvers[t];
          if (teams.indexOf(team) === -1) {
            teams.push(team);
          }
        }
      }
      const names = teams.join(", ");
      let need = 0;
      for (let n = 0; n < summary.requirements.length; n++) {
        need += summary.requirements[n].approvals;
      }
      text =
        "You are not on the team that approves this request. It needs " +
        need +
        " approval" +
        (need === 1 ? "" : "s") +
        (teams.length > 0 ? " from " + names : "") +
        ". Someone from that team has to sign with their passkey.";
    }
    cannot.textContent = text;
    cannot.hidden = false;
    actions.hidden = true;
    spacer.hidden = true;
  }

  function decide(path, label, standingSeconds) {
    const approveBtn = aja.el("approve");
    const denyBtn = aja.el("deny");
    // Both buttons stay disabled for the whole ceremony (also against the
    // lock timer of init), whichever of them started it.
    decisionInFlight = true;
    if (approveBtn) {
      approveBtn.disabled = true;
    }
    if (denyBtn) {
      denyBtn.disabled = true;
    }
    const startLabelBtn = path === "/approve" ? approveBtn : denyBtn;
    if (startLabelBtn) {
      startLabelBtn.textContent = "Waiting for passkey…";
    }
    // with Off the challenge is the grant
    // digest, as today; with N hours the passkey signs the standing challenge,
    // computed here with crypto.subtle (never taken from the server).
    // A deny signs the deny challenge, never the grant digest, so a
    // deny signature can never count as an approval.
    let challengePromise;
    if (path === "/deny") {
      challengePromise = denyChallenge(digest).then((d) => {
        return new Uint8Array(d);
      });
    } else if (standingSeconds) {
      challengePromise = standingChallenge(digest, standingSeconds).then((d) => {
        return new Uint8Array(d);
      });
    } else {
      challengePromise = Promise.resolve(digest);
    }
    // The buttons stay disabled for the whole ceremony and are re-enabled
    // only on failure (via unlockButtons): double taps would cause duplicate
    // assertions (not_pending) or orphan passkeys.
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
        return postDecision(
          "/api/requests/" + id + path,
          cred,
          standingSeconds ? { standing_seconds: standingSeconds } : null,
        );
      })
      .then((out) => {
        if (!out) {
          // No passkey was used: the buttons are unlocked already.
          return;
        }
        if (out.ok) {
          if (out.out.standing_limit === "too_many_standing") {
            // The 11th standing approval for one agent is not created; the
            // human approval succeeded and the page says so.
            showResult(
              label +
                ". Automatic approval not added: this agent already has 10 active automatic approvals.",
              false,
            );
          } else if (out.out.standing_id && standingSeconds) {
            showResult(
              label + ". Identical requests are allowed for " + fmtDuration(standingSeconds) + ".",
              false,
            );
          } else {
            showResult(label + ".", false);
          }
          stopPolling();
          refresh();
        } else if (out.error === "reauth_required") {
          showResult(reauthLink(), true);
          unlockButtons();
        } else if (out.error === "not_pending") {
          // The user's own action already went through (or someone else
          // decided first): no toast for the user's own successful action.
          showResult("Error: the request is no longer pending.", true);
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
        const etext = friendlyErrorText(String(e));
        showResult(etext, true);
        toastError(String(e));
        unlockButtons();
      });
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
    if (denyBtn && denyBtn.textContent === "Waiting for passkey…") {
      denyBtn.textContent = "Deny";
    }
    if (approveBtn) {
      approveBtn.disabled = false;
    }
    if (denyBtn) {
      denyBtn.disabled = false;
    }
  }

  let pollTimer = null;
  let endTimer = null; // checks for the end of an approved request
  let refreshing = false; // a refresh is in flight
  let refreshAgain = false; // another refresh was asked for meanwhile
  let windowClosed = false; // the countdown hit 0 while still pending

  // The page polls itself every 3 s and the poll must not flash:
  // when the request and its summary are the same as on screen, the page is
  // left alone (lastPolled holds what is on screen), and a failed poll keeps
  // the page as it is and stays quiet until 3 polls in a row have failed
  // (pollFailures).
  let loadedOnce = false; // true after the first successful load
  let lastPolled = null; // the data on screen, as a string
  let pollFailures = 0; // polls in a row that failed
  let pollErrorShown = false; // the error of the current streak was shown
  let pollErrorText = ""; // the text of that error
  let lastKnownState = null; // the state of the request as it was last read
  let pollBackoff = 0; // failed polls in a row: each one makes the poll wait longer
  let pollSkip = 0; // poll ticks still to skip before the next poll

  // pollFailed handles a failed poll: the page keeps what it shows
  // and says nothing until 3 polls in a row have failed.
  function pollFailed(message) {
    pollFailures++;
    // Back off: skip 1, 3, 7 and 15 ticks (3 s each), then 19 at most, so a
    // server that is down is not asked every 3 s.
    pollBackoff++;
    pollSkip = Math.min(Math.pow(2, pollBackoff) - 1, 19);
    if (pollFailures < 3 || pollErrorShown) {
      return;
    }
    const result = aja.el("result");
    if (!result || !result.hidden) {
      // The result line already shows something (e.g. the decision): it is
      // left alone, but the streak has been counted and reported: a later
      // failed streak starts fresh and says nothing again.
      pollErrorShown = true;
      pollErrorText = "";
      pollFailures = 0;
      return;
    }
    pollErrorShown = true;
    pollErrorText = message;
    result.textContent = message;
    result.hidden = false;
    result.classList.add("error");
  }

  // clearPollError takes the quiet error away again and starts the count of
  // failed polls over. A result line that shows something else (e.g.
  // the decision) is left alone.
  function clearPollError() {
    pollFailures = 0;
    pollBackoff = 0;
    pollSkip = 0;
    if (!pollErrorShown) {
      return;
    }
    pollErrorShown = false;
    const result = aja.el("result");
    if (result && result.textContent === pollErrorText) {
      result.textContent = "";
      result.hidden = true;
      result.classList.remove("error");
    }
    pollErrorText = "";
  }

  function stopPolling() {
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  function renderDecided(state) {
    const decided = document.getElementById("decided");
    if (decided) {
      decided.hidden = false;
    }
    const chip = aja.el("state-chip");
    chip.hidden = false; // revealed for a known request
    state = shownState(state);
    chip.textContent = state;
    chip.className = "chip chip-" + chipForState(state);
    aja.el("actions").hidden = true;
    aja.el("actions-spacer").hidden = true;
    aja.el("countdown-row").hidden = true;
    aja.el("cannot-approve").hidden = true;
  }

  // fetchRequestMode records the operator_mode of this request from
  // the grant bytes fetched locally: operator-mode requests are exactly the
  // grants with version "aja/k8s-grant/3" (grant.K8sGrantVersion3), so
  // the mode is a property of the signed grant document itself, not of any
  // server-side request record. GET /api/requests/{id} is the agent-only
  // endpoint (agent bearer auth, 404 for anyone else), so a human session
  // could never read it; using it and treating the resulting 404/null as
  // "not operator mode" would be fail-open. Unknown values and error paths
  // fail closed: requestMode stays null and the standing choice is never
  // shown.
  function fetchRequestMode(g) {
    if (g && g.version && typeof g.version.indexOf === "function") {
      // An AWS grant counts like an operator-mode one here: no standing
      // choice is ever offered for it.
      requestMode =
        g.version.indexOf("aja/k8s-grant/") === 0 || g.version.indexOf("aja/aws-grant/") === 0;
    } else {
      requestMode = null;
    }
    return Promise.resolve(null);
  }

  // showSignedOut stops the poll and tells the person to sign in again (the
  // session ended while the page was open).
  function showSignedOut() {
    stopPolling();
    const node = document.createElement("span");
    node.appendChild(document.createTextNode("Your session ended. "));
    const a = document.createElement("a");
    a.href = "/signin?next=" + signinNext();
    a.textContent = "Sign in again";
    node.appendChild(a);
    node.appendChild(document.createTextNode(" to see this request."));
    showResult(node, true);
  }

  function fetchGrantWith404(id) {
    return fetch("/api/requests/" + id + "/grant").then((res) => {
      if (res.status === 404) {
        return { notFound: true };
      }
      if (res.status === 401) {
        // The session ended and the request is decided: the grant is not
        // public any more.
        return { unauthorized: true };
      }
      if (res.ok === false) {
        // Any other failure (a 409 legacy_grant, a 5xx) is an error, not a
        // grant document.
        throw new Error("the server answered " + res.status);
      }
      const state = res.headers.get("X-Aja-State");
      return res.arrayBuffer().then((buf) => {
        return crypto.subtle.digest("SHA-256", buf).then((d) => {
          return {
            notFound: false,
            buf,
            state,
            digest: new Uint8Array(d),
            grant: JSON.parse(new TextDecoder().decode(buf)),
          };
        });
      });
    });
  }

  // fetchSummary fetches /api/inbox once and keeps the summary for this
  // request. Resolves to true when the summary was fetched (or when there is
  // none: not signed in) and to false when the fetch failed, so a poll knows
  // that it cannot tell whether anything changed.
  function fetchSummary() {
    if (inboxDenied) {
      return Promise.resolve(true);
    }
    return fetch("/api/inbox")
      .then((res) => {
        if (res.status === 401) {
          inboxDenied = true;
          return null;
        }
        if (res.ok === false) {
          throw new Error("the server answered " + res.status);
        }
        return res.json();
      })
      .then((data) => {
        if (!data) {
          return true;
        }
        const all = (data.pending || []).concat(data.recent || []);
        for (let i = 0; i < all.length; i++) {
          if (all[i].id === id) {
            summary = all[i];
          }
        }
        return true;
      })
      .catch(() => {
        return false;
      });
  }

  // renderSource shows where the request came from, one line in the details:
  // "From 192.0.2.226 (via 10.42.1.0) · aja/0.3.18 (linux/amd64)". The
  // server sends the fields to admins only, so a member sees no line.
  function renderSource() {
    const el = aja.el("req-source");
    if (!el) {
      return;
    }
    const where = summary ? aja.sourceWhere(summary.source_ip, summary.source_peer) : "";
    const client = summary && summary.client ? summary.client : "";
    const parts = [];
    if (where) {
      parts.push("From " + where);
    }
    if (client) {
      parts.push(client);
    }
    el.textContent = parts.join(" \u00b7 ");
    el.hidden = parts.length === 0;
  }

  function renderSummary() {
    renderSource();
    renderProgress();
    renderCannotApprove();
    renderStandingChoice();
  }

  function refresh() {
    if (refreshing) {
      // A refresh is running: another one follows it, so a decision that
      // lands meanwhile is read.
      refreshAgain = true;
      return;
    }
    refreshing = true;
    const grantP = fetchGrantWith404(id);
    const summaryP = fetchSummary();
    Promise.all([grantP, summaryP])
      .then((results) => {
        const data = results[0];
        if (data.notFound) {
          // unknown id — show the fixed message and stop.
          showNotFound();
          return;
        }
        if (data.unauthorized) {
          showSignedOut();
          return;
        }
        lastKnownState = data.state;
        if (results[1] === false) {
          // The summary could not be fetched: the poll cannot tell whether
          // anything changed, so the page is left as it is.
          pollFailed("Could not load the request: the summary could not be loaded.");
          if (data.state === "pending") {
            // The request is still pending: the poll keeps running, so the
            // page notices the decision later. decide() stops the
            // poll before it refreshes, so the poll has to be started again
            // here.
            startPolling();
          }
          return;
        }
        // The poll must not flash. When the request and its summary
        // are the same as on screen, the page is left alone.
        const signature = JSON.stringify([data.state, data.grant, summary]);
        if (loadedOnce && signature === lastPolled) {
          // Nothing changed: the page stays exactly as it is.
          clearPollError();
          watchAccessEnd(data.state);
          if (data.state === "pending" || data.state === "issuing") {
            // The request is still pending: the poll keeps running, so the
            // page notices the decision later.
            startPolling();
          }
          return;
        }
        lastPolled = signature;
        clearPollError();
        if (data.state !== "pending") {
          renderRules();
          stopPolling();
          fetchRequestMode(data.grant);
          renderGrantState = data.state;
          renderGrant(data.grant);
          renderDigest(data.digest);
          renderRiskChip(summary && summary.risk, summary && summary.kind);
          renderDecided(data.state);
          renderSummary();
          // re-fetch the timeline so approved/denied/issued appear
          // without a reload, and pick up the issue_failed error
          // before the decision text is drawn.
          fetchTimeline();
          showDecision(data.state);
          watchAccessEnd(data.state);
          if (data.state === "issuing") {
            // The server is still creating the access: watch for the end.
            startPolling();
          }
        } else {
          fetchRequestMode(data.grant);
          startPolling();
          // Re-render on every poll, not just the first: the approvals
          // progress, the "Approved by" line and the "cannot approve"
          // explanation change while the request is still pending.
          // Also rebuild the headline so the worker chain shows up once the
          // summary (agent_name, via_charter) is loaded.
          renderHeadline(data.grant);
          renderSummary();
        }
        // The first load is done: from now on a poll that brings the same
        // data leaves the page alone.
        loadedOnce = true;
      })
      .catch((e) => {
        // A failed poll is quiet: the page keeps what it shows and
        // says nothing until 3 polls in a row have failed.
        pollFailed("Could not load the request: " + e);
        if (lastKnownState !== null && lastKnownState !== "pending") {
          // The request was already decided: there is nothing to watch.
          return;
        }
        // The request is (still) pending: the poll keeps running, so the
        // page notices the decision later.
        startPolling();
      })
      .finally(() => {
        refreshing = false;
        if (refreshAgain) {
          refreshAgain = false;
          refresh();
        }
      });
  }

  // watchAccessEnd flips the page when the access of an approved request
  // ends: it asks the server again just after valid_before, since the page
  // polls no more once the request is decided. A clock that runs ahead of the
  // server's finds the request still approved and waits again.
  function watchAccessEnd(state) {
    if (endTimer !== null) {
      clearInterval(endTimer);
      endTimer = null;
    }
    if (state !== "approved" || !summary || !summary.valid_before) {
      return;
    }
    const end = new Date(summary.valid_before).getTime();
    if (isNaN(end)) {
      return;
    }
    // Checked every second (a long timeout would be throttled or lost in a
    // background tab); 500 ms after the end it asks the server.
    endTimer = setInterval(() => {
      if (Date.now() < end + 500) {
        return;
      }
      clearInterval(endTimer);
      endTimer = null;
      refresh();
    }, 1000);
  }

  function startPolling() {
    if (pollTimer !== null) {
      return;
    }
    pollTimer = setInterval(() => {
      if (pollSkip > 0) {
        pollSkip--;
        return;
      }
      if (document.visibilityState === "visible") {
        refresh();
      }
    }, 3000);
  }

  // The decision details (who/when, valid until) are not in the grant; ask the
  // inbox for the request summary when the state is decided. The result is
  // announced via the aria-live result panel.
  //
  // The page tells the truth about the outcome:
  //   approved + allow rule    -> "Approved automatically by rule <rule>"
  //   approved + standing      -> "Approved automatically by a standing
  //                                 approval from <person> (until HH:MM)"
  //   approved + human         -> "Approved by <person>" (+ "but the access
  //                                 could not be created: <reason>" when the
  //                                 state is failed — never "Denied by")
  //   denied                   -> "Denied by <person>"
  //   failed (no approval)     -> "The access could not be created: <reason>"
  //   expired                  -> "Expired: nobody decided in time"
  // The end-time row ("Access until HH:MM") is drawn from valid_before.
  // issueReason returns the plain-English reason for a failed request:
  // the issue_failed audit event's error, mapped to words, or the
  // stored failure code when the page is signed out (no timeline) — always
  // "the server could not create it (code <code>)" as a last resort. The
  // summary's fail_error carries the stored code ("k8s_error",
  // "operator_rejected", "operator_timeout", …); the issue_failed audit
  // error is usually more specific (a step and the cluster's message) when
  // it exists.
  function issueReason(state, summaryItem) {
    // The server's own words for a failure that needs more than its name
    // (an operator that does not accept this aja's grant format).
    if (summaryItem && summaryItem.fail_message) {
      const m = String(summaryItem.fail_message);
      return m.charAt(0).toLowerCase() + m.slice(1);
    }
    const evs = timelineEvents;
    for (let i = evs.length - 1; i >= 0; i--) {
      if (evs[i].event === "issue_failed" && evs[i].error) {
        return issueFailedWords(evs[i].error);
      }
    }
    if (summaryItem && summaryItem.fail_error) {
      return issueFailedWords(summaryItem.fail_error);
    }
    return "the server could not create it (code " + (state || "unknown") + ")";
  }

  // issueFailedWords maps an issue_failed error code to plain words.
  // Codes are the machine-readable identifiers; the plain words are the UI's
  // translation. A step detail ("token 400: …") is not a code: the page
  // never reveals server details, so it maps to the generic wording. The
  // generic fallback keeps the machine-readable identifier.
  function issueFailedWords(code) {
    const raw = String(code);
    // An AWS failure's audited error is "<code>: <detail>" where the detail
    // is the connector's own redacted message (no credentials): show it.
    const awsm = /^(aws_[a-z_]+): (.+)$/.exec(raw);
    if (awsm) {
      return awsm[1] === "aws_sts_error"
        ? "AWS refused to issue the credentials: " + awsm[2]
        : "the credentials could not be issued: " + awsm[2];
    }
    // A step detail ("serviceaccount 403", "token 400: bad thing") is not
    // a code: the fallback says "the server could not create it" and shows
    // no detail at all (no server details on the page).
    if (raw.indexOf(" ") >= 0) {
      return "the server could not create it";
    }
    if (raw === "operator_rejected:unsupported_grant_version") {
      return "the aja-operator in this cluster does not accept the grant format that this aja sends: upgrade the operator";
    }
    // Operator codes may carry a reason after a colon ("operator_rejected:
    // <reason>"): the reason is not shown.
    const base = raw.split(":")[0];
    switch (base) {
      case "operator_rejected":
        return "the cluster operator rejected the access";
      case "operator_timeout":
        return "the cluster operator took too long to issue the access";
      case "operator_expired":
        return "the cluster operator expired the access before it was issued";
      case "k8s_error":
        return "the server could not create it (code k8s_error)";
      case "aws_sts_error":
        return "AWS refused to issue the credentials (code aws_sts_error)";
      default:
        return "the server could not create it (code " + base + ")";
    }
  }

  // revokedWords maps the failure code of revoked access to plain words, or
  // returns "" for any other code.
  function revokedWords(code) {
    switch (code) {
      case "agent_suspended":
        return "the agent was suspended";
      case "agent_removed":
        return "the agent was removed";
      case "charter_revoked":
        return "the charter was revoked";
      case "charter_expired":
      case "charter_ended":
        return "the charter ended";
      default:
        return "";
    }
  }

  function showDecision(state) {
    // The timeline and the inbox summary are independent: both are fetched
    // at once and drawn when both have answered.
    const inboxP = inboxDenied
      ? Promise.resolve(null)
      : fetch("/api/inbox").then((res) => {
          if (res.status === 401) {
            inboxDenied = true;
            return null;
          }
          return res.json();
        });
    Promise.all([fetchTimeline(), inboxP])
      .then((results) => {
        return results[1];
      })
      .then((data) => {
        if (!data) {
          return;
        }
        const all = (data.pending || []).concat(data.recent || []);
        for (let i = 0; i < all.length; i++) {
          const s = all[i];
          if (s.id !== id) {
            continue;
          }
          // one end time — the approved page shows "Access until
          // HH:MM" from valid_before.
          const ended = endedAccess(state, s);
          // approvedLike: the request was approved, whether or not its
          // access has run out since.
          const approvedLike = state === "approved" || ended;
          const endText = s.valid_before ? fmtWhen(new Date(s.valid_before).getTime() / 1000) : "";
          if (s.valid_before && approvedLike) {
            renderEndTimeRow({}, state);
          }
          // untilText is the end of the access: "valid until" while it
          // runs, "expired at" once it has run out.
          const untilText = (open, close) =>
            s.valid_before ? open + (ended ? "expired at " : "valid until ") + endText + close : "";
          // A restart of the server loses the token of a direct-mode grant.
          const lost =
            state === "approved" && s.token_lost
              ? " \u00b7 The token is not available after a restart. The agent must request the access again."
              : "";
          const when = s.decided_at ? fmtWhen(s.decided_at) : "";
          // A request an allow rule
          // auto-approved shows "Approved automatically: rule <name>".
          if (approvedLike && s.auto_rule) {
            showResult(
              "Approved automatically: rule " + s.auto_rule + untilText(" \u00b7 ", "") + lost,
              false,
            );
            return;
          }
          // an automatic approval auto-approval shows who set it up
          // and when it expires (the summary carries standing_id/standing_by).
          if (approvedLike && s.standing_id) {
            const by = s.standing_by || "unknown";
            showResult(
              "Approved automatically by an automatic approval from " +
                by +
                (s.valid_before ? " (" + (ended ? "expired at " : "until ") + endText + ")" : "") +
                lost,
              false,
            );
            return;
          }
          if (state === "expired" && !ended) {
            // expired requests are not denials.
            showResult("Expired: nobody decided in time", false);
            return;
          }
          if (approvedLike) {
            const until = untilText(" \u00b7 ", "");
            let okMsg = "Approved by";
            if (s.decided_by && s.decided_by.indexOf("agent:") === 0) {
              okMsg += " " + s.decided_by.substring(6) + " (agent)";
            } else {
              okMsg += " " + (s.decided_by || "unknown");
            }
            showResult(okMsg + (when ? " \u00b7 " + when : "") + until + lost, false);
            return;
          }
          if (state === "issuing") {
            showResult("Approved. The server is creating the access.", false);
            return;
          }
          if (state === "failed") {
            // approved but the issue failed — never "Denied by".
            const who = s.decided_by || "";
            let by = "";
            if (who) {
              if (who.indexOf("agent:") === 0) {
                by = "Approved by " + who.substring(6) + " (agent)";
              } else {
                by = "Approved by " + who;
              }
            }
            // Access that a suspension or the end of a charter took away
            // is revoked, not a failed issue.
            const revoked = revokedWords(s.fail_error);
            if (revoked) {
              showResult((by ? by + ". " : "") + "The access was revoked: " + revoked + ".", false);
              return;
            }
            const reason = issueReason(state, s);
            showResult(
              (by ? by + ", but " : "") + "the access could not be created: " + reason,
              false,
            );
            return;
          }
          if (state === "denied") {
            let denyMsg = "Denied by";
            if (s.decided_by && s.decided_by.indexOf("agent:") === 0) {
              denyMsg += " " + s.decided_by.substring(6) + " (agent)";
            } else {
              denyMsg += " " + (s.decided_by || "unknown");
            }
            showResult(denyMsg + (when ? " \u00b7 " + when : ""), false);
            return;
          }
          if (state === "cancelled") {
            // a request cancelled by a policy change says why;
            // any other cancellation says only "Cancelled".
            if (s.cancel_reason === "policy_changed") {
              showResult(
                "Cancelled: the policy changed while this was waiting. The agent can ask again.",
                false,
              );
            } else if (s.cancel_reason === "agent_cancelled") {
              showResult("Cancelled by the agent, which no longer needed it.", false);
            } else {
              showResult("Cancelled", false);
            }
            return;
          }
          // Unknown state: show nothing (never "Denied by", never NaN).
        }
      })
      .catch(aja.toastError);
  }

  // ---------------------------------------------------------------------------
  // Timeline: the audit events for this request, oldest first
  // (GET /api/audit?id=<request id>&limit=50, reversed). One line per
  // event: time, event, and person or error. Only fetched when signed in;
  // on 401 the card stays hidden.
  // ---------------------------------------------------------------------------

  let timelineEvents = []; // the audit events for this request (oldest first)

  function fetchTimeline() {
    return fetch("/api/audit?id=" + encodeURIComponent(id) + "&limit=50")
      .then((res) => {
        if (res.status === 401) {
          // Not signed in: leave the card hidden.
          return null;
        }
        return res.json();
      })
      .then((data) => {
        if (!data) {
          timelineEvents = [];
          return;
        }
        const card = aja.el("timeline-card");
        const list = aja.el("timeline-list");
        while (list.firstChild) {
          list.removeChild(list.firstChild);
        }
        const events = (data.events || []).slice().reverse(); // oldest first
        timelineEvents = events;
        if (events.length === 0) {
          card.hidden = true;
          return;
        }
        card.hidden = false;
        for (let i = 0; i < events.length; i++) {
          const ev = events[i];
          const line = document.createElement("div");
          line.className = "timeline-line";

          const when = document.createElement("span");
          when.className = "timeline-when mono muted small";
          when.textContent = fmtWhenFull(ev.time);
          const td = new Date(ev.time);
          if (!isNaN(td.getTime())) {
            when.title = td.toISOString();
          }
          line.appendChild(when);

          const evname = document.createElement("span");
          evname.className = "timeline-event";
          evname.textContent = auditEventWords(ev.event, ev.kind || (summary && summary.kind));
          line.appendChild(evname);

          const who = document.createElement("span");
          who.className = "timeline-who muted small";
          who.textContent = ev.error ? auditErrorWords(ev.error) : ev.person || "";
          if (ev.error) {
            who.classList.add("result", "error");
          }
          line.appendChild(who);

          list.appendChild(line);
        }
      })
      .catch(() => {
        // On any error leave the card hidden.
      });
  }
  // ---------------------------------------------------------------------------
  // Standing approvals: on a pending request's page,
  // below Approve, a choice "Also allow identical requests for: Off · 1 h ·
  // 4 h · 8 h" (default Off). Shown only when this approval would complete
  // the request and every requirement needs exactly 1 approval.
  // ---------------------------------------------------------------------------

  let standingSelected = 0; // seconds; 0 = Off

  // standingCompletes reports whether this approval would complete the request
  // and every requirement needs exactly 1 approval.
  function standingCompletes() {
    if (!summary || summary.state !== "pending") {
      return false;
    }
    const reqs = summary.requirements || [];
    if (reqs.length === 0) {
      return false;
    }
    const already = (summary.approvals || []).some((a) => {
      return a.person === meta("person");
    });
    if (already) {
      return false; // this approval does not complete the request
    }
    let sum = 0,
      have = 0;
    for (let i = 0; i < reqs.length; i++) {
      if (reqs[i].approvals !== 1) {
        return false;
      }
      sum += reqs[i].approvals;
      have += reqs[i].have;
    }
    // This approval counts once, toward every requirement the viewer is a
    // member of (a person satisfies each of their requirements individually,
    // so one approval fills every open slot at once). It completes the
    // request only when exactly one approval slot is still open in total.
    return sum - have === 1;
  }

  // renderStandingChoice shows or hides the "Also allow identical requests
  // for" choice.
  function renderStandingChoice() {
    const box = aja.el("standing-choice");
    if (!box) {
      return;
    }
    // Operator-mode requests (operator_mode: true) never offer a
    // standing approval: the operator only verifies assertions over the plain
    // grant digest, so keep the choice hidden and Approve signs the plain
    // digest. Unknown mode (requestMode === null) also hides the choice —
    // unknown values fail closed, so the standing choice can never be
    // offered on a request whose mode could not be determined.
    if (requestMode !== false) {
      standingSelected = 0;
      box.hidden = true;
      return;
    }
    if (!summary || summary.state !== "pending") {
      box.hidden = true;
      return;
    }
    if (!standingCompletes()) {
      box.hidden = true;
      return;
    }
    box.hidden = false;
  }

  // initStandingChoice wires the Off / 1 h / 4 h / 8 h buttons: one selection,
  // default Off; Approve uses the selected window.
  function initStandingChoice() {
    const box = aja.el("standing-choice");
    if (!box) {
      return;
    }
    const btns = box.querySelectorAll(".standing-seg-btn");
    for (let i = 0; i < btns.length; i++) {
      btns[i].addEventListener("click", (e) => {
        standingSelected = parseInt(e.currentTarget.getAttribute("data-seconds"), 10) || 0;
        for (let j = 0; j < btns.length; j++) {
          const active = btns[j] === e.currentTarget;
          btns[j].classList.toggle("active", active);
          btns[j].setAttribute("aria-checked", active ? "true" : "false");
        }
      });
    }
  }

  // selectCmd selects the command text (the fallback when the clipboard API
  // is unavailable).
  function selectCmd() {
    const node = aja.el("cmd");
    if (!node) {
      return;
    }
    const range = document.createRange();
    range.selectNodeContents(node);
    const sel = window.getSelection();
    sel.removeAllRanges();
    sel.addRange(range);
  }

  // showNotFound handles a 404 from /api/requests/<id>/grant: the
  // page shows only "We couldn't find this request. The link may be wrong."
  // with a link to the Inbox — no TypeError, no NaN, no "Denied by", no
  // scope details. The decision area and the result panel are the only
  // things that speak; everything else is hidden.
  function showNotFound() {
    const chip = aja.el("state-chip");
    chip.textContent = "not found";
    chip.className = "chip chip-cancelled";
    aja.el("actions").hidden = true;
    aja.el("actions-spacer").hidden = true;
    aja.el("countdown-row").hidden = true;
    aja.el("end-time-row").hidden = true;
    aja.el("cannot-approve").hidden = true;
    aja.el("progress-card").hidden = true;
    aja.el("rule-card").hidden = true;
    const timelineCard = aja.el("timeline-card");
    if (timelineCard) {
      timelineCard.hidden = true;
    }
    // an unknown id shows ONLY the "couldn't find" message and the
    // Inbox link — the state chip and every grant section (Scope, Allowed,
    // Not allowed, Duration, Agent's reason, Check code, Timeline) and the
    // Approve/Deny bar are hidden.
    chip.hidden = true;
    aja.el("req-id").hidden = true;
    aja.el("kind-label").hidden = true;
    aja.el("cmd-row").hidden = true;
    aja.el("cmd-block").hidden = true;
    aja.el("copy-cmd").hidden = true;
    aja.el("fullshell").hidden = true;
    // hide the whole grant section (headings, lists, Duration, the
    // reason quote and the Check code) in one go — only the "couldn't find"
    // message and the Inbox link stay visible.
    const grantSection = aja.el("grant-section");
    if (grantSection) {
      grantSection.hidden = true;
    }
    aja.el("scope-block").hidden = true;
    aja.el("allows-allowed").hidden = true;
    aja.el("not-allowed-title").hidden = true;
    aja.el("allows-not-allowed").hidden = true;
    const decided = aja.el("decided");
    decided.hidden = false;
    const text = aja.el("decided-text");
    while (text.firstChild) {
      text.removeChild(text.firstChild);
    }
    text.appendChild(
      document.createTextNode("We couldn't find this request. The link may be wrong. "),
    );
    const link = document.createElement("a");
    link.href = "/inbox";
    link.textContent = "Open the Inbox";
    text.appendChild(link);
    stopPolling();
  }

  function init() {
    // The approve button is disabled for the first 800 ms after the page
    // renders (prevents an accidental tap from the
    // notification); a subtle progress fill shows during that time.
    // The progress fill is a pseudo-element that transitions its width
    // (150 ms opacity/transform budget is respected in CSS; the fill uses a
    // width transition on the button itself, which reads as subtle motion).
    const lockBtn = aja.el("approve");
    if (lockBtn) {
      lockBtn.disabled = true;
      lockBtn.title = "Tap again";
      // Restart the fill animation even if init runs again.
      lockBtn.classList.remove("unlocking");
      void lockBtn.offsetWidth; // force reflow so the transition restarts
      lockBtn.classList.add("unlocking");
      setTimeout(() => {
        if (lockBtn && lockBtn.disabled && !decisionInFlight) {
          lockBtn.disabled = false;
          lockBtn.removeAttribute("title");
        }
      }, 800);
    }
    initStandingChoice();
    const approveBtn = aja.el("approve");
    const denyBtn = aja.el("deny");
    if (approveBtn) {
      approveBtn.addEventListener("click", () => {
        if (digest) {
          decide("/approve", "Approved", standingSelected);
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

    fetchTimeline();

    // Copy the command to the clipboard (fall back to selecting the text
    // when the clipboard API is unavailable).
    const copyBtn = aja.el("copy-cmd");
    if (copyBtn) {
      copyBtn.addEventListener("click", () => {
        const text = aja.el("cmd").textContent || "";
        if (!text) {
          return;
        }
        const done = function () {
          copyBtn.textContent = "Copied";
          setTimeout(() => {
            copyBtn.textContent = "Copy";
          }, 1500);
        };
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(done, () => {
            selectCmd();
            done();
          });
        } else {
          selectCmd();
          done();
        }
      });
    }

    // Tap/Enter/Space on the digest expands it to the full digest.
    const digestEl = aja.el("digest");
    if (digestEl) {
      const toggle = function () {
        digestExpanded = !digestExpanded;
        renderDigest();
      };
      digestEl.addEventListener("click", toggle);
      // A real button: Enter and Space click it, so there is no key handler.
    }

    // The summary does not depend on the grant: both are fetched at once.
    const summaryP = fetchSummary();
    fetchGrantWith404(id)
      .then((data) => {
        if (data.notFound) {
          // unknown id — show the fixed message and stop.
          showNotFound();
          return;
        }
        if (data.unauthorized) {
          showSignedOut();
          return;
        }
        // The state as it was last read, so a failed poll knows
        // whether the request is still pending.
        lastKnownState = data.state;
        if (data.state !== "pending") {
          renderRules();
          renderGrantState = data.state;
          renderGrant(data.grant);
          renderDigest(data.digest);
          renderRiskChip(summary && summary.risk, summary && summary.kind);
          renderDecided(data.state);
          showDecision(data.state);
          if (data.state === "issuing") {
            startPolling();
          }
          // Operator mode is derived from the grant bytes before the
          // first standing-choice render; the summary loads with it.
          fetchRequestMode(data.grant);
          return summaryP.then(() => {
            renderRules();
            // The summary tells a revoked request from a failed one: draw
            // the badge again now that it is loaded.
            renderDecided(data.state);
            // Rebuild the headline so the worker chain shows up now that
            // the summary (agent_name, via_charter) is loaded.
            renderHeadline(data.grant);
            renderRiskChip(summary && summary.risk, summary && summary.kind);
            renderSummary();
            watchAccessEnd(data.state);
            // keep the data that is on screen, so the first poll
            // with the same data leaves the page alone.
            lastPolled = JSON.stringify([data.state, data.grant, summary]);
            loadedOnce = true;
          });
        }
        digest = data.digest;
        // Operator mode comes from the grant bytes above, before any
        // standing-choice render; if it could not be determined (null) the
        // choice stays hidden — fail closed.
        fetchRequestMode(data.grant);
        renderGrantState = data.state;
        renderGrant(data.grant);
        renderDigest();
        startPolling();
        return summaryP.then(() => {
          renderRules();
          // Rebuild the headline so the worker chain shows up now that the
          // summary (agent_name, via_charter) is loaded.
          renderHeadline(data.grant);
          renderRiskChip(summary && summary.risk, summary && summary.kind);
          renderSummary();
          // keep the data that is on screen, so the first poll
          // with the same data leaves the page alone.
          lastPolled = JSON.stringify([data.state, data.grant, summary]);
          loadedOnce = true;
        });
      })
      .catch((e) => {
        aja.el("state-chip").textContent = "error";
        aja.el("state-chip").className = "chip chip-expired";
        aja.el("actions").hidden = true;
        aja.el("actions-spacer").hidden = true;
        showResult("Could not load the request: " + e, true);
      });
  }

  document.addEventListener("DOMContentLoaded", init);
})();
