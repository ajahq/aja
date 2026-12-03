(function () {
  "use strict";
  // The People page and the Targets page. Each page is about one text of
  // the model: it shows the text in force (the teams, or the targets), an
  // editor for a person who approves changes to that text, and the changes:
  // the pending proposals of the text and its history.
  //
  // The editor sends the text to POST /api/policy/check (the text is compiled
  // together with the other two texts, so every error names the text, the line
  // and the column), shows what the change does and why an owner must sign,
  // and then POST /api/policy/proposals. The proposal page does the approval.

  const root = document.getElementById("model-page");
  if (!root) {
    return;
  }
  const textName = root.getAttribute("data-text-name") || "people";
  const label = textName === "people" ? "People" : "Targets";
  // The history list (policy_history.js) reads the text name from here.
  window.ajaHistoryText = textName;

  let current = null; // the answer of GET /api/policy?text=...
  let checked = null; // the answer of the last successful check
  // The buttons are wired once: the tests trigger DOMContentLoaded more than
  // once, and a second setup would register them twice.
  let setupDone = false;

  function clear(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function removeSkeletons(container) {
    const rows = container.querySelectorAll(".skeleton-row");
    for (let i = 0; i < rows.length; i++) {
      rows[i].remove();
    }
  }

  function listText(items) {
    return items && items.length > 0 ? items.join(", ") : "\u2014";
  }

  // ---------------------------------------------------------------------------
  // The text in force, as tables.

  function table(heads) {
    const wrap = document.createElement("div");
    wrap.className = "data-table-wrap";
    const t = document.createElement("table");
    t.className = "data-table";
    const thead = document.createElement("thead");
    const tr = document.createElement("tr");
    for (let i = 0; i < heads.length; i++) {
      const th = document.createElement("th");
      th.textContent = heads[i];
      tr.appendChild(th);
    }
    thead.appendChild(tr);
    t.appendChild(thead);
    const tbody = document.createElement("tbody");
    t.appendChild(tbody);
    wrap.appendChild(t);
    return { wrap, tbody };
  }

  function row(tbody, heads, cells, firstMono) {
    const tr = document.createElement("tr");
    for (let i = 0; i < cells.length; i++) {
      const td = document.createElement("td");
      td.setAttribute("data-label", heads[i]);
      if (i === 0 && firstMono) {
        td.className = "mono";
      }
      td.textContent = cells[i];
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  }

  function heading(text) {
    const h = document.createElement("h2");
    h.textContent = text;
    return h;
  }

  function sentence(text) {
    const p = document.createElement("p");
    p.className = "muted small";
    p.textContent = text;
    return p;
  }

  // renderTeams shows the teams, the owners and who approves each text.
  function renderTeams(model) {
    const el = aja.el("teams-list");
    if (!el) {
      return;
    }
    removeSkeletons(el);
    clear(el);
    const teams = (model && model.teams) || [];
    const heads = ["Team", "People", "Agents"];
    const t = table(heads);
    for (let i = 0; i < teams.length; i++) {
      const g = teams[i];
      const name = g.name + (g.description ? " \u2014 " + g.description : "");
      row(t.tbody, heads, [name, listText(g.members), listText(g.agents)], true);
    }
    if (teams.length === 0) {
      const empty = document.createElement("p");
      empty.className = "empty";
      empty.textContent = "No teams yet.";
      el.appendChild(empty);
    } else {
      el.appendChild(t.wrap);
    }
    const roles = model && model.roles;
    if (roles) {
      el.appendChild(sentence("Owners: " + listText(roles.owners) + "."));
      if ((roles.admins || []).length > 0) {
        el.appendChild(sentence("Admins: " + listText(roles.admins) + "."));
      }
    } else {
      el.appendChild(
        sentence("The model has no owner yet. Use \u201cFinish setup\u201d in the Inbox."),
      );
    }
    const gov = model && model.governance;
    if (gov) {
      const lines = [
        ["Rules", gov.rules_approvers, gov.rules_approvals],
        ["Targets", gov.targets_approvers, gov.targets_approvals],
        ["People", gov.people_approvers, gov.people_approvals],
      ];
      for (let j = 0; j < lines.length; j++) {
        const n = lines[j][2] || 1;
        el.appendChild(
          sentence(
            "A change to the " +
              lines[j][0] +
              " text needs " +
              n +
              " approval" +
              (n === 1 ? "" : "s") +
              " from " +
              listText(lines[j][1]) +
              "." +
              (lines[j][0] === "People" ? " It also needs an owner." : ""),
          ),
        );
      }
    }
  }

  function durationText(secs) {
    if (!secs) {
      return "";
    }
    if (secs % 3600 === 0) {
      return secs / 3600 + " h";
    }
    if (secs % 60 === 0) {
      return secs / 60 + " min";
    }
    return secs + " s";
  }

  // renderOperatorValues adds the "Operator trust values" panel of one
  // operator-mode cluster: the YAML that aja-operator needs (the cluster and
  // the passkeys that may approve), in a code block with a copy button. The
  // panel fills when the answer arrives; when it cannot be read, it says so.
  function renderOperatorValues(el, cluster) {
    const card = document.createElement("section");
    card.className = "card operator-values";
    const h = document.createElement("h3");
    h.textContent = "Operator trust values: " + cluster;
    card.appendChild(h);
    card.appendChild(
      sentence(
        "Give this file to the Helm chart of aja-operator (helm install ... -f). It has public keys only. " +
          "Each approver shows a fingerprint. It catches mistakes and old exports, not an aja that was already compromised. Check that the operator log lists each person once for each passkey, and make one test approval.",
      ),
    );
    const pre = document.createElement("pre");
    pre.className = "operator-values-text";
    const code = document.createElement("code");
    code.textContent = "Loading\u2026";
    pre.appendChild(code);
    card.appendChild(pre);
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "secondary";
    btn.textContent = "Copy";
    btn.disabled = true;
    card.appendChild(btn);
    el.appendChild(card);

    btn.addEventListener("click", () => {
      const text = code.textContent || "";
      const done = function () {
        btn.textContent = "Copied";
        setTimeout(() => {
          btn.textContent = "Copy";
        }, 1500);
      };
      if (
        typeof navigator !== "undefined" &&
        navigator.clipboard &&
        navigator.clipboard.writeText
      ) {
        navigator.clipboard.writeText(text).then(done, () => {
          selectNode(pre);
          done();
        });
      } else {
        selectNode(pre);
        done();
      }
    });

    fetch("/api/targets/k8s/" + encodeURIComponent(cluster) + "/operator-values")
      .then((res) => {
        if (!res.ok) {
          throw new Error("status " + res.status);
        }
        return res.text();
      })
      .then((text) => {
        code.textContent = text;
        btn.disabled = false;
      })
      .catch(() => {
        code.textContent = "The trust values could not be read. Reload the page to try again.";
      });
  }

  // selectNode selects the text of a node, for a browser that has no
  // clipboard API: the person then copies it by hand.
  function selectNode(node) {
    if (!window.getSelection || !document.createRange) {
      return;
    }
    const range = document.createRange();
    range.selectNodeContents(node);
    const sel = window.getSelection();
    sel.removeAllRanges();
    sel.addRange(range);
  }

  // renderTargets shows the hosts, the clusters and the AWS accounts.
  function renderTargets(model) {
    const el = aja.el("targets-list");
    if (!el) {
      return;
    }
    removeSkeletons(el);
    clear(el);
    const hosts = (model && model.ssh_hosts) || [];
    const clusters = (model && model.clusters) || [];
    const accounts = (model && model.aws_accounts) || [];
    const limits = (model && model.limits) || {};
    el.appendChild(heading("ssh hosts"));
    if (hosts.length === 0) {
      el.appendChild(sentence("No ssh hosts."));
    } else {
      const heads = ["Host", "Address", "Logins"];
      const t = table(heads);
      for (let i = 0; i < hosts.length; i++) {
        row(t.tbody, heads, [hosts[i].name, hosts[i].address, listText(hosts[i].logins)], true);
      }
      el.appendChild(t.wrap);
    }
    el.appendChild(heading("Kubernetes clusters"));
    if (clusters.length === 0) {
      el.appendChild(sentence("No Kubernetes clusters."));
    } else {
      const heads = ["Cluster", "API", "Mode", "Namespaces"];
      const t = table(heads);
      for (let i = 0; i < clusters.length; i++) {
        const c = clusters[i];
        row(
          t.tbody,
          heads,
          [
            c.name,
            c.api,
            c.mode,
            listText(
              (c.namespaces || []).map((n) => {
                return n.name;
              }),
            ),
          ],
          true,
        );
      }
      el.appendChild(t.wrap);
      for (let i = 0; i < clusters.length; i++) {
        if (clusters[i].mode === "operator") {
          renderOperatorValues(el, clusters[i].name);
        }
      }
    }
    el.appendChild(heading("AWS accounts"));
    if (accounts.length === 0) {
      el.appendChild(sentence("No AWS accounts."));
    } else {
      const heads = ["Account", "ID", "Roles"];
      const t = table(heads);
      for (let i = 0; i < accounts.length; i++) {
        const a = accounts[i];
        row(
          t.tbody,
          heads,
          [
            a.name,
            a.id,
            listText(
              (a.roles || []).map((r) => {
                return r.name;
              }),
            ),
          ],
          true,
        );
      }
      el.appendChild(t.wrap);
    }
    el.appendChild(
      sentence(
        "TTL limits: ssh " +
          (durationText(limits.ssh_max_ttl) || "default") +
          ", Kubernetes " +
          (durationText(limits.k8s_max_ttl) || "default") +
          ".",
      ),
    );
  }

  // ---------------------------------------------------------------------------
  // The editor.

  // errorLine builds the line of one compile error: the text, line:col, the
  // code and the message. A click on the position moves the cursor there.
  function errorLine(e, ta) {
    const line = document.createElement("div");
    line.className = "err-line";
    const hasPos = !!(e.line || e.col);
    if (hasPos) {
      const pos = document.createElement("span");
      pos.className = "err-pos mono";
      pos.textContent = (e.text || textName) + ":" + e.line + ":" + e.col;
      pos.title = "Go to " + e.line + ":" + e.col;
      pos.addEventListener("click", () => {
        if (!e.text || e.text === textName) {
          jumpTo(ta, e.line, e.col);
        }
      });
      line.appendChild(pos);
    } else if (e.text) {
      const where = document.createElement("span");
      where.className = "err-pos mono";
      where.textContent = e.text;
      line.appendChild(where);
    }
    const msg = document.createElement("span");
    msg.textContent = " " + e.message;
    line.appendChild(msg);
    if (e.code) {
      const code = document.createElement("span");
      code.className = "muted small mono";
      code.textContent = " (" + e.code + ")";
      line.appendChild(code);
    }
    return line;
  }

  function jumpTo(ta, line, col) {
    const lines = ta.value.split("\n");
    let idx = 0;
    for (let i = 0; i < line - 1 && i < lines.length; i++) {
      idx += lines[i].length + 1;
    }
    idx += Math.min(Math.max(col - 1, 0), lines[line - 1] ? lines[line - 1].length : 0);
    try {
      ta.focus();
      ta.setSelectionRange(idx, idx);
    } catch {
      ta.focus();
    }
  }

  function showErrors(box, out, ta) {
    box.hidden = false;
    box.className = "result error";
    clear(box);
    if (out.message) {
      box.appendChild(document.createTextNode(out.message));
      return;
    }
    const errs = out.errors || [];
    if (errs.length === 0) {
      const fe = document.createElement("div");
      fe.className = "err-line";
      fe.textContent = "The check could not be completed.";
      box.appendChild(fe);
      return;
    }
    aja.errorList(box, errs, (e) => errorLine(e, ta));
  }

  function checkText(text) {
    return fetch("/api/policy/check", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Aja": "1" },
      body: JSON.stringify({ text_name: textName, text }),
    })
      .then((res) => {
        return res.json().then((j) => {
          if (!res.ok) {
            return {
              ok: false,
              message:
                (j && (j.error || j.message)) || "The check failed (HTTP " + res.status + ").",
            };
          }
          return j;
        });
      })
      .catch((e) => {
        return { ok: false, message: "Could not check: " + e };
      });
  }

  function doCheck() {
    const ta = aja.el("edit-text");
    const box = aja.el("edit-errors");
    box.hidden = false;
    box.className = "muted small";
    box.textContent = "Checking\u2026";
    return checkText(ta.value).then((out) => {
      if (!out.ok) {
        showErrors(box, out, ta);
        return null;
      }
      box.className = "result";
      box.textContent = "OK \u2014 the " + label + " text is valid.";
      return out;
    });
  }

  // renderDiff shows the diff lines of a check or a proposal.
  function renderDiff(ops, diffEl) {
    clear(diffEl);
    let oldNo = 0;
    let newNo = 0;
    for (let i = 0; i < ops.length; i++) {
      let no;
      if (ops[i].op === "-") {
        oldNo++;
        no = oldNo;
      } else {
        newNo++;
        if (ops[i].op !== "+") {
          oldNo++;
        }
        no = newNo;
      }
      const d = document.createElement("div");
      const kind = ops[i].op === "+" ? "add" : ops[i].op === "-" ? "del" : "same";
      d.className = "diff-line " + kind;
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
  }

  function fillList(listId, items) {
    const ul = aja.el(listId);
    clear(ul);
    for (let i = 0; i < items.length; i++) {
      const li = document.createElement("li");
      li.textContent = items[i];
      ul.appendChild(li);
    }
  }

  // sshHostBlock validates the fields of the add-host form and builds the
  // ssh_host block for the Targets text. It answers {ok: true, text} or
  // {ok: false, errors: [{field, message}]}.
  function sshHostBlock(fields) {
    const errors = [];
    const fail = (field, message) => {
      errors.push({ field, message });
    };
    const name = String(fields.name == null ? "" : fields.name).trim();
    if (name === "") {
      fail("name", "Name is required.");
    } else if (!/^[A-Za-z0-9._-]+$/.test(name)) {
      fail("name", "Name may only use letters, digits, dot, underscore and hyphen.");
    } else {
      // The name may not already be in the text being edited or in the
      // text in force, so a form entry never doubles an existing host.
      const texts = [];
      const ta = aja.el("edit-text");
      if (ta) {
        texts.push(ta.value);
      }
      if (current) {
        texts.push(current.canonical || current.text || "");
      }
      const re = new RegExp('ssh_host "' + name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + '"');
      if (texts.some((t) => re.test(t))) {
        fail("name", "There is already a host called " + name + ".");
      }
    }
    const address = String(fields.address == null ? "" : fields.address).trim();
    if (address === "") {
      fail("address", "Address is required.");
    } else if (/[\s:]/.test(address)) {
      fail("address", "Put the port in the Port field.");
    }
    const port = Number(fields.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      fail("port", "Port must be a number from 1 to 65535.");
    }
    // A key line may come as ssh-keyscan prints it (host type key, three
    // fields); keep "type key". A line of two fields is already that form.
    const keys = [];
    const keyLines = String(fields.key == null ? "" : fields.key)
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => l !== "" && l.charAt(0) !== "#");
    for (const l of keyLines) {
      const parts = l.split(/\s+/);
      const two = parts.length === 3 ? parts.slice(1) : parts;
      const type = two[0] || "";
      if (two.length !== 2 || !(type.startsWith("ssh-") || type.startsWith("ecdsa-"))) {
        fail("key", "This does not look like a host key: " + l);
        continue;
      }
      keys.push(two.join(" "));
    }
    if (keys.length === 0) {
      fail("key", "Paste at least one host key.");
    }
    const logins = [];
    const seen = new Set();
    for (const raw of String(fields.logins == null ? "" : fields.logins).split(",")) {
      const x = raw.trim();
      if (x === "") {
        continue;
      }
      if (!/^[A-Za-z0-9._-]+$/.test(x)) {
        fail("logins", "Not a valid login: " + x);
        continue;
      }
      if (!seen.has(x)) {
        seen.add(x);
        logins.push(x);
      }
    }
    if (logins.length === 0) {
      fail("logins", "Add at least one login.");
    }
    if (errors.length > 0) {
      return { ok: false, errors };
    }
    const keyList = keys.map((k) => '"' + k + '"').join(", ");
    const loginList = logins.map((x) => '"' + x + '"').join(", ");
    const text =
      'ssh_host "' +
      name +
      '" {\n' +
      '  address   = "' +
      address +
      ":" +
      port +
      '"\n' +
      "  host_keys = [" +
      keyList +
      "]\n" +
      "  logins    = [" +
      loginList +
      "]\n" +
      "}";
    return { ok: true, text };
  }

  // sshHostForm holds the open/close and validation of the add-host form. It
  // appends a valid block to the editor and runs the same Check as the Check
  // button; an invalid form shows the errors under the fields and changes
  // nothing.
  function sshHostForm() {
    const form = aja.el("ssh-host-form");
    if (!form) {
      return; // the form is on the Targets page only
    }
    // clearForm empties the fields and closes the card; the errors stay
    // until a new "Add to text" or a Cancel replaces them.
    const clearForm = (close) => {
      for (const id of ["sshf-name", "sshf-address", "sshf-key", "sshf-logins"]) {
        aja.el(id).value = "";
      }
      aja.el("sshf-port").value = "22";
      if (close) {
        setOpen(false);
      }
    };
    const clearErrors = () => {
      for (const id of ["name", "address", "port", "key", "logins"]) {
        const err = aja.el("sshf-" + id + "-error");
        if (err) {
          err.textContent = "";
        }
      }
    };
    const add = aja.el("add-ssh-host");
    if (!add) {
      return;
    }
    // The state of the card is one value on the page, not the card's own
    // flag: the DOMContentLoaded of the page runs more than once in the
    // tests, and each setup would then flip the card back on.
    let opened = false;
    const setOpen = (v) => {
      opened = v;
      form.hidden = !v;
      window.ajaSshFormState = v;
    };
    add.addEventListener("click", () => setOpen(!opened));
    aja.el("sshf-cancel").addEventListener("click", () => {
      clearErrors();
      clearForm(true);
    });
    aja.el("sshf-add").addEventListener("click", async () => {
      const result = sshHostBlock({
        name: aja.el("sshf-name").value,
        address: aja.el("sshf-address").value,
        port: aja.el("sshf-port").value,
        key: aja.el("sshf-key").value,
        logins: aja.el("sshf-logins").value,
      });
      if (!result.ok) {
        for (const id of ["name", "address", "port", "key", "logins"]) {
          const err = aja.el("sshf-" + id + "-error");
          const mine = result.errors.filter((e) => e.field === id).map((e) => e.message);
          if (err) {
            err.textContent = mine.join(" ");
          }
        }
        return;
      }
      clearErrors();
      const ta = aja.el("edit-text");
      const cur = ta.value.replace(/\s+$/, "");
      ta.value = cur ? cur + "\n\n" + result.text : result.text;
      clearForm(true);
      try {
        ta.scrollTop = ta.scrollHeight;
      } catch {
        // the test DOM has no scroll
      }
      await doCheck();
    });
  }

  // doReview checks the text and shows the review card: the model version the
  // change is checked against, why an owner must sign (each widening in plain
  // words), what the patterns cover, and the diff.
  function doReview() {
    doCheck().then((out) => {
      const card = aja.el("review");
      if (!out) {
        card.hidden = true;
        return;
      }
      checked = out;
      card.hidden = false;
      aja.el("review-version").textContent = "v" + current.version;
      const widenings = out.widenings || [];
      aja.el("review-owner").hidden = widenings.length === 0;
      fillList("review-widenings", widenings);
      const meaning = out.meaning || [];
      aja.el("review-meaning-wrap").hidden = meaning.length === 0;
      fillList("review-meaning", meaning);
      renderDiff(out.diff || [], aja.el("review-diff"));
      aja.el("propose-summary").focus();
    });
  }

  function doPropose() {
    if (!checked) {
      return;
    }
    const summary = aja.el("propose-summary").value.trim();
    const result = aja.el("propose-result");
    result.hidden = false;
    if (summary === "") {
      result.className = "result error";
      result.textContent = "Write a one-line summary of the change.";
      return;
    }
    result.className = "muted small";
    result.textContent = "Proposing\u2026";
    fetch("/api/policy/proposals", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Aja": "1" },
      body: JSON.stringify({
        text_name: textName,
        text: checked.text,
        base_version: current.version,
        summary,
      }),
    })
      .then((res) => {
        return res.json().then((j) => {
          return { status: res.status, body: j };
        });
      })
      .then((r) => {
        if (r.status === 201) {
          window.location.href = "/access/proposal/" + r.body.id;
          return;
        }
        result.className = "result error";
        if (r.body && r.body.errors && r.body.errors.length > 0) {
          showErrors(result, r.body, aja.el("edit-text"));
          return;
        }
        result.textContent =
          r.status === 403
            ? "You may not propose a change to this text."
            : "The proposal was not made. The model may have changed. Reload and try again.";
      })
      .catch((e) => {
        result.className = "result error";
        result.textContent = "Could not propose: " + e;
      });
  }

  // ---------------------------------------------------------------------------
  // The changes: the pending proposals of this text.

  function proposalCard(p) {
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
    line1.appendChild(document.createTextNode(" proposes a change to the " + label + " text"));
    card.appendChild(line1);
    const summary = document.createElement("p");
    summary.className = "reason";
    summary.textContent = p.summary || "(no summary)";
    card.appendChild(summary);
    if (p.owner_needed) {
      const owner = document.createElement("p");
      owner.className = "muted small";
      owner.textContent = "Needs an owner's approval";
      card.appendChild(owner);
    }
    const metaEl = document.createElement("div");
    metaEl.className = "card-meta";
    metaEl.textContent =
      (p.approvals || []).length +
      " of " +
      (p.need || 1) +
      " approval" +
      (p.need === 1 ? "" : "s") +
      " \u00b7 checked against model v" +
      p.base_version;
    card.appendChild(metaEl);
    a.appendChild(card);
    return a;
  }

  function loadProposals() {
    const listEl = aja.el("proposals-list");
    if (!listEl) {
      return;
    }
    fetch("/api/policy/proposals")
      .then((res) => {
        if (res.status === 401) {
          window.location.href = "/signin?next=/" + textName;
          return null;
        }
        return res.json();
      })
      .then((proposals) => {
        if (!proposals) {
          return;
        }
        clear(listEl);
        const mine = proposals.filter((p) => {
          return p.text_name === textName;
        });
        if (mine.length === 0) {
          const empty = document.createElement("p");
          empty.className = "empty";
          empty.textContent = "No pending changes";
          listEl.appendChild(empty);
          return;
        }
        for (let i = 0; i < mine.length; i++) {
          listEl.appendChild(proposalCard(mine[i]));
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
  // Start.

  function load() {
    fetch("/api/policy?text=" + textName)
      .then((res) => {
        if (res.status === 401) {
          window.location.href = "/signin?next=/" + textName;
          return null;
        }
        if (res.status === 403) {
          const denied = aja.el(textName === "people" ? "teams-error" : "targets-error");
          if (denied) {
            const msg = "You may not see the " + label + " text. Owners and admins see it.";
            window.ajaShow(denied, msg);
          }
          return null;
        }
        return res.json();
      })
      .then((data) => {
        if (!data) {
          return;
        }
        current = data;
        if (textName === "people") {
          renderTeams(data.model);
        } else {
          renderTargets(data.model);
        }
        const ta = aja.el("edit-text");
        if (ta) {
          ta.value = data.canonical || data.text || "";
        }
      })
      .catch((e) => {
        const err = aja.el(textName === "people" ? "teams-error" : "targets-error");
        if (err) {
          window.ajaShow(err, "Could not load the " + label + " text: " + e);
        }
      });
    loadProposals();
  }

  document.addEventListener("DOMContentLoaded", () => {
    if (setupDone) {
      // The buttons are wired once; a repeated trigger only reloads the
      // text so the editor shows what is in force.
      load();
      return;
    }
    setupDone = true;
    const check = aja.el("check-btn");
    if (check) {
      check.addEventListener("click", doCheck);
    }
    const review = aja.el("edit-review-btn");
    if (review) {
      review.addEventListener("click", doReview);
    }
    const propose = aja.el("propose-btn");
    if (propose) {
      propose.addEventListener("click", doPropose);
    }
    const toggle = aja.el("show-technical-details");
    if (toggle) {
      toggle.addEventListener("click", () => {
        const diff = aja.el("review-diff");
        const open = diff.hidden;
        diff.hidden = !open;
        toggle.textContent = open ? "Hide technical details" : "Show technical details";
        toggle.setAttribute("aria-expanded", open ? "true" : "false");
      });
    }
    sshHostForm();
    // The test reads the validator through the window; it comes after the
    // setup so the page's own state is ready when the test runs.
    window.ajaSshHostBlock = sshHostBlock;
    load();
  });
})();
