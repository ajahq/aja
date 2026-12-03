(function () {
  "use strict";
  // Agent pools (0.3.14). Two places, one script:
  //
  //   /agents#pools        the Pools tab: the list and the create form
  //   /agents/pools/NAME   one pool: key, limits, labels, agents, recent joins
  //
  // A pool lets an agent that holds its fleet key join without a person
  // approving that join. Every change here is confirmed with a passkey over a
  // document the server serves (GET /api/pools/document), which names the whole
  // intent and carries a single-use nonce. The private fleet key leaves the
  // server only in the answer to Export, which is a download.

  const listRoot = aja.el("pools-root");
  const poolRoot = aja.el("pool-root");
  if (!listRoot && !poolRoot) {
    return;
  }
  const h = aja.h;
  const rpId = meta("rp_id");
  const allowIds = JSON.parse(meta("credential_ids") || "[]");
  const poolName = meta("pool");

  const ERROR_WORDS = {
    document_expired: "The confirmation ran out of time or was already used. Try again.",
    not_an_admin: "Only an admin or an owner may manage pools.",
    passkey: "The passkey was not accepted. The pool may have changed. Try again.",
    bad_name: "A pool name is 2 to 16 lowercase letters and digits, starting with a letter.",
    bad_labels: "Labels are lowercase words (letters, digits, '-'), at most 16 in all.",
    bad_expiry: "The expiry must be in the future.",
    bad_public_key: "That is not a base64 ed25519 public key (32 bytes).",
    pool_revoked: "This pool is revoked.",
    pool_not_revoked: "Only a revoked pool can be deleted. Revoke it first.",
    pool_has_agents: "Remove the agents of the pool first, then delete it.",
    pool_deleted: "This pool was deleted.",
    paused: "aja is paused. Try again after it is resumed.",
    csrf: "The request was refused. Reload the page and try again.",
    no_private_key: "This pool uses a key aja does not hold, so there is nothing to export.",
  };
  const errorText = (err) => {
    if (err && err.name === "NotAllowedError") {
      return friendlyErrorText("NotAllowedError");
    }
    if (err && ERROR_WORDS[err.code]) {
      return ERROR_WORDS[err.code];
    }
    return err && err.message ? err.message : "Something went wrong. Try again.";
  };

  const when = (t) =>
    t ? new Date(t * 1000).toISOString().replace("T", " ").slice(0, 16) + " UTC" : "never";

  // whenEl is a time that never breaks across lines ("2026-11-" / "06").
  const whenEl = (t) => h("span", { className: "pool-when" }, when(t));

  // signed fetches the document for a query, signs its hash with the passkey
  // and resolves to the assertion with the nonce of the document in it.
  const signed = (query) =>
    fetch("/api/pools/document?" + query, { credentials: "same-origin" })
      .then((res) => {
        if (res.status === 401) {
          window.location.href = "/signin?next=" + encodeURIComponent(window.location.pathname);
          throw new Error("signed out");
        }
        if (!res.ok) {
          return res.json().then(
            (b) => {
              const err = new Error((b && b.message) || "http " + res.status);
              err.code = b && b.error;
              throw err;
            },
            () => {
              throw new Error("http " + res.status);
            },
          );
        }
        return res.arrayBuffer();
      })
      .then((buf) => {
        const nonce = JSON.parse(new TextDecoder().decode(buf)).nonce;
        return crypto.subtle
          .digest("SHA-256", buf)
          .then((digest) => getPasskey(rpId, new Uint8Array(digest), allowIds))
          .then((cred) => ({
            nonce,
            credential_id: b64url(new Uint8Array(cred.rawId)),
            client_data_json: b64url(new Uint8Array(cred.response.clientDataJSON)),
            authenticator_data: b64url(new Uint8Array(cred.response.authenticatorData)),
            signature: b64url(new Uint8Array(cred.response.signature)),
          }));
      });

  const q = (obj) =>
    Object.keys(obj)
      .filter((k) => obj[k] !== "" && obj[k] !== undefined && obj[k] !== 0)
      .map((k) => encodeURIComponent(k) + "=" + encodeURIComponent(obj[k]))
      .join("&");

  const csv = (v) =>
    v
      .split(/[\s,]+/)
      .map((x) => x.trim())
      .filter(Boolean);

  // ruleText names a rule that covers the agents of a pool. A rule that covers
  // them because its agents list has * says so: it covers every agent.
  const ruleText = (r) =>
    r.name +
    " (" +
    r.decision +
    (r.star ? "; agents = * (every agent, including pool agents)" : "") +
    ")";

  // ----- the form (create and edit) -----

  const field = (id, label, input, hint) =>
    h(
      "div",
      { className: "row" },
      h("label", { for: id }, label),
      input,
      hint ? h("span", { className: "muted small" }, hint) : null,
    );

  // poolForm builds the form. mode is "create" or "edit"; pool is the current
  // pool for edit. onDone runs after a successful change.
  const poolForm = (mode, pool, canLabel, onDone) => {
    const p = pool || {};
    const inp = (id, value, type) =>
      h("input", { id, type: type || "text", value: value === undefined ? "" : String(value) });
    const name = inp("pool-f-name", p.name);
    const labels = inp("pool-f-labels", (p.labels || []).join(", "));
    const allowed = inp("pool-f-allowed", (p.allowed_labels || []).join(", "));
    const maxAgents = inp("pool-f-max", p.max_agents || 50, "number");
    const joins = inp("pool-f-joins", p.joins_per_hour || 30, "number");
    const expires = inp(
      "pool-f-expires",
      p.expires_at ? new Date(p.expires_at * 1000).toISOString().slice(0, 10) : "",
      "date",
    );
    const lifetime = inp("pool-f-lifetime", p.lifetime_hours || 0, "number");
    const inactive = inp("pool-f-inactive", p.inactive_days || 0, "number");
    const keyGen = h("input", {
      type: "radio",
      name: "pool-f-key",
      id: "pool-f-key-gen",
      value: "generate",
      checked: true,
    });
    const keyExt = h("input", {
      type: "radio",
      name: "pool-f-key",
      id: "pool-f-key-ext",
      value: "external",
    });
    const pub = h("textarea", {
      id: "pool-f-pub",
      rows: "2",
      placeholder: "base64 ed25519 public key",
      hidden: true,
    });
    const note = h("p", { className: "muted small", id: "pool-f-rules", hidden: true });
    const err = h("p", { className: "error small", id: "pool-f-error", hidden: true });
    let armed = false;
    if (mode === "create") {
      keyExt.addEventListener("change", () => (pub.hidden = false));
      keyGen.addEventListener("change", () => (pub.hidden = true));
    }
    const submit = h(
      "button",
      { type: "button", className: "primary", id: "pool-f-submit" },
      mode === "create" ? "Create pool" : "Save",
    );
    const params = () => ({
      labels: csv(labels.value).join(","),
      allowed_labels: csv(allowed.value).join(","),
      max_agents: Number(maxAgents.value) || 0,
      joins_per_hour: Number(joins.value) || 0,
      expires_at: expires.value ? Math.floor(Date.parse(expires.value + "T23:59:59Z") / 1000) : 0,
      lifetime_hours: Number(lifetime.value) || 0,
      inactive_days: Number(inactive.value) || 0,
    });
    const fail = (e) => {
      err.textContent = errorText(e);
      err.hidden = false;
      submit.disabled = false;
    };
    submit.addEventListener("click", () => {
      err.hidden = true;
      const pr = params();
      const all = csv(labels.value).concat(csv(allowed.value));
      // A label can put the agents under an allow rule, which is access
      // without anybody's approval: say which rules, and ask a second time.
      // A rule with agents = * covers every agent, so it covers these too: the
      // lookup is made also for a pool without labels.
      const rulesLookup = aja.api(
        "/api/pools/label-rules?labels=" + encodeURIComponent(all.join(",")),
      );
      submit.disabled = true;
      rulesLookup
        .then((r) => {
          const rules = r.rules || [];
          // Learn it up front: no warning and no passkey for something the
          // server will refuse.
          if (r.can_create === false) {
            err.textContent = r.refusal || errorText({ code: "not_an_owner" });
            err.hidden = false;
            submit.disabled = false;
            return null;
          }
          const allow = rules.filter((x) => x.decision === "allow").map((x) => x.name);
          if (rules.length) {
            note.hidden = false;
            note.textContent =
              "Agents that join this pool are under these rules at once: " +
              rules.map(ruleText).join(", ") +
              ".";
          }
          if (allow.length && !armed) {
            armed = true;
            note.textContent =
              "This pool's agents will get access without approval under: " +
              rules
                .filter((x) => x.decision === "allow")
                .map(ruleText)
                .join(", ") +
              ". Other rules that cover them: " +
              (rules
                .filter((x) => x.decision !== "allow")
                .map(ruleText)
                .join(", ") || "none") +
              ". Press the button again to confirm.";
            submit.textContent = "Yes, " + (mode === "create" ? "create the pool" : "save");
            submit.disabled = false;
            return null;
          }
          const body = Object.assign({}, pr, {
            labels: csv(labels.value),
            allowed_labels: csv(allowed.value),
          });
          let query;
          let path;
          let method;
          if (mode === "create") {
            const ext = keyExt.checked;
            body.name = name.value.trim();
            body.key = ext ? "external" : "generate";
            if (ext) {
              body.public_key = pub.value.trim();
            }
            query =
              "action=create&" +
              q(
                Object.assign(
                  { name: body.name, key: body.key, public_key: body.public_key || "" },
                  pr,
                ),
              );
            path = "/api/pools";
            method = "POST";
          } else {
            query = "action=update&" + q(Object.assign({ name: p.name }, pr));
            path = "/api/pools/" + encodeURIComponent(p.name);
            method = "PUT";
          }
          return signed(query)
            .then((sd) => {
              body.assertion = sd;
              return aja.api(path, { method, json: body });
            })
            .then((out) => onDone(out));
        })
        .catch(fail);
    });
    const form = h(
      "div",
      { className: "card", id: "pool-form" },
      mode === "create"
        ? field(
            "pool-f-name",
            "Name",
            name,
            "2 to 16 lowercase letters and digits. Agents are named NAME-xxxxxx.",
          )
        : null,
      field(
        "pool-f-labels",
        "Labels",
        labels,
        "Given to every agent that joins. A rule can cover agents by label.",
      ),
      field("pool-f-allowed", "Labels an agent may ask for", allowed, "Optional, comma separated."),
      field("pool-f-max", "Most agents at once", maxAgents),
      field("pool-f-joins", "Most joins an hour", joins),
      field("pool-f-expires", "Pool expires on", expires, "Optional. After it, nobody joins."),
      field("pool-f-lifetime", "Remove agents after (hours)", lifetime, "0 keeps them."),
      field(
        "pool-f-inactive",
        "Suspend unused agents after (days)",
        inactive,
        "0 uses the policy's setting.",
      ),
      mode === "create"
        ? h(
            "div",
            { className: "row" },
            h("label", {}, "Fleet key"),
            h("label", { className: "small" }, keyGen, " aja makes the key (you can export it)"),
            h(
              "label",
              { className: "small" },
              keyExt,
              " I register the public key of a key made elsewhere",
            ),
            pub,
          )
        : null,
      note,
      err,
      h("div", { className: "btnrow" }, submit),
    );
    return form;
  };

  // ----- the list -----

  const renderList = () => {
    aja
      .api("/api/pools")
      .then((body) => {
        listRoot.textContent = "";
        listRoot.appendChild(
          h(
            "p",
            { className: "muted small section-hint" },
            "A pool lets agents that hold its fleet key join without a person approving each join. Each agent still has its own key and token. Agents of a pool are named pool-xxxxxx.",
          ),
        );
        const holder = h("div", { id: "pool-create-holder" });
        const btn = h(
          "button",
          { type: "button", className: "primary", id: "pool-create" },
          "Create a pool",
        );
        btn.addEventListener("click", () => {
          holder.textContent = "";
          holder.appendChild(
            poolForm(
              "create",
              null,
              body.can_label,
              (out) => (window.location.href = "/agents/pools/" + out.pool.name),
            ),
          );
          btn.hidden = true;
        });
        listRoot.appendChild(h("div", { className: "btnrow" }, btn));
        listRoot.appendChild(holder);
        const deletedNote = () =>
          body.deleted
            ? listRoot.appendChild(
                h(
                  "p",
                  { className: "muted small", id: "pools-deleted" },
                  body.deleted +
                    (body.deleted === 1 ? " deleted pool" : " deleted pools") +
                    " (their names stay reserved).",
                ),
              )
            : null;
        if (!body.pools.length) {
          listRoot.appendChild(h("p", { className: "empty", id: "pools-empty" }, "No pools yet."));
          deletedNote();
          return;
        }
        const ul = h("ul", { className: "list", id: "pools-list" });
        for (const p of body.pools) {
          const status = p.revoked ? "revoked" : p.expired ? "expired" : "open";
          ul.appendChild(
            h(
              "li",
              { className: "card pool-row" },
              h(
                "a",
                { href: "/agents/pools/" + encodeURIComponent(p.name), className: "mono" },
                p.name,
              ),
              " ",
              h(
                "span",
                { className: "chip chip-" + (p.revoked || p.expired ? "revoked" : "approved") },
                status,
              ),
              " ",
              h("span", { className: "muted small" }, p.live + " of " + p.max_agents + " agents"),
              (p.labels || []).length
                ? h(
                    "span",
                    { className: "label-chips" },
                    ...p.labels.map((l) => h("span", { className: "label-chip" }, l)),
                  )
                : null,
            ),
          );
        }
        listRoot.appendChild(ul);
        deletedNote();
      })
      .catch((e) => {
        listRoot.textContent = "";
        if (e.status === 403) {
          listRoot.appendChild(
            h("p", { className: "muted" }, "Only admins and owners manage agent pools."),
          );
        } else {
          aja.toastError(e);
        }
      });
  };

  // ----- one pool -----

  const download = (res, fallback) =>
    res.blob().then((blob) => {
      const m = /filename="([^"]+)"/.exec(res.headers.get("Content-Disposition") || "");
      const a = h("a", { href: URL.createObjectURL(blob), download: m ? m[1] : fallback });
      document.body.appendChild(a);
      a.click();
      setTimeout(() => {
        URL.revokeObjectURL(a.href);
        a.remove();
      }, 1000);
    });

  // flash is a message that survives the redraw of the page after a change.
  let flash = "";

  const renderPool = () => {
    aja
      .api("/api/pools/" + encodeURIComponent(poolName))
      .then((body) => {
        const p = body.pool;
        aja.el("pool-title").textContent = p.name;
        poolRoot.textContent = "";
        const msg = h("p", { className: "muted small", id: "pool-msg", role: "status" });
        const say = (t, bad) => {
          msg.textContent = t;
          msg.className = bad ? "error small" : "muted small";
        };
        if (flash) {
          say(flash);
          flash = "";
        }
        const act = (query, path, method, extra, after) =>
          signed(query)
            .then((sd) => {
              const json = Object.assign({}, extra || {}, { assertion: sd });
              return fetch(path, {
                method,
                credentials: "same-origin",
                headers: { "X-Aja": "1", "Content-Type": "application/json" },
                body: JSON.stringify(json),
              });
            })
            .then((res) => {
              if (!res.ok) {
                return res.json().then((b) => {
                  const e = new Error((b && b.message) || "http " + res.status);
                  e.code = b && b.error;
                  throw e;
                });
              }
              return after(res);
            })
            .catch((e) => say(errorText(e), true));
        const base = "name=" + encodeURIComponent(p.name);
        const nameP = encodeURIComponent(p.name);

        // The page is tiles in a grid (0.3.16): figures first, then two
        // columns. A tile is a card.
        const stat = (id, figure, label, note) =>
          h(
            "div",
            { className: "card pool-stat", id },
            h("span", { className: "inbox-num-figure" }, figure),
            h("span", { className: "inbox-num-label" }, label),
            note ? h("span", { className: "muted small" }, note) : null,
          );
        const day = (t) =>
          t ? h("span", { className: "pool-when" }, when(t).slice(0, 10)) : "never";
        const chips = (list) =>
          list && list.length
            ? h(
                "span",
                { className: "label-chips" },
                ...list.map((l) => h("span", { className: "label-chip" }, l)),
              )
            : h("span", { className: "muted small" }, "none");
        const statusWord = p.revoked ? "revoked" : p.expired ? "expired" : "open";
        const statusChip = h(
          "span",
          {
            className: "chip chip-" + (p.revoked ? "denied" : p.expired ? "expired" : "approved"),
            id: "pool-status-chip",
          },
          statusWord,
        );
        const stats = h(
          "div",
          { className: "pool-stats", id: "pool-stats" },
          h(
            "div",
            { className: "card pool-stat", id: "pool-status" },
            h("span", { className: "inbox-num-figure" }, statusChip),
            h("span", { className: "inbox-num-label" }, "Status"),
            p.revoked
              ? h(
                  "span",
                  { className: "muted small" },
                  "by " + p.revoked_by + ", ",
                  whenEl(p.revoked_at),
                )
              : null,
          ),
          stat("pool-agents-count", p.live + " of " + p.max_agents, "Agents"),
          stat(
            "pool-joins-count",
            p.joins_per_hour
              ? p.joins_last_hour + " of " + p.joins_per_hour
              : String(p.joins_last_hour),
            "Joins in the last hour",
          ),
          stat(
            "pool-expires",
            day(p.expires_at),
            "Pool expires",
            p.expires_at ? whenEl(p.expires_at) : "",
          ),
          stat(
            "pool-lifetime",
            p.lifetime_hours ? p.lifetime_hours + " hours" : "never",
            "Agents removed after",
          ),
          stat(
            "pool-inactive",
            p.inactive_days ? p.inactive_days + " days" : "policy default",
            "Unused agents suspended after",
          ),
        );

        // Who joins get: the labels given, and the labels an agent may ask for.
        const labelsTile = h(
          "section",
          { className: "card", id: "pool-labels" },
          h("h2", {}, "Who joins get"),
          h("p", { className: "muted small" }, "Labels given to every agent"),
          chips(p.labels),
          h("p", { className: "muted small" }, "Labels an agent may ask for"),
          chips(p.allowed_labels),
        );
        if (p.can_manage && !p.revoked) {
          const edit = h("button", { type: "button", id: "pool-edit" }, "Change labels and limits");
          const holder = h("div", {});
          edit.addEventListener("click", () => {
            holder.textContent = "";
            holder.appendChild(poolForm("edit", p, true, () => renderPool()));
            edit.hidden = true;
          });
          labelsTile.append(
            h(
              "p",
              { className: "muted small" },
              "A change of labels applies to agents that join afterwards. Agents already in the pool keep theirs.",
            ),
            h("div", { className: "btnrow" }, edit),
            holder,
          );
        }

        // Rules that cover them: one rule a row.
        const rulesList = h("ul", { className: "pool-rules", id: "pool-rules" });
        for (const r of p.rules || []) {
          rulesList.appendChild(
            h(
              "li",
              {},
              h("span", { className: "mono pool-rule-name" }, r.name),
              r.decision === "allow"
                ? h("span", { className: "chip chip-approved" }, "allow: no approval")
                : h(
                    "span",
                    { className: "chip chip-" + (r.decision === "deny" ? "denied" : "pending") },
                    r.decision,
                  ),
              r.connector ? h("span", { className: "muted small" }, r.connector) : null,
              r.star
                ? h(
                    "span",
                    { className: "label-chip", title: "Covers every agent, pool agents too" },
                    "agents = *",
                  )
                : null,
            ),
          );
        }
        const rulesTile = h(
          "section",
          { className: "card", id: "pool-rules-tile" },
          h("h2", {}, "Rules that cover them"),
          (p.rules || []).length
            ? rulesList
            : h(
                "p",
                { className: "muted small" },
                "No rule covers these agents yet. They can ask, but nothing is allowed.",
              ),
          h("p", { className: "muted small" }, h("a", { href: "/rules" }, "Open the Rules page")),
        );

        // The key tile and the danger tile need the actions below.
        const keyFacts = h(
          "div",
          { id: "pool-key" },
          h("p", { className: "mono pool-key-id" }, p.key.id),
          h(
            "p",
            { className: "muted small" },
            p.key.source === "generated"
              ? "Made by aja."
              : "Registered. aja has only the public key.",
            p.key.rotated_at ? " Replaced " : null,
            p.key.rotated_at ? whenEl(p.key.rotated_at) : null,
            p.key.rotated_at ? "." : null,
          ),
          h(
            "p",
            { className: "muted small" },
            "Pool made by " + p.created_by + ", ",
            whenEl(p.created_at),
          ),
        );
        // Actions: the key's buttons in one row, the public key to register in
        // a row of its own, and the two ways to end the pool in a second card.
        const actions = h("div", { className: "btnrow" });
        const regRow = h("div", { className: "row", id: "pool-register-row" });
        const endRow = h("div", { className: "btnrow" });
        if (p.can_manage && !p.revoked) {
          if (p.key.can_export) {
            actions.appendChild(
              h(
                "button",
                {
                  type: "button",
                  id: "pool-export",
                  onclick: () =>
                    act(
                      "action=export&" + base,
                      "/api/pools/" + nameP + "/export",
                      "POST",
                      {},
                      (res) =>
                        download(res, p.name + ".aja-fleet-key.json").then(() =>
                          say(
                            "The key file was downloaded. Keep it secret: whoever holds it can add agents to this pool.",
                          ),
                        ),
                    ),
                },
                "Export key",
              ),
            );
          }
          actions.appendChild(
            h(
              "button",
              {
                type: "button",
                id: "pool-rotate",
                onclick: () =>
                  act(
                    "action=rotate&key=generate&" + base,
                    "/api/pools/" + nameP + "/key",
                    "POST",
                    { key: "generate" },
                    () => {
                      renderPool();
                    },
                  ),
              },
              "Replace key",
            ),
          );
          const pub = h("input", {
            type: "text",
            id: "pool-reg-pub",
            placeholder: "base64 public key",
            size: "44",
          });
          regRow.append(
            h(
              "label",
              { className: "muted small", for: "pool-reg-pub" },
              "Or register a public key",
            ),
            pub,
            h(
              "button",
              {
                type: "button",
                id: "pool-register",
                onclick: () => {
                  const v = pub.value.trim();
                  act(
                    "action=rotate&key=external&public_key=" + encodeURIComponent(v) + "&" + base,
                    "/api/pools/" + nameP + "/key",
                    "POST",
                    { key: "external", public_key: v },
                    () => renderPool(),
                  );
                },
              },
              "Register public key",
            ),
          );
        }
        // Revoke and remove all: a second click confirms.
        const twoStep = (id, label, confirmLabel, run) => {
          let armed = false;
          const b = h("button", { type: "button", id, className: "danger" }, label);
          b.addEventListener("click", () => {
            if (!armed) {
              armed = true;
              b.textContent = confirmLabel;
              return;
            }
            run();
          });
          return b;
        };
        if (!p.revoked) {
          endRow.appendChild(
            twoStep("pool-revoke", "Revoke pool", "Yes, revoke: nobody joins again", () =>
              act("action=revoke&" + base, "/api/pools/" + nameP + "/revoke", "POST", {}, () =>
                renderPool(),
              ),
            ),
          );
        }
        // Delete: only a revoked pool with no agents. Its name stays reserved.
        const deleteBtn =
          p.revoked && p.live === 0
            ? twoStep("pool-delete", "Delete pool", "Yes, delete: the name is kept for ever", () =>
                act("action=delete&" + base, "/api/pools/" + nameP + "/delete", "POST", {}, () => {
                  window.location.href = "/agents#pools";
                }),
              )
            : null;
        endRow.appendChild(
          twoStep(
            "pool-remove-all",
            "Remove all agents from this pool",
            "Yes, remove all " + p.live + " agents",
            () =>
              act(
                "action=remove_agents&" + base,
                "/api/pools/" + nameP + "/remove-agents",
                "POST",
                {},
                (res) =>
                  res.json().then((o) => {
                    flash = "Removed " + o.removed + " agents.";
                    renderPool();
                  }),
              ),
          ),
        );
        // The key tile: the key, its buttons and, behind a disclosure, the
        // form to register a public key instead.
        const keyTile = h(
          "section",
          { className: "card", id: "pool-actions" },
          h("h2", {}, "Fleet key"),
          keyFacts,
        );
        if (!p.can_manage) {
          keyTile.appendChild(
            h(
              "p",
              { className: "muted small", id: "pool-owner-reason" },
              p.owner_reason || "Only an owner changes or exports this pool.",
            ),
          );
        }
        if (actions.childNodes.length) {
          keyTile.appendChild(actions);
        }
        if (regRow.childNodes.length) {
          keyTile.appendChild(
            h(
              "details",
              { className: "pool-register", id: "pool-register-details" },
              h("summary", {}, "Register a public key instead"),
              regRow,
            ),
          );
        }
        if (p.revoked) {
          keyTile.appendChild(
            h(
              "p",
              { className: "muted small" },
              "The pool is revoked. Its key takes no more joins.",
            ),
          );
        }

        // The agents tile: the live agents (a few), the latest joins, and the
        // History of the pool. The Agents list has no filter by pool.
        const agentsTile = h(
          "section",
          { className: "card", id: "pool-agents-tile" },
          h("h2", {}, "Agents in this pool"),
        );
        const shown = body.agents.slice(0, 5);
        if (!body.agents.length) {
          agentsTile.appendChild(
            h("p", { className: "empty", id: "pool-agents-empty" }, "No agent is in this pool."),
          );
        } else {
          const ul = h("ul", { className: "pool-list", id: "pool-agents" });
          for (const a of shown) {
            ul.appendChild(
              h(
                "li",
                {},
                h("a", { href: a.href, className: "mono" }, a.name),
                aja.instChip(a.agent_inst),
                h(
                  "span",
                  { className: "muted small" },
                  "joined ",
                  whenEl(a.joined_at),
                  a.state !== "active" ? ", " + a.state : null,
                ),
              ),
            );
          }
          agentsTile.appendChild(ul);
          if (body.agents.length > shown.length) {
            agentsTile.appendChild(
              h(
                "p",
                { className: "muted small" },
                "Showing " + shown.length + " of " + body.agents.length + " agents.",
              ),
            );
          }
        }
        const gone = body.recent_joins.filter((j) => j.state === "removed");
        if (gone.length) {
          const ul = h("ul", { className: "pool-list", id: "pool-joins" });
          for (const j of gone.slice(0, 3)) {
            ul.appendChild(
              h(
                "li",
                {},
                h("a", { href: j.href, className: "mono" }, j.name),
                h(
                  "span",
                  { className: "muted small" },
                  whenEl(j.joined_at),
                  ", " + j.state + (j.reason ? " (" + j.reason + ")" : ""),
                ),
              ),
            );
          }
          agentsTile.append(h("h3", {}, "Latest joins"), ul);
        }
        agentsTile.appendChild(
          h(
            "p",
            { className: "muted small" },
            h(
              "a",
              { id: "pool-history", href: "/history?pool=" + nameP + "#audit" },
              "History of this pool",
            ),
          ),
        );

        if (deleteBtn) {
          endRow.appendChild(deleteBtn);
        }
        // The end of the pool: a danger tile.
        const endTile = h(
          "section",
          { className: "card pool-danger", id: "pool-end" },
          h("h2", {}, "End of the pool"),
          h(
            "p",
            { className: "muted small" },
            "Revoking stops new joins for good. Removing the agents ends every agent of the pool. " +
              "A revoked pool with no agents can be deleted; its name stays reserved.",
          ),
          endRow,
        );

        poolRoot.append(
          msg,
          stats,
          h(
            "div",
            { className: "pool-cols" },
            h("div", { className: "pool-col" }, rulesTile, labelsTile),
            h("div", { className: "pool-col" }, keyTile, agentsTile, endTile),
          ),
        );
      })
      .catch((e) => {
        aja.el("pool-title").textContent = poolName;
        poolRoot.textContent = "";
        if (e && e.code === "pool_deleted") {
          // A deleted pool is not an error: say so, and keep the History link.
          poolRoot.appendChild(
            h(
              "div",
              { className: "card", id: "pool-deleted" },
              h("h2", {}, "This pool was deleted"),
              h(
                "p",
                { className: "muted small" },
                "Its name stays reserved: no new pool or agent can take it. Its past events are still in the history.",
              ),
              h(
                "p",
                { className: "muted small" },
                h(
                  "a",
                  {
                    id: "pool-history",
                    href: "/history?pool=" + encodeURIComponent(poolName) + "#audit",
                  },
                  "History of this pool",
                ),
              ),
            ),
          );
          return;
        }
        poolRoot.appendChild(
          h(
            "p",
            { className: "muted" },
            e.status === 403
              ? "Only admins and owners manage agent pools."
              : e.status === 404
                ? "No such pool."
                : errorText(e),
          ),
        );
      });
  };

  if (listRoot) {
    renderList();
  }
  if (poolRoot) {
    renderPool();
  }
})();
