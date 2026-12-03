(() => {
  // Person security (0.4.6). On Your settings: the passkey additions waiting
  // for approval and "Sign out everywhere". On People, for an owner: the
  // additions waiting for approval, every person's passkeys (remove one),
  // ending a person's sessions, re-keying a person, and clearing the pause
  // flag of a member who used their one pause.

  const h = aja.h;

  const json = (res) => {
    if (res.status === 401) {
      window.location.href = "/signin?next=" + signinNext();
      return Promise.resolve(null);
    }
    return res.json().then((out) => ({ ok: res.ok, out: out || {}, status: res.status }));
  };

  const post = (path) =>
    fetch(path, {
      method: "POST",
      headers: { "X-Aja": "1", "Content-Type": "application/json" },
      body: "{}",
    }).then(json);

  // sign fetches the exact document, signs its SHA-256 with a passkey and posts
  // the assertion to path with the extra body fields.
  const sign = (docPath, path, extra) =>
    fetch(docPath, { credentials: "same-origin" })
      .then((res) => {
        if (res.status === 401) {
          window.location.href = "/signin?next=" + signinNext();
          return null;
        }
        if (!res.ok) {
          return res.json().then((body) => {
            throw new Error((body && body.error) || "http " + res.status);
          });
        }
        return res.arrayBuffer();
      })
      .then((buf) => (buf === null ? null : crypto.subtle.digest("SHA-256", buf)))
      .then((digest) =>
        digest === null
          ? null
          : getPasskey(
              meta("rp_id"),
              new Uint8Array(digest),
              JSON.parse(meta("credential_ids") || "[]"),
            ),
      )
      .then((cred) => (cred === null ? null : postDecision(path, cred, extra)));

  const say = (el, text) => {
    if (el) {
      el.textContent = text;
      el.hidden = text === "";
    }
  };

  const failText = (res) => friendlyErrorText((res && res.error) || "unknown");

  const when = (unix) => (unix ? fmtWhen(unix) : "never");

  // ---------------------------------------------------------------------------
  // Pending additions (everybody sees their own; an owner sees all).

  const additionRow = (a, status, reload) => {
    const row = h("li", { className: "addition-row" });
    let line =
      a.person +
      " asked to add the passkey “" +
      a.name +
      "” (" +
      a.credential_prefix +
      "), " +
      when(a.requested_at) +
      ". ";
    line += a.apply_at
      ? "Nobody else can approve it, so it applies " + fmtWhen(a.apply_at) + " unless cancelled."
      : "It is not in force until an owner other than " + a.person + " approves it.";
    row.appendChild(h("span", null, line + " "));
    if (a.can_approve) {
      row.appendChild(
        h(
          "button",
          {
            type: "button",
            className: "primary",
            onclick: () => {
              say(status, "Waiting for your passkey…");
              sign(
                "/api/passkey-additions/" + encodeURIComponent(a.id) + "/decision-document",
                "/api/passkey-additions/" + encodeURIComponent(a.id) + "/approve",
                null,
              )
                .then((res) => {
                  if (res) {
                    say(status, res.ok ? "Approved." : failText(res));
                  }
                  reload();
                })
                .catch((e) => say(status, friendlyErrorText(e)));
            },
          },
          "Approve",
        ),
      );
    }
    if (a.can_cancel) {
      row.appendChild(
        h(
          "button",
          {
            type: "button",
            onclick: () => {
              fetch("/api/passkey-additions/" + encodeURIComponent(a.id), {
                method: "DELETE",
                headers: { "X-Aja": "1" },
              })
                .then(json)
                .then((res) => {
                  if (res) {
                    say(status, res.ok ? "Cancelled." : failText(res.out));
                  }
                  reload();
                });
            },
          },
          "Cancel",
        ),
      );
    }
    return row;
  };

  // mountAdditions fills the container with the pending additions.
  const mountAdditions = (box, status) => {
    const load = () =>
      fetch("/api/passkey-additions")
        .then(json)
        .then((res) => {
          if (!res || !res.ok) {
            return;
          }
          box.textContent = "";
          const list = res.out;
          if (list.length === 0) {
            box.hidden = true;
            return;
          }
          box.hidden = false;
          box.appendChild(h("h2", null, "Passkeys waiting for approval"));
          const ul = h("ul", { className: "list" });
          for (let i = 0; i < list.length; i++) {
            ul.appendChild(additionRow(list[i], status, load));
          }
          box.appendChild(ul);
        });
    load();
    document.addEventListener("aja:additions", load);
  };

  // mountRekeys lists the re-keys waiting for approval (owners, and the person
  // being re-keyed, who may agree). A link is shown once, to the approving
  // owner, never here.
  const mountRekeys = (box, status) => {
    const load = () =>
      fetch("/api/rekeys")
        .then(json)
        .then((res) => {
          if (!res || !res.ok) {
            return;
          }
          box.textContent = "";
          const list = res.out;
          box.hidden = list.length === 0;
          if (list.length === 0) {
            return;
          }
          box.appendChild(h("h2", null, "Re-keys"));
          const ul = h("ul", { className: "list" });
          for (let i = 0; i < list.length; i++) {
            const k = list[i];
            const li = h("li", null);
            {
              li.appendChild(
                h(
                  "span",
                  null,
                  k.by +
                    " asked to remove all passkeys of " +
                    k.person +
                    " and make a new invite. " +
                    (k.apply_at
                      ? "No other owner can approve, so it applies " + fmtWhen(k.apply_at) + ". "
                      : "It waits for an owner other than " +
                        k.by +
                        " and " +
                        k.person +
                        ", or for " +
                        k.person +
                        " to agree. "),
                ),
              );
              if (k.can_approve) {
                li.appendChild(
                  h(
                    "button",
                    {
                      type: "button",
                      className: "primary",
                      onclick: () => {
                        say(status, "Waiting for your passkey…");
                        const base = "/api/rekeys/" + encodeURIComponent(k.id);
                        sign(base + "/decision-document", base + "/approve", null)
                          .then((r) => {
                            if (r) {
                              say(
                                status,
                                r.ok
                                  ? r.out.url
                                    ? "Approved. Send this one-time link to " +
                                      k.person +
                                      ": " +
                                      r.out.url +
                                      " It is shown once."
                                    : "Done. The link was sent to the person\u2019s own notification channel."
                                  : failText(r),
                              );
                            }
                            load();
                          })
                          .catch((e) => say(status, friendlyErrorText(e)));
                      },
                    },
                    "Approve",
                  ),
                );
              }
              if (k.can_cancel) {
                li.appendChild(
                  h(
                    "button",
                    {
                      type: "button",
                      onclick: () => {
                        fetch("/api/rekeys/" + encodeURIComponent(k.id), {
                          method: "DELETE",
                          headers: { "X-Aja": "1" },
                        })
                          .then(json)
                          .then(() => load());
                      },
                    },
                    "Cancel",
                  ),
                );
              }
            }
            ul.appendChild(li);
          }
          box.appendChild(ul);
        });
    load();
    document.addEventListener("aja:rekeys", load);
  };

  // ---------------------------------------------------------------------------
  // Your settings.

  const mountSettings = () => {
    const tab = aja.el("tab-passkeys");
    if (!tab) {
      return;
    }
    const status = h("p", { className: "muted small", role: "status", hidden: true });
    const box = h("section", { className: "card", id: "additions-box", hidden: true });
    tab.appendChild(box);
    tab.appendChild(status);
    mountAdditions(box, status);
    const rekeys = h("section", { className: "card", id: "rekeys-box", hidden: true });
    tab.appendChild(rekeys);
    mountRekeys(rekeys, status);
    tab.appendChild(
      h(
        "section",
        { className: "card", id: "signout-all-box" },
        h("h2", null, "Sign out everywhere"),
        h(
          "p",
          { className: "muted small" },
          "Ends every session of yours, on every device, this one too. Use it if a device of yours was lost or someone else used it.",
        ),
        h(
          "button",
          {
            type: "button",
            id: "signout-all",
            onclick: () => {
              post("/api/me/signout-all").then((res) => {
                if (res && res.ok) {
                  window.location.href = "/signin";
                } else if (res) {
                  say(status, failText(res.out));
                }
              });
            },
          },
          "Sign out everywhere",
        ),
      ),
    );
  };

  // ---------------------------------------------------------------------------
  // People, for an owner.

  const mountPeople = (me) => {
    const list = aja.el("people-list");
    if (!list || !list.parentNode) {
      return;
    }
    const status = h("p", { className: "muted small", role: "status", hidden: true });
    const additions = h("section", { className: "card", id: "additions-box", hidden: true });
    const panel = h("section", { className: "card", id: "person-security" });
    list.parentNode.insertBefore(additions, list.nextSibling);
    list.parentNode.insertBefore(panel, additions.nextSibling);
    list.parentNode.insertBefore(status, panel.nextSibling);
    if (me.is_owner) {
      mountAdditions(additions, status);
      const rekeys = h("section", { className: "card", id: "rekeys-box", hidden: true });
      list.parentNode.insertBefore(rekeys, additions.nextSibling);
      mountRekeys(rekeys, status);
    }

    const render = () =>
      fetch("/api/people")
        .then(json)
        .then((res) => {
          if (!res || !res.ok) {
            return;
          }
          panel.textContent = "";
          if (!me.is_owner) {
            const used = res.out.filter((p) => p.pause_used);
            if (used.length === 0) {
              return;
            }
            panel.appendChild(h("h2", null, "Members who used their one pause"));
            panel.appendChild(pauseFlags(used, status, render));
            return;
          }
          panel.appendChild(h("h2", null, "Passkeys and sessions"));
          panel.appendChild(
            h(
              "p",
              { className: "muted small" },
              "Look at a person’s passkeys and remove one you do not know, end all of their sessions, or remove all their passkeys and make a new invite for the same name (re-key). Each of these needs your passkey and is announced to the owners.",
            ),
          );
          const used = res.out.filter((p) => p.pause_used);
          if (used.length > 0) {
            panel.appendChild(h("h3", null, "Used their one pause"));
            panel.appendChild(pauseFlags(used, status, render));
          }
          for (let i = 0; i < res.out.length; i++) {
            panel.appendChild(personBlock(res.out[i], me, status, render));
          }
        });
    render();
  };

  const pauseFlags = (people, status, reload) => {
    const ul = h("ul", { className: "list" });
    for (let i = 0; i < people.length; i++) {
      const p = people[i];
      ul.appendChild(
        h(
          "li",
          null,
          h("span", null, p.person + " has used their one pause. "),
          h(
            "button",
            {
              type: "button",
              onclick: () => {
                say(status, "Waiting for your passkey…");
                const base = "/api/people/" + encodeURIComponent(p.person) + "/pause-flag";
                sign(base + "/decision-document", base + "/clear", null)
                  .then((res) => {
                    if (res) {
                      say(
                        status,
                        res.ok ? "Cleared: " + p.person + " may pause once more." : failText(res),
                      );
                    }
                    reload();
                  })
                  .catch((e) => say(status, friendlyErrorText(e)));
              },
            },
            "Let them pause again",
          ),
        ),
      );
    }
    return ul;
  };

  const personBlock = (p, me, status, reload) => {
    const box = h("details", { className: "person-sec" });
    box.appendChild(h("summary", null, p.person + " (" + (p.role || "member") + ")"));
    const body = h("div", null);
    box.appendChild(body);
    const own = p.person === me.person;
    const fill = () =>
      fetch("/api/people/" + encodeURIComponent(p.person) + "/passkeys")
        .then(json)
        .then((res) => {
          if (!res || !res.ok) {
            return;
          }
          body.textContent = "";
          const ul = h("ul", { className: "list" });
          for (let i = 0; i < res.out.length; i++) {
            const k = res.out[i];
            const line =
              k.name +
              " · " +
              k.credential_prefix +
              " · added " +
              when(k.created_at) +
              " · last used " +
              when(k.last_used_at) +
              " ";
            const li = h("li", null, h("span", null, line));
            if (!own && res.out.length > 1) {
              li.appendChild(
                h(
                  "button",
                  {
                    type: "button",
                    onclick: () => {
                      say(status, "Waiting for your passkey…");
                      const base =
                        "/api/people/" +
                        encodeURIComponent(p.person) +
                        "/passkeys/" +
                        encodeURIComponent(k.credential_id);
                      sign(base + "/decision-document", base + "/remove", null)
                        .then((r) => {
                          if (r) {
                            say(status, r.ok ? "Removed. Their sessions ended." : failText(r));
                          }
                          fill();
                        })
                        .catch((e) => say(status, friendlyErrorText(e)));
                    },
                  },
                  "Remove",
                ),
              );
            }
            ul.appendChild(li);
          }
          if (res.out.length === 0) {
            ul.appendChild(
              h("li", { className: "muted" }, "No passkeys (waiting for a new invite)."),
            );
          }
          body.appendChild(ul);
          const row = h("div", { className: "btnrow" });
          row.appendChild(
            h(
              "button",
              {
                type: "button",
                onclick: () => {
                  say(status, "Waiting for your passkey…");
                  const base = "/api/people/" + encodeURIComponent(p.person) + "/signout";
                  sign(base + "/decision-document", base, null)
                    .then((r) => {
                      if (r) {
                        say(
                          status,
                          r.ok
                            ? "Ended " + r.out.ended + " session(s) of " + p.person + "."
                            : failText(r),
                        );
                      }
                    })
                    .catch((e) => say(status, friendlyErrorText(e)));
                },
              },
              "End all sessions",
            ),
          );
          if (!own) {
            row.appendChild(
              h(
                "button",
                {
                  type: "button",
                  onclick: () => {
                    say(status, "Waiting for your passkey…");
                    const base = "/api/people/" + encodeURIComponent(p.person) + "/rekey";
                    sign(base + "/decision-document", base, null)
                      .then((r) => {
                        if (r && r.ok) {
                          say(
                            status,
                            "Re-key requested. Nothing changes until another owner approves it" +
                              (r.out.apply_at
                                ? ", or " + fmtWhen(r.out.apply_at) + " (no other owner)"
                                : "") +
                              ". The invite link is shown on this page once it applies.",
                          );
                          document.dispatchEvent(new Event("aja:rekeys"));
                        } else if (r) {
                          say(status, failText(r));
                        }
                        fill();
                      })
                      .catch((e) => say(status, friendlyErrorText(e)));
                  },
                },
                "Remove all passkeys and re-key",
              ),
            );
          }
          body.appendChild(row);
        });
    box.addEventListener("toggle", () => {
      if (box.open) {
        fill();
      }
    });
    return box;
  };

  document.addEventListener("DOMContentLoaded", () => {
    if (aja.el("passkey-body")) {
      mountSettings();
      return;
    }
    if (aja.el("people-list")) {
      fetch("/api/me")
        .then(json)
        .then((res) => {
          if (res && res.ok && (res.out.is_admin || res.out.is_owner)) {
            mountPeople(res.out);
          }
        });
    }
  });
})();
