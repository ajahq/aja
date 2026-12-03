(function () {
  "use strict";
  // Passkeys page (/passkeys): list, remove (inline confirm), add.

  const rpId = meta("rp_id");

  function load() {
    fetch("/api/passkeys")
      .then((res) => {
        if (res.status === 401) {
          window.location.href = "/signin?next=/settings";
          return null;
        }
        return res.json();
      })
      .then((pks) => {
        if (!pks) {
          return;
        }
        const list = document.getElementById("passkey-body");
        list.textContent = "";
        for (let i = 0; i < pks.length; i++) {
          list.appendChild(renderPasskey(pks[i]));
        }
        if (pks.length === 0) {
          const emptyRow = document.createElement("tr");
          const emptyCell = document.createElement("td");
          emptyCell.colSpan = 4;
          emptyCell.className = "muted";
          emptyCell.textContent = "No passkeys yet.";
          emptyRow.appendChild(emptyCell);
          list.appendChild(emptyRow);
        }
        const form = document.getElementById("add-form");
        if (form) {
          form.hidden = false;
        }
      })
      .catch((e) => {
        const err = document.getElementById("passkeys-error");
        if (err) {
          err.textContent = "Could not load passkeys: " + e;
        }
      });
  }

  function fmtAlg(alg) {
    if (alg === -7) {
      return "ES256";
    }
    if (alg === -8) {
      return "EdDSA";
    }
    return "alg " + alg;
  }

  // renderPasskey builds one table row: name, when it was added, when it
  // was last used, and the Remove button with its inline confirm.
  function renderPasskey(pk) {
    const tr = document.createElement("tr");

    function cell(label, className) {
      const td = document.createElement("td");
      td.setAttribute("data-label", label);
      if (className) {
        td.className = className;
      }
      tr.appendChild(td);
      return td;
    }

    const nameCell = cell("Name", "pk-name");
    nameCell.textContent = pk.name;
    const alg = document.createElement("span");
    alg.className = "muted small pk-alg";
    alg.textContent = fmtAlg(pk.alg);
    nameCell.appendChild(alg);
    if (pk.fingerprint) {
      // The fingerprint of the public key. It is the same as in the line that
      // the operator of a cluster logs for the approver. aja serves both, so it
      // catches mistakes, not a compromised aja.
      const fp = document.createElement("code");
      fp.className = "muted small pk-alg pk-fp";
      fp.textContent = pk.fingerprint;
      fp.title = "Fingerprint of the public key of this passkey";
      nameCell.appendChild(fp);
    }

    const added = cell("Added", "muted");
    if (pk.created_at) {
      added.textContent = fmtWhen(pk.created_at);
      added.title = fmtWhenTitle(pk.created_at);
    } else {
      added.textContent = "\u2013";
    }

    const used = cell("Last used", "muted");
    if (pk.last_used_at) {
      used.textContent = fmtWhen(pk.last_used_at);
      used.title = fmtWhenTitle(pk.last_used_at);
    } else {
      used.textContent = "never";
    }

    const right = cell("", "pk-actions");

    const removeBtn = document.createElement("button");
    removeBtn.type = "button";
    removeBtn.className = "ghost";
    removeBtn.textContent = "Remove";

    const confirm = document.createElement("span");
    confirm.className = "confirm-inline";

    const q = document.createElement("span");
    q.textContent = "Remove?";

    const yes = document.createElement("button");
    yes.className = "danger";
    yes.textContent = "Yes";

    const no = document.createElement("button");
    no.textContent = "No";

    confirm.appendChild(q);
    confirm.appendChild(no);
    confirm.appendChild(yes);

    no.addEventListener("click", () => {
      confirm.classList.remove("show");
      removeBtn.hidden = false;
      removeBtn.focus();
    });

    yes.addEventListener("click", () => {
      // One DELETE per confirmation: both buttons stay disabled until the
      // request has failed (a success reloads the page).
      yes.disabled = true;
      no.disabled = true;
      removePasskey(pk.credential_id, tr, () => {
        yes.disabled = false;
        no.disabled = false;
      });
    });

    removeBtn.addEventListener("click", () => {
      // The confirm replaces the Remove button while it is asked.
      removeBtn.hidden = true;
      confirm.classList.add("show");
      yes.focus();
    });

    right.appendChild(removeBtn);
    right.appendChild(confirm);
    return tr;
  }

  function removePasskey(credId, row, onFail) {
    fetch("/api/passkeys/" + encodeURIComponent(credId), {
      method: "DELETE",
      headers: { "X-Aja": "1" },
    })
      .then((res) => {
        return res.json().then((out) => {
          return { ok: res.ok, out, status: res.status };
        });
      })
      .then((r) => {
        if (r.status === 401) {
          window.location.href = "/signin?next=/settings";
        } else if (r.ok) {
          // Drop the row at once. Removing the passkey this session signed in
          // with ends the session. The page is reloaded as a navigation, not
          // fetched again: a signed-out navigation redirects to sign-in
          // without the console error a 401 fetch would log.
          if (row && row.parentNode) {
            row.parentNode.removeChild(row);
          }
          window.location.reload();
        } else {
          onFail();
          const err = document.getElementById("passkeys-error");
          if (err && r.out.error === "reauth_required") {
            // A passkey sign-in more than a few minutes old: the message
            // carries the link to sign in again.
            showReauth(err);
          } else if (err) {
            window.ajaShow(err, friendlyErrorText(r.out.error || r.status));
          }
        }
      })
      .catch((e) => {
        onFail();
        const err = document.getElementById("passkeys-error");
        if (err) {
          window.ajaShow(err, friendlyErrorText(e));
        }
      });
  }

  // addBegin asks the server whether a passkey may be added now (the
  // re-authentication rule of POST /api/passkeys) and, if so, for the
  // registration challenge, before the browser ceremony runs: a refused add
  // must not leave an orphan passkey on the person's device. Resolves to
  // {error, challenge}; error is "" when allowed.
  function addBegin() {
    return fetch("/api/passkeys/begin", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Aja": "1" },
      body: "{}",
    }).then((res) => {
      if (res.status === 401) {
        window.location.href = "/signin?next=/settings";
        return { error: "unauthorized", challenge: "" };
      }
      return res.json().then(
        (out) => ({ error: res.ok ? "" : out.error || "unknown", challenge: out.challenge || "" }),
        () => ({ error: "unknown", challenge: "" }),
      );
    });
  }

  function showReauth(addResult) {
    while (addResult.firstChild) {
      addResult.removeChild(addResult.firstChild);
    }
    addResult.appendChild(reauthLink());
    addResult.hidden = false;
  }

  function init() {
    const addBtn = document.getElementById("add-btn");
    const addResult = document.getElementById("add-result");
    if (addBtn) {
      addBtn.addEventListener("click", () => {
        const nameInput = document.getElementById("new-name");
        const name = nameInput.value.trim();
        if (name === "") {
          window.ajaShow(addResult, "Give the passkey a name.");
          return;
        }
        // The Create passkey button stays disabled for the whole ceremony and
        // its POST, re-enabled on failure and after a successful add: double taps would create
        // orphan passkeys.
        addBtn.disabled = true;
        window.ajaShow(addResult, "Waiting for passkey…");
        addBegin()
          .then((b) => {
            if (b.error === "") {
              return createPasskey(rpId, name, b.challenge);
            }
            addBtn.disabled = false;
            if (b.error === "reauth_required") {
              showReauth(addResult);
            } else if (b.error !== "unauthorized") {
              window.ajaShow(addResult, "Error: " + friendlyErrorText(b.error));
            }
            return undefined;
          })
          .then((cred) => {
            if (cred === undefined) {
              return undefined;
            }
            if (!cred) {
              addBtn.disabled = false;
              // A NotAllowedError (prompt cancelled / no passkey found) gets
              // its own friendly text; anything else means no credential was
              // created.
              window.ajaShow(addResult, friendlyErrorText(cred));
              return;
            }
            const body = Object.assign({ name }, registrationFields(cred));
            return fetch("/api/passkeys", {
              method: "POST",
              headers: { "Content-Type": "application/json", "X-Aja": "1" },
              body: JSON.stringify(body),
            }).then((res) => {
              return res.json().then((out) => {
                return { ok: res.ok, out };
              });
            });
          })
          .then((r) => {
            if (!r) {
              addBtn.disabled = false;
              return;
            }
            if (r.ok && r.out.state === "pending") {
              addBtn.disabled = false;
              window.ajaShow(
                addResult,
                r.out.needs === "24_hours"
                  ? "Requested. Nobody else can approve it, so it is added in 24 hours unless you cancel it. It is shown below and to the owners."
                  : "Requested. It is not in force until an owner other than you approves it. Everyone who owns aja is told.",
              );
              nameInput.value = "";
              document.dispatchEvent(new Event("aja:additions"));
              load();
            } else if (r.ok) {
              addBtn.disabled = false;
              window.ajaShow(addResult, "Added.");
              nameInput.value = "";
              load();
            } else if (r.out.error === "reauth_required") {
              addBtn.disabled = false;
              showReauth(addResult);
            } else {
              addBtn.disabled = false;
              window.ajaShow(addResult, "Error: " + friendlyErrorText(r.out.error || "unknown"));
            }
          })
          .catch((e) => {
            addBtn.disabled = false;
            window.ajaShow(addResult, friendlyErrorText(String(e)));
          });
      });
    }
  }

  // ---------------------------------------------------------------------------
  // Notifications card: personal ntfy channel on the Passkeys page.
  // ---------------------------------------------------------------------------

  // notifyButtons returns the buttons of the rendered notification form/view
  // (they are re-created on every render).
  function notifyButtons() {
    const form = document.getElementById("notify-form");
    const view = document.getElementById("notify-view");
    const list = [];
    if (form && form.querySelectorAll) {
      const fb = form.querySelectorAll("button");
      for (let i = 0; i < fb.length; i++) {
        list.push(fb[i]);
      }
    }
    if (view && view.querySelectorAll) {
      const vb = view.querySelectorAll("button");
      for (let j = 0; j < vb.length; j++) {
        list.push(vb[j]);
      }
    }
    return list;
  }

  function setNotifyButtons(disabled) {
    const bs = notifyButtons();
    for (let i = 0; i < bs.length; i++) {
      bs[i].disabled = disabled;
    }
  }

  let notifyState = null; // last GET response: {ntfy, allowed_hosts}

  function notifyErrEl() {
    return document.getElementById("notify-error");
  }

  function notifySay(text) {
    const err = notifyErrEl();
    err.textContent = text || "";
    err.hidden = !text;
  }

  function renderNotifyCard(resp) {
    notifyState = resp;
    const view = document.getElementById("notify-view");
    const form = document.getElementById("notify-form");
    const help = document.getElementById("notify-help");
    if (!view || !form || !help) {
      return;
    }
    const n = resp.ntfy || null;
    const hosts = resp.allowed_hosts || [];
    view.hidden = true;
    help.hidden = true;
    notifySay("");

    if (n) {
      renderNotifyView(view, n);
      if (resp.ignored) {
        // The channel is saved but the server config does not allow its
        // server, so aja sends nothing to it.
        const warn = document.createElement("p");
        warn.className = "warn";
        warn.id = "notify-ignored";
        warn.textContent =
          resp.ignored === "no_allowed_hosts"
            ? "This channel is saved but not used. The server config lists no ntfy server. Ask an administrator to set ntfy.allowed_hosts."
            : "This channel is saved but not used. The server config does not allow " +
              n.server +
              ". Ask an administrator to add its host to ntfy.allowed_hosts, or choose another server.";
        view.insertBefore(warn, view.firstChild);
      }
      view.hidden = false;
      setNotifyButtons(false);
      return;
    }
    // No channel set: show the form (or the disabled note).
    if (hosts.length === 0) {
      view.textContent = "";
      const note = document.createElement("p");
      note.className = "muted small";
      note.textContent = "Personal notifications are not enabled on this server.";
      view.appendChild(note);
      form.hidden = true;
      view.hidden = false;
      return;
    }
    renderNotifyForm(form, null);
    setNotifyButtons(false);
  }

  function renderNotifyView(view, n) {
    view.textContent = "";
    const list = document.createElement("dl");
    list.className = "scope kv-grid";

    function row(key, value, mono) {
      const k = document.createElement("dt");
      k.textContent = key;
      const v = document.createElement("dd");
      if (mono) {
        v.className = "mono";
      }
      v.textContent = value;
      list.appendChild(k);
      list.appendChild(v);
    }

    row("Server", n.server);
    row("Topic", n.topic, true);
    if (n.has_token) {
      row("Access token", "Access token saved");
    }

    const right = document.createElement("div");
    right.className = "btnrow kv-actions";

    const testBtn = document.createElement("button");
    testBtn.type = "button";
    testBtn.textContent = "Send test";
    testBtn.addEventListener("click", () => {
      setNotifyButtons(true);
      sendTestNotification();
    });

    const editBtn = document.createElement("button");
    editBtn.type = "button";
    editBtn.textContent = "Edit";
    editBtn.addEventListener("click", () => {
      const form = document.getElementById("notify-form");
      const view = document.getElementById("notify-view");
      const help = document.getElementById("notify-help");
      view.hidden = true;
      help.hidden = true;
      notifySay("");
      renderNotifyForm(form, n);
    });

    const removeBtn = document.createElement("button");
    removeBtn.type = "button";
    removeBtn.className = "danger";
    removeBtn.textContent = "Remove";

    const confirm = document.createElement("span");
    confirm.className = "confirm-inline";
    const q = document.createElement("span");
    q.textContent = "Remove?";
    const yes = document.createElement("button");
    yes.type = "button";
    yes.className = "danger";
    yes.textContent = "Yes";
    const no = document.createElement("button");
    no.type = "button";
    no.textContent = "No";
    no.addEventListener("click", () => {
      confirm.classList.remove("show");
      removeBtn.hidden = false;
      removeBtn.focus();
    });
    yes.addEventListener("click", () => {
      setNotifyButtons(true);
      removeNotification();
    });
    removeBtn.addEventListener("click", () => {
      // The confirm replaces the Remove button while it is asked.
      removeBtn.hidden = true;
      confirm.classList.add("show");
      yes.focus();
    });

    confirm.appendChild(q);
    confirm.appendChild(no);
    confirm.appendChild(yes);

    right.appendChild(testBtn);
    right.appendChild(editBtn);
    right.appendChild(removeBtn);
    right.appendChild(confirm);

    view.appendChild(list);
    view.appendChild(right);
  }

  function renderNotifyForm(form, n) {
    const hosts = (notifyState && notifyState.allowed_hosts) || [];
    if (hosts.length === 0) {
      form.hidden = true;
      return;
    }
    form.textContent = "";

    const h2 = document.createElement("h2");
    h2.textContent = n ? "Edit notification" : "Add notification";
    form.appendChild(h2);

    const fields = document.createElement("div");
    fields.className = "form kv-form";
    form.appendChild(fields);

    // Server select.
    const sRow = document.createElement("div");
    sRow.className = "form-row";
    const sLabel = document.createElement("label");
    sLabel.className = "muted small";
    sLabel.textContent = "Server";
    sLabel.htmlFor = "notify-server";
    sRow.appendChild(sLabel);
    const sSel = document.createElement("select");
    sSel.id = "notify-server";
    for (let i = 0; i < hosts.length; i++) {
      const o = document.createElement("option");
      o.value = "https://" + hosts[i];
      o.textContent = "https://" + hosts[i];
      sSel.appendChild(o);
    }
    if (n && n.server) {
      sSel.value = n.server;
    }
    sRow.appendChild(sSel);
    fields.appendChild(sRow);

    // Topic input + Generate.
    const tRow = document.createElement("div");
    tRow.className = "form-row";
    const tLabel = document.createElement("label");
    tLabel.className = "muted small";
    tLabel.textContent = "Topic";
    tLabel.htmlFor = "notify-topic";
    tRow.appendChild(tLabel);
    const tWrap = document.createElement("div");
    tWrap.className = "btnrow";
    const tInput = document.createElement("input");
    tInput.type = "text";
    tInput.id = "notify-topic";
    tInput.maxLength = 64;
    tInput.autocomplete = "off";
    if (n) {
      tInput.value = n.topic;
    }
    const genBtn = document.createElement("button");
    genBtn.type = "button";
    genBtn.textContent = "Generate";
    genBtn.addEventListener("click", () => {
      const bytes = crypto.getRandomValues(new Uint8Array(8));
      let hex = "";
      for (let b = 0; b < bytes.length; b++) {
        hex += bytes[b].toString(16).padStart(2, "0");
      }
      tInput.value = hex;
    });
    tWrap.appendChild(tInput);
    tWrap.appendChild(genBtn);
    tRow.appendChild(tWrap);
    fields.appendChild(tRow);

    // Access token (optional).
    const aRow = document.createElement("div");
    aRow.className = "form-row";
    const aLabel = document.createElement("label");
    aLabel.className = "muted small";
    aLabel.textContent = "Access token (optional)";
    aLabel.htmlFor = "notify-token";
    aRow.appendChild(aLabel);
    const aInput = document.createElement("input");
    aInput.type = "password";
    aInput.id = "notify-token";
    aInput.autocomplete = "off";
    if (n && n.has_token) {
      aInput.placeholder = "Leave blank to keep the saved token";
    }
    aRow.appendChild(aInput);
    fields.appendChild(aRow);

    // Save.
    const actions = document.createElement("div");
    actions.className = "btnrow";
    const saveBtn = document.createElement("button");
    saveBtn.type = "button";
    saveBtn.className = "primary";
    saveBtn.textContent = "Save";
    saveBtn.addEventListener("click", () => {
      setNotifyButtons(true);
      saveNotification(n);
    });
    actions.appendChild(saveBtn);
    fields.appendChild(actions);

    form.hidden = false;
    setNotifyButtons(false);
  }

  // renderNotifyHelp replaces the whole help line (text and Copy button), so
  // it shows once however many times the card is saved.
  function renderNotifyHelp(help, n) {
    help.textContent = "";
    const p = document.createElement("p");
    p.className = "muted small";
    p.textContent =
      "In the ntfy app: Subscribe to topic \u2192 Use another server \u2192 " +
      n.server +
      " \u2192 topic " +
      n.topic +
      ".";
    const copy = document.createElement("button");
    copy.type = "button";
    copy.textContent = "Copy";
    copy.addEventListener("click", () => {
      const text = n.topic;
      const done = function () {
        copy.textContent = "Copied";
        setTimeout(() => {
          copy.textContent = "Copy";
        }, 1500);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done, () => {
          const span = document.createElement("span");
          span.textContent = text;
          copy.parentNode.insertBefore(span, copy);
          const range = document.createRange();
          range.selectNodeContents(span);
          const sel = window.getSelection();
          sel.removeAllRanges();
          sel.addRange(range);
          done();
        });
      } else {
        const span2 = document.createElement("span");
        span2.textContent = text;
        copy.parentNode.insertBefore(span2, copy);
        const range2 = document.createRange();
        range2.selectNodeContents(span2);
        const sel2 = window.getSelection();
        sel2.removeAllRanges();
        sel2.addRange(range2);
        done();
      }
    });
    help.appendChild(p);
    help.appendChild(copy);
    help.hidden = false;
  }

  function saveNotification(editing) {
    const server = document.getElementById("notify-server").value;
    const topic = document.getElementById("notify-topic").value.trim();
    const token = document.getElementById("notify-token").value;
    notifySay("");
    const body = { server, topic };
    if (token !== "") {
      body.token = token;
    } else if (editing && editing.has_token) {
      body.keep_token = true;
    }
    fetch("/api/me/notifications", {
      method: "PUT",
      headers: { "Content-Type": "application/json", "X-Aja": "1" },
      body: JSON.stringify(body),
    })
      .then((res) => {
        return res.json().then((out) => {
          return { status: res.status, out };
        });
      })
      .then((r) => {
        if (r.status === 200) {
          setNotifyButtons(false);
          document.getElementById("notify-token").value = "";
          const help = document.getElementById("notify-help");
          const form = document.getElementById("notify-form");
          form.hidden = true;
          const view = document.getElementById("notify-view");
          renderNotifyView(view, r.out.ntfy);
          view.hidden = false;
          renderNotifyHelp(help, r.out.ntfy);
        } else if (r.status === 403 && r.out.error === "reauth_required") {
          setNotifyButtons(false);
          notifySay("");
          const reauth = document.getElementById("notify-error");
          while (reauth.firstChild) {
            reauth.removeChild(reauth.firstChild);
          }
          reauth.appendChild(reauthLink());
          reauth.hidden = false;
        } else {
          setNotifyButtons(false);
          notifySay(notifyErrorMessage(r.out.error));
        }
      })
      .catch((e) => {
        setNotifyButtons(false);
        notifySay("Could not save: " + e);
      });
  }

  function notifyErrorMessage(code) {
    switch (code) {
      case "invalid_topic":
        return "Topics use letters, digits, - and _ (max 64).";
      case "invalid_server":
        return "That is not a valid server URL.";
      case "server_not_allowed":
        return "That server is not allowed on this installation.";
      case "invalid_token":
        return "The access token is not valid (1-256 characters).";
      case "bad_request":
        return "The request was invalid. Check the fields and try again.";
      case "csrf":
        return "Please try again. Your session may have expired.";
      case "internal_error":
        return "Something went wrong on the server. Try again.";
      default:
        return "Could not save: " + (code || "unknown error");
    }
  }

  function removeNotification() {
    notifySay("");
    fetch("/api/me/notifications", {
      method: "DELETE",
      headers: { "X-Aja": "1" },
    })
      .then((res) => {
        return res.json().then((out) => {
          return { status: res.status, out };
        });
      })
      .then((r) => {
        if (r.status === 200) {
          setNotifyButtons(false);
          renderNotifyCard(r.out);
        } else if (r.status === 403 && r.out.error === "reauth_required") {
          setNotifyButtons(false);
          const reauth = document.getElementById("notify-error");
          while (reauth.firstChild) {
            reauth.removeChild(reauth.firstChild);
          }
          reauth.appendChild(reauthLink());
          reauth.hidden = false;
        } else {
          setNotifyButtons(false);
          notifySay("Could not remove: " + (r.out.error || "unknown error"));
        }
      })
      .catch((e) => {
        setNotifyButtons(false);
        notifySay("Could not remove: " + e);
      });
  }

  function sendTestNotification() {
    notifySay("");
    fetch("/api/me/notifications/test", {
      method: "POST",
      headers: { "X-Aja": "1" },
    })
      .then((res) => {
        return res.json().then((out) => {
          return { status: res.status, out };
        });
      })
      .then((r) => {
        // Every outcome gives the buttons back: a failed test must not leave
        // Send test, Edit and Remove disabled.
        setNotifyButtons(false);
        if (r.status === 200) {
          notifySay("Sent \u2014 check your phone");
        } else if (r.out.error === "no_channel") {
          notifySay("No channel is set. Add a ntfy topic first.");
        } else if (r.out.error === "too_many_requests") {
          notifySay("You sent too many tests. Wait a few seconds, then try again.");
        } else if (r.out.error === "ntfy_failed" && !r.out.status) {
          // No HTTP status: the name did not resolve or the connection
          // failed, so the server never answered.
          notifySay("Could not reach the ntfy server. Check the server address.");
        } else if (r.out.error === "ntfy_failed") {
          notifySay(
            "The ntfy server refused the test message (status " +
              r.out.status +
              "). Check the server and the topic.",
          );
        } else if (r.status === 403 && r.out.error === "reauth_required") {
          const reauth = document.getElementById("notify-error");
          while (reauth.firstChild) {
            reauth.removeChild(reauth.firstChild);
          }
          reauth.appendChild(reauthLink());
          reauth.hidden = false;
        } else {
          notifySay("Could not send the test: " + (r.out.error || "unknown error"));
        }
      })
      .catch((e) => {
        setNotifyButtons(false);
        notifySay("Could not send the test: " + e);
      });
  }

  function loadNotifications() {
    fetch("/api/me/notifications")
      .then((res) => {
        if (res.status === 401) {
          window.location.href = "/signin?next=/settings";
          return null;
        }
        return res.json();
      })
      .then((resp) => {
        if (resp) {
          renderNotifyCard(resp);
        }
      })
      .catch((e) => {
        const view = document.getElementById("notify-view");
        if (view) {
          view.textContent = "";
          const p = document.createElement("p");
          p.className = "muted small";
          p.textContent = "Could not load notifications: " + e;
          view.appendChild(p);
        }
      });
  }

  document.addEventListener("DOMContentLoaded", () => {
    init();
    load();
    loadNotifications();
  });
})();
