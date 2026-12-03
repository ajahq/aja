(function () {
  "use strict";
  // Site settings: webhooks (renders into #site-notifications-slot) and the
  // simple Slack webhook (a box that slack.js puts into the Slack card).
  // An admin adds, changes, tests and removes the webhooks of the whole
  // site. Each change is confirmed with a passkey over a document the server
  // serves, which names the action and the webhook name. The URL of a webhook
  // is a secret: the page sends it once and never shows it again, only a
  // hint (scheme, host and the last 4 characters).

  const slot = aja.el("site-notifications-slot");
  if (!slot) {
    return;
  }
  const h = aja.h;
  const rpId = meta("rp_id");
  const allowIds = JSON.parse(meta("credential_ids") || "[]");

  const FORMAT_WORDS = { slack: "Slack", json: "Webhook (JSON)", loki: "Loki" };
  const CODE_WORDS = {
    blocked_address: "The address is inside the network and is not allowed",
    dns: "The host name was not found",
    timeout: "The destination did not answer in time",
    connect: "Could not connect to the destination",
    tls: "The certificate was not accepted",
    redirect: "The destination redirected the request (aja does not follow redirects)",
    internal: "aja could not build the message",
    url_not_https: "The URL must use https",
    invalid_url: "The URL is not valid",
    error: "The request failed",
  };
  const ERROR_WORDS = {
    document_expired: "The confirmation ran out of time or was already used. Try again.",
    not_an_admin: "Only an admin or an owner may change these settings.",
    passkey: "The passkey was not accepted. The webhook may have changed. Try again.",
    csrf: "The request was refused. Reload the page and try again.",
    not_found: "This webhook no longer exists. The list is updated.",
  };

  let state = null; // the last GET /api/site/webhooks answer
  let editor = null; // { mode: "add"|"edit", format, hook } while the form is open
  let notice = null; // { text, error } shown above the list
  let secretShown = null; // { name, secret } shown once after a json webhook is added
  let busy = false;
  let lastHook = null; // the webhook of the row action that runs
  let actSlack = false; // the last change was to a Slack webhook: its notice goes to the Slack card

  const codeWords = (code) => {
    if (CODE_WORDS[code]) {
      return CODE_WORDS[code];
    }
    const m = /^http_(\d+)$/.exec(code || "");
    if (m) {
      return "The destination refused the message (HTTP " + m[1] + ")";
    }
    return "The request failed";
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

  // sha256Hex is the hex SHA256 hash of a text. The document the passkey signs
  // binds the URL by this hash, never by the URL itself.
  const sha256Hex = (text) =>
    crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)).then((d) =>
      Array.from(new Uint8Array(d))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join(""),
    );

  // signedAt fetches the decision document at url, signs its SHA256 hash with
  // the passkey and resolves to the assertion, with the one-time nonce of the
  // document in it, as the server checks it. slack.js signs its documents the
  // same way (window.ajaSignedAt).
  const signedAt = (url) =>
    fetch(url, { credentials: "same-origin" })
      .then((res) => {
        if (res.status === 401) {
          window.location.href = "/signin?next=/site";
          throw new Error("signed out");
        }
        if (!res.ok) {
          return res.json().then(
            (body) => {
              const err = new Error((body && body.message) || "http " + res.status);
              err.code = body && body.error;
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
  window.ajaSignedAt = signedAt;

  // signed does that for the document of an action (query, or a promise of it).
  const signed = (query) =>
    Promise.resolve(query).then((q) => signedAt("/api/site/webhooks/decision-document?" + q));

  const say = (text, isError) => {
    notice = text ? { text, error: !!isError, slack: actSlack } : null;
    render();
  };

  const load = () =>
    aja
      .api("/api/site/webhooks")
      .then((body) => {
        state = body;
        render();
      })
      .catch((err) => {
        if (err.status === 403) {
          state = { denied: true };
          render();
          return;
        }
        aja.toastError(err);
      });

  // act runs one change: it asks for the passkey, sends the request and
  // reloads the list. build returns the request body without the assertion.
  const act = (query, request, inForm) => {
    if (busy) {
      return Promise.resolve();
    }
    busy = true;
    const target = inForm && editor ? editor : lastHook;
    actSlack = !!(target && target.format === "slack");
    render();
    return signed(query)
      .then((sd) => request(sd))
      .then(
        (out) => {
          busy = false;
          return out;
        },
        (err) => {
          busy = false;
          if (inForm && editor) {
            // The message stays in the form, next to what was typed.
            editor.error = errorText(err);
            render();
          } else {
            say(errorText(err), true);
          }
          if (err && err.code === "not_found") {
            load();
          }
          throw err;
        },
      );
  };

  const field = (labelText, id, input, hint) =>
    h(
      "div",
      { className: "form-row" },
      h("label", { className: "muted small", for: id }, labelText),
      input,
      hint ? h("p", { className: "muted small" }, hint) : null,
    );

  const renderEditor = () => {
    const hook = editor.hook;
    const editing = editor.mode === "edit";
    const isSlack = editor.format === "slack";
    // draft keeps what was typed, so a redraw of the page does not lose it.
    const d =
      editor.draft ||
      (editor.draft = editing
        ? { name: hook.name, url: "", events: hook.events.join(", "), enabled: hook.enabled }
        : { name: "", url: "", events: "", enabled: true });
    const name = h("input", {
      type: "text",
      id: "sh-name",
      maxlength: "64",
      autocomplete: "off",
      value: d.name,
      oninput: () => {
        d.name = name.value;
      },
    });
    const urlInput = h("input", {
      type: "password",
      id: "sh-url",
      maxlength: "2048",
      autocomplete: "off",
      spellcheck: "false",
      oninput: () => {
        d.url = urlInput.value;
      },
      placeholder: editing
        ? "Leave blank to keep the saved URL (" + hook.url_hint + ")"
        : isSlack
          ? "https://hooks.slack.com/services/..."
          : "https://",
    });
    const events = h("input", {
      type: "text",
      id: "sh-events",
      maxlength: "800",
      autocomplete: "off",
      placeholder: "All events",
      value: d.events,
      oninput: () => {
        d.events = events.value;
      },
    });
    const enabled = h("input", {
      type: "checkbox",
      id: "sh-enabled",
      onchange: () => {
        d.enabled = enabled.checked;
      },
    });
    enabled.checked = d.enabled;
    urlInput.value = d.url;
    const formatSel = h(
      "select",
      { id: "sh-format" },
      h("option", { value: "json" }, FORMAT_WORDS.json),
      h("option", { value: "loki" }, FORMAT_WORDS.loki),
      h("option", { value: "slack" }, FORMAT_WORDS.slack),
    );
    formatSel.value = editor.format;
    formatSel.addEventListener("change", () => {
      editor.format = formatSel.value;
      render();
    });
    const result = h("p", {
      className: "result error",
      id: "sh-error",
      hidden: !editor.error,
      role: "alert",
    });
    result.textContent = editor.error || "";
    const fail = (text) => {
      editor.error = text;
      render();
    };

    const save = h(
      "button",
      {
        type: "button",
        className: "primary",
        id: "sh-save",
        disabled: busy,
        onclick: () => {
          const body = {
            name: name.value.trim(),
            events: events.value
              .split(",")
              .map((e) => e.trim())
              .filter((e) => e),
            enabled: enabled.checked,
          };
          const url = urlInput.value.trim();
          if (!body.name) {
            fail("Enter a name.");
            return;
          }
          if (!editing && !url) {
            fail("Enter the URL.");
            return;
          }
          if (url) {
            body.url = url;
          }
          editor.error = "";
          // The document binds every field of the request. The URL is bound
          // by its hash, or by "keep" when the field is blank.
          let path = "/api/site/webhooks";
          let method = "POST";
          let head = "action=add&format=" + encodeURIComponent(editor.format);
          if (editing) {
            path += "/" + encodeURIComponent(hook.id);
            method = "PUT";
            head = "action=change&id=" + encodeURIComponent(hook.id);
          } else {
            body.format = editor.format;
          }
          const query = (url ? sha256Hex(url) : Promise.resolve("")).then(
            (sha) =>
              head +
              "&name=" +
              encodeURIComponent(body.name) +
              "&enabled=" +
              body.enabled +
              "&events=" +
              encodeURIComponent(body.events.join(",")) +
              (sha ? "&url_sha256=" + sha : ""),
          );
          const send = () =>
            act(
              query,
              (sd) => {
                body.assertion = sd;
                return aja.api(path, { method, json: body });
              },
              true,
            ).then(
              (out) => {
                const wasSlack = editor && editor.format === "slack";
                editor = null;
                secretShown =
                  out && out.signing_secret
                    ? { name: out.webhook.name, secret: out.signing_secret }
                    : null;
                notice = { text: editing ? "Saved." : "Added.", error: false, slack: wasSlack };
                load();
              },
              () => {},
            );
          if (!url || busy) {
            send();
            return;
          }
          // A new URL is checked before the passkey is asked for, so a URL
          // the server would refuse costs no tap. The server checks again
          // when it saves.
          busy = true;
          render();
          aja.api("/api/site/webhooks/check", { method: "POST", json: { url } }).then(
            () => {
              busy = false;
              send();
            },
            (err) => {
              busy = false;
              editor.error = errorText(err);
              render();
            },
          );
        },
      },
      "Save",
    );
    const cancel = h(
      "button",
      {
        type: "button",
        id: "sh-cancel",
        onclick: () => {
          editor = null;
          render();
        },
      },
      "Cancel",
    );

    const title = editing ? "Edit " + hook.name : isSlack ? "Add a Slack webhook" : "Add webhook";
    const urlLabel = isSlack ? "Slack incoming webhook URL" : "URL";
    const urlHint = isSlack
      ? "In Slack, add the Incoming Webhooks app and copy the webhook URL. aja keeps the URL secret and does not show it again."
      : "aja keeps the URL secret and does not show it again. It must use https.";
    return h(
      "form",
      {
        className: "form kv-form",
        id: "site-hook-form",
        onsubmit: (ev) => {
          ev.preventDefault();
        },
      },
      h("h3", {}, title),
      field("Name", "sh-name", name),
      editing || isSlack
        ? null
        : field(
            "Format",
            "sh-format",
            formatSel,
            "JSON is signed with a key. Loki gets log lines.",
          ),
      field(urlLabel, "sh-url", urlInput, urlHint),
      field(
        "Events (optional)",
        "sh-events",
        events,
        "Event names, separated by commas. Leave blank to send every event.",
      ),
      h(
        "div",
        { className: "form-row" },
        h("label", { className: "muted small" }, enabled, " Send messages"),
      ),
      h("div", { className: "btnrow" }, save, cancel),
      result,
    );
  };

  const statusChip = (hook) => {
    if (!hook.enabled) {
      return h("span", { className: "chip chip-cancelled" }, "Off");
    }
    if (hook.status === "failing") {
      return h("span", { className: "chip chip-failed" }, "Failing");
    }
    if (hook.status === "ok") {
      return h("span", { className: "chip chip-approved" }, "Delivering");
    }
    return h("span", { className: "chip chip-pending" }, "Not used yet");
  };

  const lastLine = (hook) => {
    if (hook.status === "failing") {
      return h(
        "span",
        { className: "muted small", title: hook.last_code },
        codeWords(hook.last_code) + " (" + fmtWhen(hook.last_fail_at) + ")",
      );
    }
    if (hook.last_ok_at) {
      return h("span", { className: "muted small" }, "Last sent " + fmtWhen(hook.last_ok_at));
    }
    return null;
  };

  const rowActions = (hook) => {
    const removeBtn = h("button", { type: "button", className: "ghost", disabled: busy }, "Remove");
    const yes = h("button", { type: "button", className: "danger" }, "Yes");
    const no = h("button", { type: "button" }, "No");
    const confirm = h("span", { className: "confirm-inline" }, h("span", {}, "Remove?"), no, yes);
    removeBtn.addEventListener("click", () => {
      removeBtn.hidden = true;
      confirm.classList.add("show");
      yes.focus();
    });
    no.addEventListener("click", () => {
      confirm.classList.remove("show");
      removeBtn.hidden = false;
      removeBtn.focus();
    });
    yes.addEventListener("click", () => {
      yes.disabled = true;
      no.disabled = true;
      lastHook = hook;
      act("action=remove&id=" + encodeURIComponent(hook.id), (sd) =>
        aja.api("/api/site/webhooks/" + encodeURIComponent(hook.id), {
          method: "DELETE",
          json: { assertion: sd },
        }),
      ).then(
        () => {
          say("Removed " + hook.name + ".", false);
          load();
        },
        () => {
          yes.disabled = false;
          no.disabled = false;
        },
      );
    });
    return h(
      "td",
      { "data-label": "", className: "pk-actions" },
      h(
        "button",
        {
          type: "button",
          disabled: busy,
          onclick: () => {
            editor = { mode: "edit", format: hook.format, hook };
            render();
            const f = aja.el("sh-name");
            if (f) {
              f.focus();
            }
          },
        },
        "Edit",
      ),
      " ",
      h(
        "button",
        {
          type: "button",
          disabled: busy,
          onclick: () => {
            lastHook = hook;
            act(
              "action=change&id=" + encodeURIComponent(hook.id) + "&enabled=" + !hook.enabled,
              (sd) =>
                aja.api("/api/site/webhooks/" + encodeURIComponent(hook.id), {
                  method: "PUT",
                  json: { enabled: !hook.enabled, assertion: sd },
                }),
            ).then(
              () => {
                say(hook.name + (hook.enabled ? " is off." : " is on."), false);
                load();
              },
              () => {},
            );
          },
        },
        hook.enabled ? "Turn off" : "Turn on",
      ),
      " ",
      h(
        "button",
        {
          type: "button",
          disabled: busy,
          onclick: () => {
            lastHook = hook;
            act("action=test&id=" + encodeURIComponent(hook.id), (sd) =>
              aja.api("/api/site/webhooks/" + encodeURIComponent(hook.id) + "/test", {
                method: "POST",
                json: { assertion: sd },
              }),
            ).then(
              (out) => {
                if (out && out.ok) {
                  say("Test message sent to " + hook.name + ".", false);
                } else {
                  say(
                    "Test to " + hook.name + " failed. " + codeWords(out && out.code) + ".",
                    true,
                  );
                }
                load();
              },
              () => {},
            );
          },
        },
        "Test",
      ),
      " ",
      removeBtn,
      confirm,
    );
  };

  const siteRow = (hook) =>
    h(
      "tr",
      { "data-hook-id": hook.id },
      h("td", { "data-label": "Name" }, hook.name),
      h(
        "td",
        { "data-label": "Type", className: "muted" },
        FORMAT_WORDS[hook.format] || hook.format,
      ),
      h("td", { "data-label": "Sends to", className: "muted mono" }, hook.url_hint),
      h("td", { "data-label": "Status" }, statusChip(hook), " ", lastLine(hook)),
      rowActions(hook),
    );

  const configRow = (hook) =>
    h(
      "tr",
      { "data-config-hook": hook.name },
      h("td", { "data-label": "Name" }, hook.name),
      h(
        "td",
        { "data-label": "Type", className: "muted" },
        FORMAT_WORDS[hook.format] || hook.format,
      ),
      h("td", { "data-label": "Sends to", className: "muted" }, "From the server config"),
      h("td", { "data-label": "Status" }, h("span", { className: "muted small" }, "Read-only")),
      h("td", { "data-label": "" }),
    );

  // The Slack webhook (the simple kind) is shown inside the Slack card, which
  // slack.js draws. This box holds that part. slack.js puts it into its card.
  const slackBox = h("div", { id: "site-slack-webhooks" });
  window.ajaSlackWebhooksBox = slackBox;

  const isSlackHook = (hook) => hook.format === "slack";

  const hookTable = (rows, id) =>
    h(
      "div",
      { className: "data-table-wrap" },
      h(
        "table",
        { className: "data-table", id },
        h(
          "thead",
          {},
          h(
            "tr",
            {},
            h("th", {}, "Name"),
            h("th", {}, "Type"),
            h("th", {}, "Sends to"),
            h("th", {}, "Status"),
            h("th", {}, h("span", { className: "visually-hidden" }, "Actions")),
          ),
        ),
        h("tbody", {}, ...rows),
      ),
    );

  const noticeLine = () =>
    notice
      ? h(
          "p",
          {
            className: notice.error ? "result error" : "result",
            id: "site-notice",
            role: "status",
          },
          notice.text,
        )
      : null;

  const addButton = (id, label, format, primary, full) =>
    h(
      "button",
      {
        type: "button",
        className: primary ? "primary" : "",
        id,
        disabled: busy || full,
        onclick: () => {
          secretShown = null;
          editor = { mode: "add", format };
          render();
          aja.el("sh-name").focus();
        },
      },
      label,
    );

  const fullLine = (full) =>
    full
      ? h(
          "p",
          { className: "muted small" },
          "There are " + state.max + " webhooks. Remove one to add another.",
        )
      : null;

  const renderSlackPart = () => {
    slackBox.textContent = "";
    if (!state || state.denied) {
      return;
    }
    const full = state.webhooks.length >= state.max;
    const rows = state.webhooks
      .filter(isSlackHook)
      .map(siteRow)
      .concat((state.config_webhooks || []).filter(isSlackHook).map(configRow));
    const mine = editor && editor.format === "slack";
    slackBox.appendChild(
      h(
        "div",
        { id: "site-slack-simple" },
        h("h3", {}, "Slack webhook (simple)"),
        h(
          "p",
          { className: "muted small" },
          "The Slack app above updates one message per request and can send direct messages. A Slack webhook posts every event as a new message to one channel and needs no Slack app.",
        ),
        notice && notice.slack ? noticeLine() : null,
        rows.length === 0
          ? h("p", { className: "empty", id: "site-slack-empty" }, "No Slack webhooks yet.")
          : hookTable(rows, "site-slack-hook-table"),
        editor
          ? null
          : h(
              "div",
              { className: "btnrow" },
              addButton("site-add-slack", "Add a Slack webhook (simple)", "slack", false, full),
            ),
        mine ? renderEditor() : null,
        fullLine(full),
      ),
    );
  };

  const render = () => {
    slot.textContent = "";
    renderSlackPart();
    if (!state) {
      slot.appendChild(
        h(
          "section",
          { className: "card" },
          h("h2", {}, "Webhooks"),
          h("p", { className: "muted small" }, "Loading…"),
        ),
      );
      return;
    }
    if (state.denied) {
      slot.appendChild(
        h(
          "section",
          { className: "card", id: "site-hooks" },
          h("h2", {}, "Webhooks"),
          h(
            "p",
            { className: "muted small" },
            "Only an admin or an owner may see and change these settings.",
          ),
        ),
      );
      return;
    }
    const full = state.webhooks.length >= state.max;
    const rows = state.webhooks
      .filter((x) => !isSlackHook(x))
      .map(siteRow)
      .concat((state.config_webhooks || []).filter((x) => !isSlackHook(x)).map(configRow));
    const section = h(
      "section",
      { className: "card", id: "site-hooks" },
      h("h2", {}, "Webhooks"),
      h(
        "p",
        { className: "muted small section-hint" },
        "aja sends every audit event to these destinations, signed with a key (JSON) or as log lines (Loki). For Slack, use the Slack card. A person's own notifications are in Your settings.",
      ),
      notice && !notice.slack ? noticeLine() : null,
      secretShown
        ? h(
            "p",
            { className: "result", id: "site-secret" },
            "Signing key for " + secretShown.name + ": ",
            h("span", { className: "mono" }, secretShown.secret),
            h(
              "span",
              { className: "muted small" },
              " Copy it now. aja does not show it again. The receiver uses it to check the X-Aja-Signature header.",
            ),
          )
        : null,
      rows.length === 0
        ? h("p", { className: "empty", id: "site-empty" }, "No webhooks yet.")
        : hookTable(rows, "site-hook-table"),
      editor
        ? null
        : h(
            "div",
            { className: "btnrow" },
            addButton("site-add-webhook", "Add webhook", "json", true, full),
          ),
      editor && editor.format !== "slack" ? renderEditor() : null,
      fullLine(full),
    );
    slot.appendChild(section);
  };

  render();
  load();
})();
