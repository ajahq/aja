(function () {
  "use strict";
  // The Slack app. Two cards share this file.
  //  - Site settings (#site-slack-slot): the one Slack card. An admin adds Slack channels and
  //    chooses which kinds of notification each one gets. An owner also sees
  //    the people who linked a Slack account and may remove a link.
  //  - Your settings (#slack-me-slot): a person links their Slack account
  //    with a one-time code and chooses whether Slack replaces ntfy.
  // Slack never approves anything. Every message has an "Open in aja" link,
  // and an approval is always a passkey on aja's page.

  const h = aja.h;
  // shown ends a chain whose error the call already put on the page.
  const shown = () => {
    /* siteCall and meCall show the error */
  };
  const siteSlot = aja.el("site-slack-slot");
  const meSlot = aja.el("slack-me-slot");

  const ERRORS = {
    slack_off: "The Slack app is not set up on this server.",
    not_an_admin: "Only an admin or an owner may change these settings.",
    not_an_owner: "Only an owner may do this.",
    passkey: "The passkey was not accepted. Try again.",
    document_expired: "The confirmation ran out of time or was already used. Try again.",
    link_blocked: "An owner removed your Slack link. You may link again after 24 hours.",
    reauth_required: "For your safety, sign in again to do this.",
    invalid_name: "Give the channel a name of 1 to 64 characters.",
    invalid_channel:
      "The Slack channel ID looks like C0123456789 (or G0123456789 for a private channel).",
    invalid_groups: "Choose from the kinds of notification in the list.",
    name_taken: "Another channel has this name.",
    too_many_channels: "There are too many channels. Remove one to add another.",
    not_found: "This channel no longer exists. The list is updated.",
    invalid_slack_user: "The member ID looks like U0123456789.",
    slack_user_in_use: "Another person already linked this Slack account.",
    slack_user_not_found: "Slack does not know this member ID.",
    slack_failed: "aja could not send the message to Slack. Check the bot token and the scopes.",
    too_many_requests: "Too many codes were asked for. Wait an hour, then try again.",
    no_pending_code: "There is no code to check. Ask for a new code.",
    code_expired: "The code ran out of time. Ask for a new code.",
    wrong_code: "The code is not right. Check the Slack message and try again.",
    too_many_tries: "Too many wrong codes. Ask for a new code.",
    not_linked: "No Slack account is linked.",
    csrf: "The request was refused. Reload the page and try again.",
  };
  const CODE_WORDS = {
    channel_not_found:
      "Slack does not know this channel, or the app is not in it. Invite the app to the channel.",
    not_in_channel: "The app is not in this channel. Invite it with /invite.",
    is_archived: "The channel is archived.",
    invalid_auth: "Slack refused the bot token.",
    token_revoked: "Slack refused the bot token.",
    account_inactive: "Slack refused the bot token.",
    missing_scope: "The app lacks a scope. Add chat:write and im:write.",
    ratelimited: "Slack asked aja to slow down. aja tries again.",
    no_token: "aja cannot read the bot token file.",
    dns: "The host name was not found.",
    timeout: "Slack did not answer in time.",
    connect: "Could not connect to Slack.",
    tls: "The certificate was not accepted.",
  };
  const errText = (err) =>
    err && err.name === "NotAllowedError"
      ? friendlyErrorText("NotAllowedError")
      : (err && ERRORS[err.code]) || (err && err.message) || "Something went wrong. Try again.";
  const codeText = (code) =>
    CODE_WORDS[code] || (code ? "Slack answered: " + code : "The request failed.");

  const DOCS = h(
    "a",
    { href: "/docs/notifications-and-webhooks#slack-app" },
    "Set up the Slack app",
  );

  // ---- Site settings ----------------------------------------------------
  const site = { state: null, notice: null, editor: null, busy: false };

  const siteSay = (text, bad) => {
    site.notice = text ? { text, bad: !!bad } : null;
    renderSite();
  };

  // The document names the action, the channel and what changes, as the one of a
  // webhook does. site.js (loaded first on the Site page) signs it.
  const signed = (query) =>
    window.ajaSignedAt("/api/site/slack/decision-document?" + query.toString());

  // siteCall makes a call. With a query, it first signs the document of that
  // change with the passkey and sends the assertion in the body.
  const siteCall = (path, method, json, query) => {
    if (site.busy) {
      return Promise.resolve(null);
    }
    site.busy = true;
    renderSite();
    const sent = query
      ? signed(query).then((assertion) =>
          aja.api(path, { method, json: Object.assign({}, json, { assertion }) }),
        )
      : aja.api(path, { method, json });
    return sent.then(
      (out) => {
        site.busy = false;
        return out;
      },
      (err) => {
        site.busy = false;
        if (site.editor) {
          site.editor.error = errText(err);
        } else {
          site.notice = { text: errText(err), bad: true };
        }
        renderSite();
        throw err;
      },
    );
  };

  const loadSite = () =>
    aja
      .api("/api/site/slack")
      .then((body) => {
        site.state = body;
        renderSite();
      })
      .catch((err) => {
        if (err.status === 403) {
          site.state = { denied: true };
          renderSite();
          return;
        }
        aja.toastError(err);
      });

  const groupLabel = (id) => {
    const g = site.state.groups.find((x) => x.id === id);
    return g ? g.label : id;
  };

  const renderEditor = () => {
    const ed = site.editor;
    const st = site.state;
    const ch = ed.channel;
    const d =
      ed.draft ||
      (ed.draft = {
        name: ch ? ch.name : "",
        channel: ch ? ch.channel : "",
        enabled: ch ? ch.enabled : true,
        groups: ch ? ch.groups.slice() : ["requests"],
      });
    const name = h("input", {
      type: "text",
      id: "sl-name",
      maxlength: "64",
      autocomplete: "off",
      value: d.name,
      oninput: () => {
        d.name = name.value;
      },
    });
    const chan = h("input", {
      type: "text",
      id: "sl-channel",
      maxlength: "21",
      autocomplete: "off",
      value: d.channel,
      placeholder: "C0123456789",
      oninput: () => {
        d.channel = chan.value;
      },
    });
    const boxes = st.groups.map((g) => {
      const box = h("input", {
        type: "checkbox",
        id: "sl-g-" + g.id,
        checked: d.groups.includes(g.id),
        onchange: () => {
          d.groups = d.groups.filter((x) => x !== g.id);
          if (box.checked) {
            d.groups.push(g.id);
          }
        },
      });
      return h(
        "div",
        { className: "form-row" },
        h("label", {}, box, " " + g.label),
        h("p", { className: "muted small" }, g.hint),
      );
    });
    const enabled = h("input", {
      type: "checkbox",
      id: "sl-enabled",
      checked: d.enabled,
      onchange: () => {
        d.enabled = enabled.checked;
      },
    });
    return h(
      "form",
      {
        id: "slack-editor",
        className: "card-inner",
        onsubmit: (e) => {
          e.preventDefault();
          const body = {
            name: d.name.trim(),
            channel: d.channel.trim(),
            groups: d.groups,
            enabled: d.enabled,
          };
          const path = ch
            ? "/api/site/slack/channels/" + encodeURIComponent(ch.id)
            : "/api/site/slack/channels";
          const query = new URLSearchParams({
            action: ch ? "change" : "add",
            name: body.name,
            channel: body.channel,
            groups: body.groups.join(","),
            enabled: String(body.enabled),
          });
          if (ch) {
            query.set("id", ch.id);
          }
          siteCall(path, "POST", body, query)
            .then((out) => {
              if (out) {
                site.editor = null;
                siteSay((ch ? "Saved " : "Added ") + out.channel.name + ".");
                loadSite();
              }
            })
            .catch(shown);
        },
      },
      h("h3", {}, ch ? "Change " + ch.name : "Add a Slack channel"),
      h(
        "div",
        { className: "form-row" },
        h("label", { className: "muted small", for: "sl-name" }, "Name"),
        name,
      ),
      h(
        "div",
        { className: "form-row" },
        h("label", { className: "muted small", for: "sl-channel" }, "Slack channel ID"),
        chan,
        h(
          "p",
          { className: "muted small" },
          "In Slack, open the channel details and copy the ID at the bottom. Then invite the app to the channel.",
        ),
      ),
      h("p", { className: "muted small" }, "What goes to this channel:"),
      ...boxes,
      h("div", { className: "form-row" }, h("label", {}, enabled, " Send messages")),
      ed.error ? h("p", { className: "result error", role: "alert" }, ed.error) : null,
      h(
        "div",
        { className: "btnrow" },
        h("button", { type: "submit", className: "primary", disabled: site.busy }, "Save"),
        h(
          "button",
          {
            type: "button",
            disabled: site.busy,
            onclick: () => {
              site.editor = null;
              renderSite();
            },
          },
          "Cancel",
        ),
      ),
    );
  };

  const channelRow = (c) =>
    h(
      "tr",
      { "data-slack-channel": c.id },
      h("td", { "data-label": "Name" }, c.name),
      h("td", { "data-label": "Slack channel", className: "mono" }, c.channel),
      h(
        "td",
        { "data-label": "Sends", className: "muted" },
        c.groups.length ? c.groups.map(groupLabel).join(", ") : "Nothing",
      ),
      h(
        "td",
        { "data-label": "Status" },
        c.enabled
          ? c.status === "failing"
            ? h("span", { className: "chip bad" }, codeText(c.last_code))
            : c.status === "ok"
              ? h("span", { className: "chip ok" }, "Working")
              : h("span", { className: "muted small" }, "Not tested")
          : h("span", { className: "muted small" }, "Off"),
      ),
      h(
        "td",
        { "data-label": "" },
        h(
          "div",
          { className: "btnrow" },
          h(
            "button",
            {
              type: "button",
              disabled: site.busy || !site.state.enabled,
              onclick: () => {
                siteCall(
                  "/api/site/slack/channels/" + encodeURIComponent(c.id) + "/test",
                  "POST",
                  {},
                  new URLSearchParams({ action: "test", id: c.id }),
                )
                  .then((out) => {
                    if (out) {
                      siteSay(
                        out.ok
                          ? "The test message was sent to " + c.name + "."
                          : "The test failed. " + codeText(out.code),
                        !out.ok,
                      );
                      loadSite();
                    }
                  })
                  .catch(shown);
              },
            },
            "Test",
          ),
          h(
            "button",
            {
              type: "button",
              disabled: site.busy,
              onclick: () => {
                site.notice = null;
                site.editor = { channel: c };
                renderSite();
              },
            },
            "Change",
          ),
          h(
            "button",
            {
              type: "button",
              className: "danger",
              disabled: site.busy,
              onclick: () => {
                if (!window.confirm("Remove " + c.name + "? aja stops sending to it.")) {
                  return;
                }
                siteCall(
                  "/api/site/slack/channels/" + encodeURIComponent(c.id),
                  "DELETE",
                  {},
                  new URLSearchParams({ action: "remove", id: c.id }),
                )
                  .then((out) => {
                    if (out) {
                      siteSay("Removed " + c.name + ".");
                      loadSite();
                    }
                  })
                  .catch(shown);
              },
            },
            "Remove",
          ),
        ),
      ),
    );

  const linkRow = (l) =>
    h(
      "tr",
      { "data-slack-link": l.person },
      h("td", { "data-label": "Person" }, l.person),
      h("td", { "data-label": "Slack member", className: "mono" }, l.user_id),
      h(
        "td",
        { "data-label": "Slack replaces ntfy", className: "muted" },
        l.mode === "slack_only" ? "Yes" : "No",
      ),
      h(
        "td",
        { "data-label": "" },
        h(
          "button",
          {
            type: "button",
            className: "danger",
            disabled: site.busy,
            onclick: () => {
              if (
                !window.confirm(
                  "Remove the Slack link of " + l.person + "? They get no more direct messages.",
                )
              ) {
                return;
              }
              siteCall("/api/site/slack/links/" + encodeURIComponent(l.person), "DELETE")
                .then((out) => {
                  if (out) {
                    siteSay("Removed the Slack link of " + l.person + ".");
                    loadSite();
                  }
                })
                .catch(shown);
            },
          },
          "Remove link",
        ),
      ),
    );

  function renderSite() {
    if (!siteSlot) {
      return;
    }
    siteSlot.textContent = "";
    const st = site.state;
    const title = h("h2", {}, "Slack");
    if (!st) {
      siteSlot.appendChild(
        h(
          "section",
          { className: "card" },
          title,
          h("p", { className: "muted small" }, "Loading…"),
        ),
      );
      return;
    }
    if (st.denied) {
      siteSlot.appendChild(
        h(
          "section",
          { className: "card", id: "site-slack" },
          title,
          h(
            "p",
            { className: "muted small" },
            "Only an admin or an owner may see and change these settings.",
          ),
        ),
      );
      return;
    }
    const full = st.channels.length >= st.max;
    const card = h(
      "section",
      { className: "card", id: "site-slack" },
      title,
      h(
        "p",
        { className: "muted small section-hint" },
        "The Slack app is the recommended way. aja posts to Slack channels with it. Each request is one message that aja changes as the request moves. Slack never approves anything: the message has a link to aja, and the approval is a passkey on aja's page. A channel is outside aja's access model: everyone in the channel sees every request sent to it, whatever their teams in aja. Choose the members of the channel as you would choose approvers. Each change needs your passkey.",
      ),
      st.enabled
        ? null
        : h(
            "p",
            { className: "result", id: "slack-off" },
            "The Slack app is off. An administrator sets slack.bot_token_file in config.json to turn it on. ",
            DOCS,
            ".",
          ),
      site.notice
        ? h(
            "p",
            {
              className: site.notice.bad ? "result error" : "result",
              id: "slack-notice",
              role: "status",
            },
            site.notice.text,
          )
        : null,
      st.channels.length === 0
        ? h("p", { className: "empty", id: "slack-empty" }, "No Slack channels yet.")
        : h(
            "div",
            { className: "data-table-wrap" },
            h(
              "table",
              { className: "data-table", id: "slack-channel-table" },
              h(
                "thead",
                {},
                h(
                  "tr",
                  {},
                  h("th", {}, "Name"),
                  h("th", {}, "Slack channel"),
                  h("th", {}, "Sends"),
                  h("th", {}, "Status"),
                  h("th", {}, h("span", { className: "visually-hidden" }, "Actions")),
                ),
              ),
              h("tbody", {}, ...st.channels.map(channelRow)),
            ),
          ),
      site.editor
        ? null
        : h(
            "div",
            { className: "btnrow" },
            h(
              "button",
              {
                type: "button",
                className: "primary",
                id: "slack-add",
                disabled: site.busy || full || !st.enabled,
                onclick: () => {
                  site.notice = null;
                  site.editor = {};
                  renderSite();
                  aja.el("sl-name").focus();
                },
              },
              "Add a Slack channel",
            ),
          ),
      site.editor ? renderEditor() : null,
      st.is_owner
        ? h(
            "div",
            { id: "slack-links" },
            h("h3", {}, "People who linked Slack"),
            st.links.length === 0
              ? h("p", { className: "muted small" }, "Nobody linked a Slack account.")
              : h(
                  "div",
                  { className: "data-table-wrap" },
                  h(
                    "table",
                    { className: "data-table" },
                    h(
                      "thead",
                      {},
                      h(
                        "tr",
                        {},
                        h("th", {}, "Person"),
                        h("th", {}, "Slack member"),
                        h("th", {}, "Slack replaces ntfy"),
                        h("th", {}, h("span", { className: "visually-hidden" }, "Actions")),
                      ),
                    ),
                    h("tbody", {}, ...st.links.map(linkRow)),
                  ),
                ),
          )
        : null,
      window.ajaSlackWebhooksBox || null,
    );
    siteSlot.appendChild(card);
  }

  // ---- Your settings ----------------------------------------------------
  const me = { state: null, notice: null, busy: false };

  const meSay = (text, bad) => {
    me.notice = text ? { text, bad: !!bad } : null;
    renderMe();
  };

  const meCall = (path, method, json) => {
    me.busy = true;
    renderMe();
    return aja.api(path, { method, json }).then(
      (out) => {
        me.busy = false;
        if (out) {
          me.state = out;
        }
        return out;
      },
      (err) => {
        me.busy = false;
        me.notice = { text: errText(err), bad: true };
        renderMe();
        throw err;
      },
    );
  };

  function renderMe() {
    if (!meSlot) {
      return;
    }
    meSlot.textContent = "";
    const st = me.state;
    const title = h("h3", {}, "Slack");
    if (!st) {
      return;
    }
    if (!st.enabled) {
      meSlot.appendChild(
        h(
          "section",
          { id: "slack-me" },
          title,
          h(
            "p",
            { className: "muted small" },
            "The Slack app is not set up on this server. An administrator sets slack.bot_token_file in config.json to turn it on. ",
            DOCS,
            ".",
          ),
        ),
      );
      return;
    }
    const kids = [
      title,
      h(
        "p",
        { className: "muted small" },
        "Link your Slack account and aja sends you direct messages for what you would get on ntfy. Slack never approves anything: the message links to aja, and you approve with your passkey there.",
      ),
      me.notice
        ? h(
            "p",
            {
              className: me.notice.bad ? "result error" : "result",
              id: "slack-me-notice",
              role: "status",
            },
            me.notice.text,
          )
        : null,
    ];
    if (st.linked) {
      const mode = h(
        "select",
        {
          id: "slack-mode",
          disabled: me.busy,
          onchange: () => {
            meCall("/api/me/slack/mode", "POST", { mode: mode.value })
              .then(() => meSay("Saved."))
              .catch(shown);
          },
        },
        h("option", { value: "both", selected: st.mode !== "slack_only" }, "Slack and ntfy"),
        h(
          "option",
          { value: "slack_only", selected: st.mode === "slack_only" },
          "Slack instead of ntfy",
        ),
      );
      kids.push(
        h("p", {}, "Linked to Slack member ", h("span", { className: "mono" }, st.user_id), "."),
        h(
          "div",
          { className: "form-row" },
          h("label", { className: "muted small", for: "slack-mode" }, "Send to"),
          mode,
        ),
        h(
          "div",
          { className: "btnrow" },
          h(
            "button",
            {
              type: "button",
              id: "slack-unlink",
              disabled: me.busy,
              onclick: () => {
                meCall("/api/me/slack", "DELETE")
                  .then(() => meSay("Unlinked."))
                  .catch(shown);
              },
            },
            "Unlink Slack",
          ),
        ),
      );
    } else {
      const uid = h("input", {
        type: "text",
        id: "slack-user",
        maxlength: "21",
        autocomplete: "off",
        placeholder: "U0123456789",
      });
      const code = h("input", {
        type: "text",
        id: "slack-code",
        maxlength: "6",
        inputmode: "numeric",
        autocomplete: "off",
        placeholder: "123456",
      });
      kids.push(
        h(
          "div",
          { className: "form-row" },
          h("label", { className: "muted small", for: "slack-user" }, "Your Slack member ID"),
          uid,
          h(
            "p",
            { className: "muted small" },
            "In Slack, open your profile, choose More, then Copy member ID.",
          ),
        ),
        h(
          "div",
          { className: "btnrow" },
          h(
            "button",
            {
              type: "button",
              className: "primary",
              id: "slack-send-code",
              disabled: me.busy,
              onclick: () => {
                meCall("/api/me/slack/link", "POST", { slack_user_id: uid.value })
                  .then(() =>
                    meSay(
                      "aja sent a code to that Slack account. Enter it below within 10 minutes.",
                    ),
                  )
                  .catch(shown);
              },
            },
            "Send me a code",
          ),
        ),
        st.pending
          ? h(
              "div",
              { className: "form-row" },
              h("label", { className: "muted small", for: "slack-code" }, "The code from Slack"),
              code,
              h(
                "div",
                { className: "btnrow" },
                h(
                  "button",
                  {
                    type: "button",
                    id: "slack-confirm",
                    disabled: me.busy,
                    onclick: () => {
                      meCall("/api/me/slack/confirm", "POST", { code: code.value })
                        .then(() => meSay("Linked."))
                        .catch(shown);
                    },
                  },
                  "Link Slack",
                ),
              ),
            )
          : null,
      );
    }
    meSlot.appendChild(h("section", { id: "slack-me" }, ...kids));
  }

  const loadMe = () =>
    aja
      .api("/api/me/slack")
      .then((out) => {
        me.state = out;
        renderMe();
      })
      .catch(aja.toastError);

  if (siteSlot) {
    renderSite();
    loadSite();
  }
  if (meSlot) {
    loadMe();
  }
})();
