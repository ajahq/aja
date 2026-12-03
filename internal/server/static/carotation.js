(function () {
  "use strict";
  // Site settings: SSH CA rotation (renders into #site-ca-slot). It shows the
  // phase, both fingerprints and the times that GET /api/ca gives. An owner
  // stages, switches or cancels a rotation, each with a passkey over a
  // document the server serves (the document has a one-shot nonce). An admin
  // sees the state and has no buttons.

  const slot = aja.el("site-ca-slot");
  if (!slot) {
    return;
  }
  const h = aja.h;
  const DOC_URL = "/api/ca/decision-document";

  const WORDS = {
    not_an_owner: "Only an owner can change the SSH CA.",
    not_steady: "A rotation is already under way.",
    not_staged: "No rotation is staged.",
    no_next_key:
      "ca_next_key_file is not set in the server config. Make the next key file, set it, restart the server and stage again.",
    too_early: "The rotation has not been staged long enough yet.",
    passkey: "The passkey was not accepted. Try again.",
    csrf: "The request was refused. Reload the page and try again.",
    internal: "aja could not save the change. Nothing changed.",
  };
  const PHASE_WORDS = {
    steady: "One key signs",
    staged: "Staged: the next key is listed, the current key still signs",
    switched: "Switched: the new key signs, the old key is retiring",
  };

  let state = null;
  let notice = null; // { text, error }
  let confirming = ""; // the step waiting for a second click
  let busy = false;

  const say = (text, isError) => {
    notice = text ? { text, error: !!isError } : null;
    render();
  };

  const wordsFor = (out) => {
    if (out && out.out && out.out.message) {
      return out.out.message;
    }
    return WORDS[out && out.error] || friendlyErrorText((out && out.error) || "unknown");
  };

  const load = () =>
    aja
      .api("/api/ca")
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

  // sign fetches the document of a step, signs its hash with the passkey and
  // posts the assertion to the step's path.
  const sign = (action) =>
    fetch(DOC_URL + "?action=" + action, {
      credentials: "same-origin",
      headers: { "X-Aja": "1" },
    })
      .then((res) => {
        if (res.status === 401) {
          window.location.href = "/signin?next=" + signinNext();
          return null;
        }
        if (!res.ok) {
          return res.json().then(
            (body) => {
              throw Object.assign(new Error((body && body.message) || "http " + res.status), {
                words: (body && body.message) || WORDS[body && body.error],
              });
            },
            () => {
              throw new Error("http " + res.status);
            },
          );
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
      .then((cred) => (cred === null ? null : postDecision("/api/ca/" + action, cred, null)));

  const run = (action, done) => {
    if (busy) {
      return;
    }
    busy = true;
    confirming = "";
    notice = null;
    render();
    sign(action)
      .then((out) => {
        busy = false;
        if (out && out.ok) {
          say(done, false);
          return load();
        }
        say(out ? wordsFor(out) : "", true);
        return null;
      })
      .catch((err) => {
        busy = false;
        say(
          err && err.name === "NotAllowedError"
            ? friendlyErrorText(err)
            : (err && err.words) || (err && err.message) || "Something went wrong. Try again.",
          true,
        );
      });
  };

  // stepButton is a button that asks once more before it runs.
  const stepButton = (action, label, ask, done, primary, disabled) =>
    h(
      "button",
      {
        type: "button",
        className: primary ? "primary" : null,
        id: "ca-" + action,
        disabled: busy || disabled,
        onclick: () => {
          if (confirming !== action) {
            confirming = action;
            render();
            return;
          }
          run(action, done);
        },
      },
      confirming === action ? ask : label,
    );

  const row = (key, value, id, mono) =>
    h(
      "li",
      {},
      h("span", { className: "k" }, key),
      h("span", { className: mono ? "v mono" : "v", id }, value),
    );

  const render = () => {
    slot.textContent = "";
    if (!state || state.denied) {
      return;
    }
    const rows = [row("Phase", PHASE_WORDS[state.phase] || state.phase, "ca-phase", false)];
    rows.push(row("Signing key", state.current, "ca-current", true));
    if (state.phase === "staged") {
      rows.push(row("Next key", state.next, "ca-next", true));
      rows.push(row("Staged", fmtWhen(state.staged_at), "ca-staged-at", false));
      rows.push(row("Can switch after", fmtWhen(state.switch_after), "ca-switch-after", false));
    }
    if (state.phase === "switched") {
      rows.push(row("Retiring key", state.retiring, "ca-retiring", true));
      rows.push(row("Switched", fmtWhen(state.switched_at), "ca-switched-at", false));
      rows.push(row("Old key leaves /ca.pub", fmtWhen(state.retire_at), "ca-retire-at", false));
    }

    const buttons = [];
    if (state.can_change) {
      if (state.phase === "steady") {
        buttons.push(
          stepButton(
            "stage",
            "Stage a rotation",
            "Confirm with passkey",
            "Rotation staged. /ca.pub lists both keys.",
            true,
            state.source === "configured" && !state.next_key_configured,
          ),
        );
      } else if (state.phase === "staged") {
        const early = state.now < state.switch_after;
        buttons.push(
          stepButton(
            "switch",
            "Switch to the new key",
            "Confirm with passkey",
            "Switched. The new key signs.",
            true,
            early,
          ),
        );
        buttons.push(
          stepButton(
            "cancel",
            "Cancel staging",
            "Confirm with passkey",
            "Staging cancelled.",
            false,
            false,
          ),
        );
      }
    }

    let hint = "";
    if (state.phase === "steady") {
      hint =
        state.source === "generated"
          ? "Staging makes a new key. /ca.pub then lists both keys, so every host can trust both before the switch."
          : state.next_key_configured
            ? "Staging uses the key file in ca_next_key_file. /ca.pub then lists both keys."
            : "To rotate, make the next key file, set ca_next_key_file in the server config and restart the server.";
    } else if (state.phase === "staged") {
      hint =
        "Make every host trust both keys: fetch /ca.pub into TrustedUserCAKeys and compare the fingerprints here. Switch only after that.";
    } else if (state.config_swap_needed) {
      hint =
        "Set ca_key_file to the new key file, remove ca_next_key_file and restart the server. The rotation completes after that, when the old key's certificates have expired.";
    } else {
      hint = "The rotation completes when every certificate of the old key has expired.";
    }

    slot.appendChild(
      h(
        "section",
        { className: "card", id: "site-ca" },
        h("h2", {}, "SSH CA rotation"),
        h("p", { className: "muted small section-hint" }, hint),
        notice
          ? h(
              "p",
              {
                className: notice.error ? "result error" : "result",
                id: "ca-notice",
                role: "status",
              },
              notice.text,
            )
          : null,
        h("ul", { className: "scope-list" }, ...rows),
        buttons.length ? h("div", { className: "btnrow" }, ...buttons) : null,
        state.can_change
          ? null
          : h("p", { className: "muted small" }, "Only an owner can change the SSH CA."),
      ),
    );
  };

  load();
})();
