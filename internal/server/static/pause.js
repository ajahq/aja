(() => {
  // The emergency pause: one button that stops aja accepting anything new,
  // and the banner every signed-in page shows while it is on.
  //
  // The button goes into #pause-slot (the Agents page). The banner goes into
  // #pause-banner, the first child of <main>, on every signed-in page. The
  // state is read from GET /api/pause and read again every POLL_MS, so a pause
  // made by somebody else shows up without a reload. While paused, the
  // approve buttons of a request, a team-lead permission and a join request
  // are disabled and say why: the server refuses them too.

  const POLL_MS = 10000;
  const REASON_MAX = 200;
  const DOC_URL = "/api/pause/decision-document";

  const h = aja.h;
  let state = { paused: false, can_resume: false };
  let confirming = false;
  let busy = false;
  let errorText = "";
  let unsaved = false;

  const slot = () => aja.el("pause-slot");
  const banner = () => aja.el("pause-banner");

  // reasonLine is "Paused since 14:02 by sam: reason. "
  const reasonLine = (s) =>
    "Paused since " + fmtClock(s.since) + " by " + s.by + ": " + s.reason + ". ";

  // renderBanner fills the banner of every page.
  const renderBanner = () => {
    const el = banner();
    if (!el) {
      return;
    }
    el.textContent = "";
    if (!state.paused) {
      return;
    }
    el.appendChild(
      h(
        "div",
        { className: "banner" },
        h(
          "div",
          { className: "banner-pause", role: "status" },
          reasonLine(state) + "No new requests are accepted.",
        ),
      ),
    );
  };

  // sign fetches the exact document bytes, hashes them and signs the hash
  // with a passkey (the document-then-sign pattern), then posts the
  // assertion to path with the extra body fields.
  const sign = (docQuery, path, extra) =>
    fetch(DOC_URL + "?" + docQuery, { credentials: "same-origin" })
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
      .then((digest) => {
        if (digest === null) {
          return null;
        }
        return getPasskey(
          meta("rp_id"),
          new Uint8Array(digest),
          JSON.parse(meta("credential_ids") || "[]"),
        );
      })
      .then((cred) => (cred === null ? null : postDecision(path, cred, extra)));

  // finish reads the result of a signed action and refreshes the page state.
  const finish = (out) => {
    busy = false;
    if (out && out.ok) {
      confirming = false;
      errorText = "";
      // The pause holds, but the server could not write it down.
      unsaved = !!(out.out && out.out.persisted === false);
    } else if (out) {
      errorText = friendlyErrorText(out.error || "unknown");
    }
    return refresh();
  };

  const fail = (err) => {
    busy = false;
    errorText = friendlyErrorText(
      err && err.name === "NotAllowedError" ? err : String((err && err.message) || err),
    );
    render();
  };

  const doPause = (reason) => {
    busy = true;
    errorText = "";
    render();
    sign("action=pause&reason=" + encodeURIComponent(reason), "/api/pause", { reason })
      .then(finish)
      .catch(fail);
  };

  const doResume = () => {
    busy = true;
    errorText = "";
    render();
    sign("action=resume", "/api/pause/resume", null).then(finish).catch(fail);
  };

  // renderSlot fills the Agents page: the big button while aja accepts
  // requests, who paused it and the resume button while it does not.
  const renderSlot = () => {
    const el = slot();
    if (!el) {
      return;
    }
    // A person typing a reason is not interrupted by the poll.
    if (confirming && el.querySelector("#pause-reason") && !busy && !errorText) {
      return;
    }
    el.textContent = "";
    const panel = h("section", { className: "pause-panel", "aria-label": "Emergency pause" });
    if (state.paused) {
      panel.appendChild(h("h2", null, "aja is paused"));
      panel.appendChild(
        h(
          "p",
          { id: "pause-status" },
          reasonLine(state) +
            "No new requests are accepted. Access already given keeps working until it ends.",
        ),
      );
      if (unsaved) {
        panel.appendChild(
          h(
            "p",
            { className: "result", id: "pause-unsaved", role: "alert" },
            "Paused, but not saved to the state file: the audit log keeps the pause, and aja starts paused after a restart.",
          ),
        );
      }
      if (state.can_resume) {
        panel.appendChild(
          h(
            "div",
            { className: "btnrow" },
            h(
              "button",
              {
                type: "button",
                className: "primary",
                id: "pause-resume",
                disabled: busy,
                onclick: doResume,
              },
              busy ? "Waiting for passkey…" : "Resume",
            ),
          ),
        );
      } else {
        panel.appendChild(
          h(
            "p",
            { className: "muted small", id: "pause-resume-note" },
            "Only an admin can resume.",
          ),
        );
      }
    } else if (state.can_pause === false) {
      panel.appendChild(
        h(
          "p",
          { className: "muted small", id: "pause-used-note" },
          "You have used your one pause. An owner or an admin can clear it on the People page.",
        ),
      );
    } else if (!confirming) {
      panel.appendChild(
        h(
          "button",
          {
            type: "button",
            className: "pause-big",
            id: "pause-open",
            onclick: () => {
              confirming = true;
              errorText = "";
              render();
              const r = aja.el("pause-reason");
              if (r) {
                r.focus();
              }
            },
          },
          "Pause all new requests",
        ),
      );
      panel.appendChild(
        h(
          "p",
          { className: "muted small" },
          "Stops agents asking for access, asking to join or creating helper agents, and stops anyone approving what is waiting. Access already given keeps working until it ends. Suspend an agent to cut its access.",
        ),
      );
    } else {
      const input = h("input", {
        type: "text",
        id: "pause-reason",
        maxlength: REASON_MAX,
        autocomplete: "off",
        "aria-describedby": "pause-reason-hint",
      });
      input.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter") {
          ev.preventDefault();
          go.click();
        }
      });
      const go = h(
        "button",
        {
          type: "button",
          className: "pause-big",
          id: "pause-confirm",
          disabled: busy,
          onclick: () => {
            const reason = input.value.trim();
            if (reason === "") {
              errorText = "Say why, in a few words, so everyone knows.";
              render();
              return;
            }
            doPause(reason);
          },
        },
        busy ? "Waiting for passkey…" : "Pause with passkey",
      );
      panel.appendChild(
        h("label", { for: "pause-reason", className: "muted small" }, "Why are you pausing aja?"),
      );
      panel.appendChild(input);
      panel.appendChild(
        h(
          "p",
          { className: "muted small", id: "pause-reason-hint" },
          "Everyone sees this. Up to " + REASON_MAX + " characters.",
        ),
      );
      panel.appendChild(
        h(
          "div",
          { className: "btnrow" },
          h(
            "button",
            {
              type: "button",
              id: "pause-cancel",
              disabled: busy,
              onclick: () => {
                confirming = false;
                errorText = "";
                render();
              },
            },
            "Cancel",
          ),
          go,
        ),
      );
    }
    const err = h("p", { className: "result", id: "pause-error", role: "alert" });
    window.ajaShow(err, errorText);
    panel.appendChild(err);
    el.appendChild(panel);
  };

  // approveButtons are the buttons the pause takes away: approve on a
  // request (/r/...) and on a team-lead permission (/charters/...), and the
  // approve button of each join request on the Agents page. The policy
  // change page has an approve button too; a pause does not touch it.
  const approveButtons = () => {
    const found = [];
    const path = window.location.pathname;
    if (path.startsWith("/r/") || path.startsWith("/charters/")) {
      const b = aja.el("approve");
      if (b) {
        found.push(b);
      }
    }
    const waiting = aja.el("waiting-list");
    if (waiting) {
      for (const b of waiting.querySelectorAll("button.primary")) {
        found.push(b);
      }
    }
    return found;
  };

  // guardApprove disables the approve buttons while paused and says why, and
  // gives back the ones it took, only those, when aja is resumed.
  const guardApprove = () => {
    const note =
      "Approving is paused. " + (state.paused ? reasonLine(state) : "") + "You can still deny.";
    for (const b of approveButtons()) {
      if (state.paused) {
        if (b.getAttribute("data-paused") !== "1") {
          b.setAttribute("data-paused", "1");
          b.setAttribute("data-was-disabled", b.disabled ? "1" : "0");
        }
        if (!b.disabled) {
          b.disabled = true;
        }
        if (b.title !== note) {
          b.title = note;
        }
        const row = b.parentNode;
        // The note stands next to the row of buttons, not in it: look there.
        if (row && row.parentNode && !row.parentNode.querySelector(".pause-approve-note")) {
          row.parentNode.insertBefore(
            h("p", { className: "muted small pause-approve-note", role: "status" }, note),
            row.nextSibling,
          );
        }
      } else if (b.getAttribute("data-paused") === "1") {
        b.removeAttribute("data-paused");
        b.removeAttribute("title");
        if (b.getAttribute("data-was-disabled") !== "1" && b.disabled) {
          b.disabled = false;
        }
        b.removeAttribute("data-was-disabled");
      }
    }
    if (!state.paused) {
      for (const n of document.querySelectorAll(".pause-approve-note")) {
        n.remove();
      }
    } else {
      for (const n of document.querySelectorAll(".pause-approve-note")) {
        if (n.textContent !== note) {
          n.textContent = note;
        }
      }
    }
  };

  function render() {
    renderBanner();
    renderSlot();
    guardApprove();
  }

  function refresh() {
    return aja
      .api("/api/pause")
      .then((s) => {
        state = s || state;
        render();
      })
      .catch(() => {
        // The poll tries again; a failure leaves what the page shows.
      });
  }

  if (!banner() && !slot()) {
    return;
  }
  refresh();
  setInterval(refresh, POLL_MS);
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) {
      refresh();
    }
  });
  // Other scripts build the approve buttons late and turn them on again: the
  // guard looks again whenever the page changes under it.
  const main = document.getElementById("main");
  if (main && typeof MutationObserver === "function") {
    new MutationObserver(() => {
      if (state.paused) {
        guardApprove();
      }
    }).observe(main, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ["disabled"],
    });
  }
})();
