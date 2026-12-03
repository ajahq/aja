(function () {
  "use strict";
  // Policy history page (/policy-history) — versions with who approved and when; tap to view the text.
  //
  // The list is GET /api/policy/history (newest first); tapping a version
  // fetches GET /api/policy/history/{n} and shows the policy text.
  //
  // The Rules page reloads the list after a policy change, so the
  // new version shows up without a page reload. The entry point is one
  // global function (window.ajaReloadPolicyHistory); the fetch stays here.

  // The text the page shows the history of: the People and Targets pages
  // name it (modelpage.js sets window.ajaHistoryText); the Rules page shows
  // the Rules text.
  function historyText() {
    return window.ajaHistoryText || "rules";
  }

  function renderList(entries) {
    const list = aja.el("policy-history-list");
    while (list.firstChild) {
      list.removeChild(list.firstChild);
    }
    if (!entries || entries.length === 0) {
      const empty = document.createElement("p");
      empty.className = "empty";
      empty.textContent = "Nothing here yet. Approved policy changes appear here as new versions.";
      list.appendChild(empty);
      return;
    }
    for (let i = 0; i < entries.length; i++) {
      const e = entries[i];
      const card = document.createElement("div");
      card.className = "card access-card";

      const h2 = document.createElement("h2");
      h2.textContent = "Version " + e.version;
      card.appendChild(h2);

      const summary = document.createElement("p");
      summary.className = "summary-line";
      summary.textContent = e.summary || "(no summary)";
      card.appendChild(summary);

      const meta = document.createElement("p");
      meta.className = "muted small";
      const bits = [];
      if (e.applied_by && e.applied_by.length > 0) {
        bits.push("Approved by " + e.applied_by.join(", "));
      }
      if (e.applied_at) {
        bits.push(fmtWhen(e.applied_at));
        meta.title = fmtWhenTitle(e.applied_at);
      }
      meta.textContent = bits.join(" · ");
      card.appendChild(meta);

      const btn = document.createElement("button");
      btn.type = "button";
      btn.textContent = "View text";
      btn.dataset.version = String(e.version);
      (function (version, card) {
        btn.addEventListener("click", () => {
          openVersion(version, card);
        });
      })(String(e.version), card);
      card.appendChild(btn);

      const body = document.createElement("div");
      body.className = "policy-text";
      body.hidden = true;
      body.setAttribute("aria-live", "polite");
      card.appendChild(body);

      list.appendChild(card);
    }
  }

  function openVersion(version, card) {
    const body = card.querySelector(".policy-text");
    if (!body) {
      return;
    }
    // Already open: toggle closed.
    if (!body.hidden) {
      body.hidden = true;
      while (body.firstChild) {
        body.removeChild(body.firstChild);
      }
      return;
    }
    body.hidden = false;
    while (body.firstChild) {
      body.removeChild(body.firstChild);
    }
    const loading = document.createElement("div");
    loading.className = "skeleton-row";
    loading.setAttribute("aria-hidden", "true");
    const b1 = document.createElement("div");
    b1.className = "skeleton w75";
    const b2 = document.createElement("div");
    b2.className = "skeleton w50";
    const b3 = document.createElement("div");
    b3.className = "skeleton w25";
    loading.appendChild(b1);
    loading.appendChild(b2);
    loading.appendChild(b3);
    body.appendChild(loading);

    fetch("/api/policy/history/" + version + "?text=" + historyText())
      .then((res) => {
        if (res.status === 401) {
          window.location.href = "/signin?next=/rules";
          return null;
        }
        if (!res.ok) {
          throw new Error("HTTP " + res.status);
        }
        return res.json();
      })
      .then((data) => {
        while (body.firstChild) {
          body.removeChild(body.firstChild);
        }
        if (!data) {
          return;
        }
        const pre = document.createElement("pre");
        pre.className = "mono";
        pre.textContent = data.text || "";
        body.appendChild(pre);
      })
      .catch((e) => {
        while (body.firstChild) {
          body.removeChild(body.firstChild);
        }
        const p = document.createElement("p");
        p.className = "muted small";
        p.textContent = "Could not load version " + version + ": " + e;
        body.appendChild(p);
      });
  }

  function load() {
    fetch("/api/policy/history?text=" + historyText())
      .then((res) => {
        if (res.status === 401) {
          window.location.href = "/signin?next=/rules";
          return null;
        }
        if (!res.ok) {
          throw new Error("HTTP " + res.status);
        }
        return res.json();
      })
      .then((entries) => {
        if (!entries) {
          return;
        }
        // Newest first: the API returns oldest first; reverse for display.
        const copy = entries.slice().reverse();
        renderList(copy);
      })
      .catch((e) => {
        const err = aja.el("policy-history-error");
        if (err) {
          window.ajaShow(err, "Could not load policy history: " + e);
        }
      });
  }

  // The one entry point another script uses to reload the list.
  window.ajaReloadPolicyHistory = load;

  document.addEventListener("DOMContentLoaded", load);
})();
