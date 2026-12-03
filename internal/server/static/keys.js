// Keyboard shortcuts (UI-D8): g-chords to go to a page, j/k to move between
// the rows of the first table, Enter to open the row, / to filter, ? for the
// help panel, Esc to close. A decision is never bound to a key.
// Nothing happens while the person types in a field, or with Ctrl, Meta or
// Alt held down.

(function () {
  const GO = {
    i: ["/", "Inbox"],
    t: ["/targets", "Targets"],
    a: ["/agents", "Agents"],
    r: ["/rules", "Rules"],
    h: ["/history", "History"],
    u: ["/history#audit", "Audit"],
    p: ["/people", "People"],
    s: ["/settings", "Your settings"],
    d: ["/docs", "Docs"],
  };
  const CHORD_MS = 1500;
  const FOCUS_CLASS = "kb-row-focus";

  let pendingG = false;
  let chordTimer = null;
  let focusedRow = null;
  let panel = null;
  let returnTo = null;

  function typing(el) {
    if (!el || !el.tagName) {
      return false;
    }
    const tag = String(el.tagName).toLowerCase();
    return (
      tag === "input" || tag === "textarea" || tag === "select" || el.isContentEditable === true
    );
  }

  function inHidden(el) {
    return !!(el.hidden || (el.closest && el.closest("[hidden]")));
  }

  // rows returns the visible tr[data-href] rows of the first table that has
  // any. It is read on every key, because the pages fill their tables late.
  function rows() {
    const tables = document.querySelectorAll("table");
    for (let i = 0; i < tables.length; i++) {
      if (inHidden(tables[i])) {
        continue;
      }
      const list = tables[i].querySelectorAll("tr[data-href]");
      const out = [];
      for (let j = 0; j < list.length; j++) {
        if (!inHidden(list[j])) {
          out.push(list[j]);
        }
      }
      if (out.length > 0) {
        return out;
      }
    }
    return [];
  }

  function setFocus(row) {
    if (focusedRow && focusedRow.classList) {
      focusedRow.classList.remove(FOCUS_CLASS);
    }
    focusedRow = row;
    if (row) {
      row.classList.add(FOCUS_CLASS);
      if (row.scrollIntoView) {
        row.scrollIntoView({ block: "nearest" });
      }
    }
  }

  function moveRow(delta) {
    const list = rows();
    if (list.length === 0) {
      return;
    }
    const at = list.indexOf(focusedRow);
    let next;
    if (at < 0) {
      next = delta > 0 ? 0 : list.length - 1;
    } else {
      next = (at + delta + list.length) % list.length;
    }
    setFocus(list[next]);
  }

  function go(url) {
    window.location.href = url;
  }

  function filterInput() {
    const found = document.querySelectorAll(
      '[data-filter], input[type="search"], #audit-q, .filter-bar input[type="text"]',
    );
    // Several filters can be in the page (History has a shared date and an
    // audit search): the one that belongs to the active tab wins.
    const active = document.querySelector('[role="tab"][aria-selected="true"]');
    const tab = active ? active.getAttribute("data-tab") : null;
    const visible = [];
    for (let i = 0; i < found.length; i++) {
      if (!inHidden(found[i])) {
        visible.push(found[i]);
      }
    }
    if (tab) {
      for (let j = 0; j < visible.length; j++) {
        if (visible[j].getAttribute("data-filter-tab") === tab) {
          return visible[j];
        }
      }
    }
    return visible.length > 0 ? visible[0] : null;
  }

  function buildPanel() {
    const backdrop = document.createElement("div");
    backdrop.className = "keys-help-backdrop";
    // A click on the dimmed area (not on the dialog) closes the panel.
    backdrop.addEventListener("click", (e) => {
      if (e.target === backdrop) {
        closePanel();
      }
    });
    const wrap = document.createElement("div");
    wrap.className = "keys-help";
    wrap.setAttribute("role", "dialog");
    wrap.setAttribute("aria-modal", "true");
    wrap.setAttribute("aria-labelledby", "keys-help-title");
    const title = document.createElement("h2");
    title.id = "keys-help-title";
    title.textContent = "Keyboard shortcuts";
    wrap.appendChild(title);
    const dl = document.createElement("dl");
    const add = function (k, d) {
      const dt = document.createElement("dt");
      dt.textContent = k;
      const dd = document.createElement("dd");
      dd.textContent = d;
      dl.appendChild(dt);
      dl.appendChild(dd);
    };
    ["i", "a", "t", "r", "h", "u", "p", "s", "d"].forEach((k) => {
      add("g " + k, "Go to " + GO[k][1]);
    });
    add("/", "Focus the filter");
    add("j / k", "Next / previous row");
    add("Enter", "Open the row");
    add("?", "Show or hide this panel");
    add("Esc", "Close");
    wrap.appendChild(dl);
    const close = document.createElement("button");
    close.type = "button";
    close.className = "keys-help-close";
    close.textContent = "Close";
    close.addEventListener("click", closePanel);
    wrap.appendChild(close);
    backdrop.appendChild(wrap);
    backdrop.closeButton = close;
    return backdrop;
  }

  function openPanel() {
    returnTo = document.activeElement;
    panel = buildPanel();
    document.body.appendChild(panel);
    panel.closeButton.focus();
  }

  function closePanel() {
    if (!panel) {
      return false;
    }
    if (panel.parentNode) {
      panel.parentNode.removeChild(panel);
    }
    panel = null;
    let target = returnTo;
    returnTo = null;
    if (!target || target === document.body || target === document.documentElement) {
      // Nothing had focus: send it to the main content, not to body.
      target = document.getElementById ? document.getElementById("main") : null;
    }
    if (target && target.focus) {
      target.focus();
    }
    return true;
  }

  function closeMenu() {
    const menu = document.querySelector(".account-menu");
    if (!menu || menu.hidden) {
      return false;
    }
    menu.hidden = true;
    const btn = document.querySelector(".account-btn");
    if (btn) {
      btn.setAttribute("aria-expanded", "false");
      btn.focus();
    }
    return true;
  }

  function clearChord() {
    pendingG = false;
    if (chordTimer) {
      clearTimeout(chordTimer);
      chordTimer = null;
    }
  }

  function onKey(e) {
    if (e.ctrlKey || e.metaKey || e.altKey || e.isComposing) {
      return;
    }
    const key = e.key;
    if (key === "Escape") {
      clearChord();
      if (closePanel() || closeMenu()) {
        e.preventDefault();
      }
      return;
    }
    if (typing(document.activeElement)) {
      return;
    }
    if (panel) {
      // The panel traps focus: its one control keeps it.
      if (key === "Tab") {
        e.preventDefault();
        panel.closeButton.focus();
      } else if (key === "?") {
        e.preventDefault();
        closePanel();
      }
      return;
    }
    if (pendingG) {
      clearChord();
      const dest = GO[key];
      if (dest) {
        e.preventDefault();
        go(dest[0]);
      }
      return;
    }
    if (key === "g") {
      pendingG = true;
      chordTimer = setTimeout(clearChord, CHORD_MS);
    } else if (key === "j") {
      moveRow(1);
    } else if (key === "k") {
      moveRow(-1);
    } else if (key === "Enter") {
      const a = document.activeElement;
      const tag = a && a.tagName ? String(a.tagName).toLowerCase() : "";
      if (focusedRow && tag !== "a" && tag !== "button") {
        const href = focusedRow.getAttribute("data-href");
        if (href) {
          e.preventDefault();
          go(href);
        }
      }
    } else if (key === "/") {
      const f = filterInput();
      if (f) {
        e.preventDefault();
        f.focus();
      }
    } else if (key === "?") {
      e.preventDefault();
      openPanel();
    }
  }

  document.addEventListener("keydown", onKey);
})();
