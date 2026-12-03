// The navigation of the signed-in pages: the top bar, the bottom tab bar
// and the sidebar. A menu item that has something waiting for the person
// carries a count (GET /api/attention): Inbox, Agents, People, Targets and Rules in all three,
// Site settings in the account menu (and a dot on the account button), and
// the tab inside the page that holds the work ("Waiting to join", "Changes").
// The counts are kept up to date here: this file asks the server on load and
// again every few seconds while the page is visible. The Inbox page already
// refreshes every 3 seconds; it calls refreshAttention() from that refresh
// instead of this file starting a second timer.

// The Agents tab of the old Teams page moved to its own page. The fragment
// never reaches the server, so the old link /teams#agents (the server sends
// /teams on to /people and the browser keeps the fragment) is sent on here.
if (
  (window.location.pathname === "/teams" || window.location.pathname === "/people") &&
  window.location.hash === "#agents"
) {
  window.location.replace("/agents");
}

const attentionKeys = ["inbox", "agents", "people", "targets", "rules", "site"];

// setAttention shows the counts: every [data-attention=KEY] element is a
// count badge (or a dot) of that key; the link or tab that holds it says so in
// its accessible name ("Agents, 2 need attention").
window.setAttention = (counts) => {
  for (const key of attentionKeys) {
    const n = Number((counts || {})[key]) || 0;
    for (const el of document.querySelectorAll('[data-attention="' + key + '"]')) {
      el.hidden = n <= 0;
      if (el.classList.contains("badge")) {
        el.textContent = String(n);
      }
      const owner = el.closest("[data-attn-label]");
      if (!owner) {
        continue;
      }
      const label = owner.getAttribute("data-attn-label");
      if (n > 0) {
        owner.setAttribute(
          "aria-label",
          label + ", " + n + (n === 1 ? " needs" : " need") + " attention",
        );
      } else {
        owner.removeAttribute("aria-label");
      }
    }
  }
};

// refreshAttention asks the server for the counts. A failure (a network
// error, a signed-out session) leaves the last counts on screen.
window.refreshAttention = () => {
  return fetch("/api/attention")
    .then((res) => {
      return res.ok ? res.json() : null;
    })
    .then((counts) => {
      if (counts) {
        window.setAttention(counts);
      }
    })
    .catch(() => {
      // a failed refresh keeps the counts that are on screen
    });
};

const initAttention = () => {
  if (!document.querySelector("[data-attention]")) {
    return;
  }
  window.refreshAttention();
  // The Inbox page polls on its own (inbox.js) and asks for the counts each
  // time: no second timer there.
  if (document.getElementById("needs-list")) {
    return;
  }
  setInterval(() => {
    if (document.visibilityState === "visible") {
      window.refreshAttention();
    }
  }, 5000);
};

document.addEventListener("DOMContentLoaded", initAttention);

// Theme (Appearance tab in Settings): System / Light / Dark, stored in
// localStorage (try/catch: private mode or blocked storage must not break
// the page).
// The key is defined once, in theme.js (loaded in <head>, before this file):
// both use the same key, "aja-theme", so the theme chosen in Settings is
// the one applied before the first paint. The fallback keeps the settings
// working if theme.js is missing.
const themeKey = window.THEME_KEY || "aja-theme";

const readTheme = () => {
  try {
    const t = localStorage.getItem(themeKey);
    if (t === "light" || t === "dark") {
      return t;
    }
  } catch {
    // storage unavailable: stay on the system theme
  }
  return "system";
};

const applyTheme = (theme) => {
  if (theme === "system") {
    document.documentElement.removeAttribute("data-theme");
  } else {
    document.documentElement.setAttribute("data-theme", theme);
  }
  // The browser chrome follows the theme (theme.js sets it too, before the
  // first paint).
  if (typeof window.setThemeColor === "function") {
    window.setThemeColor(theme);
  }
};

const initTheme = () => {
  const current = readTheme();
  applyTheme(current);
  // The Appearance tab (Settings) holds the theme radios; the menu no
  // longer has theme buttons, so the radios are the only theme control.
  const radios = document.querySelectorAll('input[name="theme"][type="radio"]');
  if (radios.length === 0) {
    return;
  }
  const mark = (theme) => {
    radios.forEach((r) => {
      r.checked = r.value === theme;
    });
  };
  mark(current);
  radios.forEach((r) => {
    r.addEventListener("change", () => {
      if (!r.checked) {
        return;
      }
      try {
        if (r.value === "system") {
          localStorage.removeItem(themeKey);
        } else {
          localStorage.setItem(themeKey, r.value);
        }
      } catch {
        // storage unavailable: apply for this visit only
      }
      applyTheme(r.value);
    });
  });
};

document.addEventListener("DOMContentLoaded", () => {
  initTheme();
});

// The account menu (Passkeys, Sign out): the top bar and the sidebar each
// have one, and both show the person who is signed in.
const initAccount = (account) => {
  const btn = account.querySelector(".account-btn");
  const menu = account.querySelector(".account-menu");
  if (!btn || !menu) {
    return;
  }
  // The account button shows the person's name (not the passkey name):
  // every signed-in page carries the person in the aja-person meta tag.
  const person = meta("person");
  // The caret is drawn by the stylesheet (.account-btn::after).
  if (person) {
    btn.textContent = person;
  }
  // The account menu says who is signed in and which role they hold:
  // "Signed in as <person> · <Owner|Admin|Member>". The person
  // is the page's aja-person meta tag; the role is the aja-role meta tag,
  // re-spelled into the displayed word.
  const line = account.querySelector(".account-line");
  if (line) {
    const role = meta("role");
    const words = { owner: "Owner", admin: "Admin", member: "Member" };
    const word = words[role] || "Member";
    const who = person || "";
    line.textContent = "Signed in as " + who + " · " + word;
  }
  btn.addEventListener("click", (e) => {
    e.stopPropagation();
    menu.hidden = !menu.hidden;
    btn.setAttribute("aria-expanded", menu.hidden ? "false" : "true");
  });
  document.addEventListener("click", () => {
    menu.hidden = true;
    btn.setAttribute("aria-expanded", "false");
  });
  // Sign out button in the account menu.
  const signout = account.querySelector(".signout-item");
  if (signout) {
    signout.addEventListener("click", async () => {
      try {
        await fetch("/api/signout", {
          method: "POST",
          headers: { "X-Aja": "1" },
        });
      } catch {
        // the sign-in page is where the reader lands either way
      }
      window.location.href = "/signin";
    });
  }
};

// The sidebar marks the page the reader is on: the link whose path is the
// current path, or the page that holds it (an agent under Agents, a doc page
// under Docs). A request is an item of the Inbox, and a page the sidebar
// does not list (Settings) falls back to the Inbox, so the sidebar always
// shows one current page.
const markCurrentPage = () => {
  const path = window.location.pathname;
  for (const list of document.querySelectorAll("#sidebar-links")) {
    const links = Array.from(list.querySelectorAll("a[href]"));
    let current = null;
    for (const link of links) {
      const href = link.getAttribute("href");
      if (href === path || (href !== "/" && path.startsWith(href + "/"))) {
        current = link;
        break;
      }
    }
    if (!current) {
      current = links.find((link) => link.getAttribute("href") === "/") || null;
    }
    for (const link of links) {
      if (link === current) {
        link.setAttribute("aria-current", "page");
        link.classList.add("active");
      } else {
        link.removeAttribute("aria-current");
        link.classList.remove("active");
      }
    }
  }
};

const init = () => {
  for (const account of document.querySelectorAll(".account")) {
    initAccount(account);
  }
  markCurrentPage();
};

document.addEventListener("DOMContentLoaded", init);
