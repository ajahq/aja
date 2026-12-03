package server_test

import (
	_ "embed"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The console shell: the sidebar beside the page on a wide screen, the skip
// link the keyboard reaches first, and the mark of the page the reader is on.
//
// The checks below read the pages the server renders, read app.css, and run
// nav.js in node against a small DOM built from the sidebar the server
// renders.

// navLink is one link of the sidebar.
type navLink struct {
	Href string `json:"href"`
	Text string `json:"text"`
}

// navNavLinks are the links of the sidebar, in the order they stand:
// the same links as the top bar has, in the same order.
var navNavLinks = []navLink{
	{Href: "/", Text: "Inbox"},
	{Href: "/agents", Text: "Agents"},
	{Href: "/people", Text: "People"},
	{Href: "/targets", Text: "Targets"},
	{Href: "/rules", Text: "Rules"},
	{Href: "/history", Text: "History"},
	{Href: "/docs", Text: "Docs"},
}

// navSidebarRe finds the sidebar of a page.
var navSidebarRe = regexp.MustCompile(`(?s)<nav class="sidebar".*?</nav>`)

// navSidebarListRe finds the list of links of the sidebar.
var navSidebarListRe = regexp.MustCompile(`(?s)<ul id="sidebar-links">(.*?)</ul>`)

// navTopbarRe finds the top bar of a page.
var navTopbarRe = regexp.MustCompile(`(?s)<header class="topbar".*?</header>`)

// navTabbarRe finds the bottom tab bar of a page.
var navTabbarRe = regexp.MustCompile(`(?s)<nav class="tabbar".*?</nav>`)

// navLinkRe finds one link of a block of markup.
var navLinkRe = regexp.MustCompile(`<a href="([^"]*)"[^>]*>([^<]*)`)

// navSignedInPage fetches a page as a signed-in person.
func navSignedInPage(t *testing.T, h http.Handler, cookie, path string) string {
	t.Helper()
	req := httptest.NewRequest("GET", path, nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s: status = %d, want 200", path, rec.Code)
	}
	body, _ := io.ReadAll(rec.Body)
	return string(body)
}

// navSidebar returns the sidebar of a page.
func navSidebar(t *testing.T, page string) string {
	t.Helper()
	block := navSidebarRe.FindString(page)
	if block == "" {
		t.Fatal("the page has no nav.sidebar")
	}
	return block
}

// navTopbar returns the top bar of a page.
func navTopbar(t *testing.T, page string) string {
	t.Helper()
	block := navTopbarRe.FindString(page)
	if block == "" {
		t.Fatal("the page has no header.topbar")
	}
	return block
}

// navTabbar returns the bottom tab bar of a page.
func navTabbar(t *testing.T, page string) string {
	t.Helper()
	block := navTabbarRe.FindString(page)
	if block == "" {
		t.Fatal("the page has no nav.tabbar")
	}
	return block
}

// TestNavEverySignedInPageHasTheSidebar: every signed-in page carries
// one sidebar with the same links as the top bar, in the same order, the
// wordmark, the Inbox badge and the account menu at the bottom; the page
// content sits in a main element the skip link points at.
func TestNavEverySignedInPageHasTheSidebar(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	cookie := signinWithSession(t, env, h)

	pages := []string{"/", "/people", "/targets", "/rules", "/history", "/docs", "/settings", "/r/req_console2"}
	for _, path := range pages {
		page := navSignedInPage(t, h, cookie, path)

		if n := strings.Count(page, `<nav class="sidebar"`); n != 1 {
			t.Errorf("GET %s: the page has %d nav.sidebar elements, want 1", path, n)
			continue
		}
		sidebar := navSidebar(t, page)

		list := navSidebarListRe.FindStringSubmatch(sidebar)
		if list == nil {
			t.Errorf("GET %s: the sidebar has no list of links", path)
			continue
		}
		links := navLinkRe.FindAllStringSubmatch(list[1], -1)
		if len(links) != len(navNavLinks) {
			t.Errorf("GET %s: the sidebar has %d links, want %d", path, len(links), len(navNavLinks))
			continue
		}
		for i, want := range navNavLinks {
			if links[i][1] != want.Href {
				t.Errorf("GET %s: the sidebar's link %d goes to %q, want %q", path, i+1, links[i][1], want.Href)
			}
			if links[i][2] != want.Text {
				t.Errorf("GET %s: the sidebar's link %d says %q, want %q", path, i+1, links[i][2], want.Text)
			}
		}
		// The page content sits in the main element the skip link
		// points at.
		if !strings.Contains(page, `<main id="main" tabindex="-1">`) {
			t.Errorf("GET %s: the page has no main element with the id main", path)
		}
	}
}

// TestNavTheSkipLinkComesFirst: the skip link is the first thing the
// keyboard reaches, and it takes the reader to the content.
func TestNavTheSkipLinkComesFirst(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	cookie := signinWithSession(t, env, h)

	page := navSignedInPage(t, h, cookie, "/")
	skip := `<a id="skip-link" href="#main">Skip to content</a>`
	if !strings.Contains(page, skip) {
		t.Fatalf("the page has no skip link to #main")
	}
	// Nothing focusable stands before it.
	body := strings.Index(page, "<body>")
	link := strings.Index(page, skip)
	if link < body {
		t.Errorf("the skip link is before the body of the page")
	}
	for _, other := range []string{`<a class="wordmark"`, `<nav class="tabbar"`, `<nav class="sidebar"`} {
		at := strings.Index(page, other)
		if at >= 0 && at < link {
			t.Errorf("%s comes before the skip link: the keyboard reaches it first", other)
		}
	}
}

// TestNavEveryNavigationMarksTheCurrentPage: every navigation of a
// signed-in page says which page the reader is on: the sidebar, the top bar
// and the tab bar each mark one link with aria-current. Only one of them
// stands at a time (the sidebar from 960px, the links of the top bar from
// 720px to 960px, the tab bar below 720px), so the reader always sees the
// mark of the page they are on.
func TestNavEveryNavigationMarksTheCurrentPage(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	cookie := signinWithSession(t, env, h)

	for _, path := range []string{"/", "/people", "/targets", "/rules", "/history", "/docs"} {
		page := navSignedInPage(t, h, cookie, path)
		navs := []struct {
			name  string
			block string
		}{
			{"the sidebar", navSidebar(t, page)},
			{"the top bar", navTopbar(t, page)},
			{"the tab bar", navTabbar(t, page)},
		}
		for _, nav := range navs {
			if n := strings.Count(nav.block, `aria-current="page"`); n != 1 {
				t.Errorf("GET %s: %s has %d aria-current marks, want 1", path, nav.name, n)
			}
		}
	}
}

// navDOM is the DOM nav.js runs against: the elements the scripts
// touch, and a selector that matches the simple selectors nav.js uses.
const navDOM = `
class El {
  constructor(tag, attrs) {
    this.tag = tag;
    this.attrs = Object.assign({}, attrs || {});
    this.children = [];
    this.textContent = "";
    this.hidden = false;
    const el = this;
    this.classList = {
      contains: (c) => (el.attrs["class"] || "").split(/\s+/).includes(c),
      add: (c) => {
        const s = new Set((el.attrs["class"] || "").split(/\s+/).filter(Boolean));
        s.add(c);
        el.attrs["class"] = Array.from(s).join(" ");
      },
      remove: (c) => {
        const s = new Set((el.attrs["class"] || "").split(/\s+/).filter(Boolean));
        s.delete(c);
        el.attrs["class"] = Array.from(s).join(" ");
      },
    };
  }
  getAttribute(name) {
    return name in this.attrs ? this.attrs[name] : null;
  }
  setAttribute(name, value) {
    this.attrs[name] = String(value);
  }
  removeAttribute(name) {
    delete this.attrs[name];
  }
  addEventListener() {}
  append(child) {
    this.children.push(child);
    return child;
  }
  all() {
    const out = [];
    for (const child of this.children) {
      out.push(child);
      out.push(...child.all());
    }
    return out;
  }
  matches(sel) {
    const m = /^([a-zA-Z][\w-]*)?((?:[.#][\w-]+|\[[^\]]*\])*)$/.exec(sel);
    if (!m) {
      return false;
    }
    if (m[1] && this.tag !== m[1]) {
      return false;
    }
    const parts = (m[2] || "").match(/[.#][\w-]+|\[[^\]]*\]/g) || [];
    for (const p of parts) {
      if (p[0] === ".") {
        if (!this.classList.contains(p.slice(1))) {
          return false;
        }
      } else if (p[0] === "#") {
        if (this.getAttribute("id") !== p.slice(1)) {
          return false;
        }
      } else {
        const attr = p.slice(1, -1);
        const eq = attr.indexOf("=");
        if (eq < 0) {
          if (!(attr in this.attrs)) {
            return false;
          }
        } else {
          const name = attr.slice(0, eq);
          const value = attr.slice(eq + 1).replace(/^["']|["']$/g, "");
          if (this.getAttribute(name) !== value) {
            return false;
          }
        }
      }
    }
    return true;
  }
  querySelectorAll(sel) {
    return this.all().filter((el) => el.matches(sel));
  }
  querySelector(sel) {
    return this.querySelectorAll(sel)[0] || null;
  }
}
const listeners = {};
const on = (ev, fn) => {
  (listeners[ev] = listeners[ev] || []).push(fn);
};
const store = {};
globalThis.localStorage = {
  getItem: (k) => (k in store ? store[k] : null),
  setItem: (k, v) => { store[k] = String(v); },
  removeItem: (k) => { delete store[k]; },
};
globalThis.meta = (name) => (name === "person" ? "gracie" : "");
globalThis.window = {
  THEME_KEY: "aja-theme",
  location: { pathname: "PATHNAME", href: "" },
  addEventListener: () => {},
};
const root = new El("body", {});
globalThis.document = {
  documentElement: {
    attrs: {},
    setAttribute(k, v) { this.attrs[k] = v; },
    removeAttribute(k) { delete this.attrs[k]; },
  },
  readyState: "complete",
  addEventListener: on,
  querySelector: () => null,
  querySelectorAll: (sel) => root.querySelectorAll(sel),
  getElementById: (id) => root.querySelectorAll("[id]").find((el) => el.getAttribute("id") === id) || null,
};
`

// navSetup builds the sidebar of the page and runs the scripts on it.
// The top bar and the tab bar are built too, with the mark the server gave
// them, so the check can see that nav.js leaves them alone.
const navSetup = `
const links = LINKS;
const sidebar = new El("nav", { class: "sidebar", id: "sidebar", "aria-label": "Main" });
const wordmark = new El("a", { class: "wordmark", href: "/" });
wordmark.textContent = "aja";
sidebar.append(wordmark);
const list = new El("ul", { id: "sidebar-links" });
for (const link of links) {
  const a = new El("a", { href: link.href, class: "" });
  a.textContent = link.text;
  list.append(a);
}
sidebar.append(list);
const account = new El("div", { class: "account" });
const btn = new El("button", { class: "signout account-btn", id: "sidebar-account-btn" });
const menu = new El("div", { class: "menu account-menu", id: "sidebar-account-menu" });
const line = new El("p", { class: "muted small account-line", id: "sidebar-account-line" });
menu.append(line);
const signout = new El("button", { class: "signout-item", id: "sidebar-signout" });
menu.append(signout);
account.append(btn);
account.append(menu);
sidebar.append(account);
root.append(sidebar);
const marked = (id, mark) => {
  const nav = new El("ul", { id });
  for (const link of links) {
    const a = new El("a", { href: link.href, class: "" });
    a.textContent = link.text;
    if (mark === link.href) {
      a.setAttribute("aria-current", "page");
    }
    nav.append(a);
  }
  return nav;
};
root.append(marked("topbar-links", MARK));
root.append(marked("tabbar-links", MARK));
for (const fn of listeners["DOMContentLoaded"] || []) {
  fn();
}
`

// navReport prints the links that carry aria-current, per navigation.
const navReport = `
const markedIn = (id) => root
  .querySelectorAll("#" + id)[0]
  .querySelectorAll("[aria-current]")
  .filter((el) => el.getAttribute("aria-current") === "page")
  .map((el) => el.getAttribute("href"));
console.log(JSON.stringify({
  sidebar: markedIn("sidebar-links"),
  topbar: markedIn("topbar-links"),
  tabbar: markedIn("tabbar-links"),
}));
`

// navMarks holds the links each navigation marks as the current page.
type navMarks struct {
	Sidebar []string `json:"sidebar"`
	Topbar  []string `json:"topbar"`
	Tabbar  []string `json:"tabbar"`
}

// navMarked runs nav.js in node against a DOM built from the sidebar
// the server renders, and returns the links each navigation marks as the
// current page. The mark is the one the server gave the top bar and the tab
// bar; the sidebar starts without one, because nav.js is the one that marks
// it.
func navMarked(t *testing.T, links []navLink, pathname, serverMark string) navMarks {
	t.Helper()
	data, err := json.Marshal(links)
	if err != nil {
		t.Fatalf("the links of the sidebar: %v", err)
	}
	source := navDOM + "\n" + srcNavJS + "\n" + navSetup + navReport
	source = strings.ReplaceAll(source, "PATHNAME", pathname)
	source = strings.ReplaceAll(source, "LINKS", string(data))
	source = strings.ReplaceAll(source, "MARK", strconv.Quote(serverMark))
	out := strings.TrimSpace(themeNode(t, source))
	var marks navMarks
	if err := json.Unmarshal([]byte(out), &marks); err != nil {
		t.Fatalf("node printed %q, want the marks of the three navigations: %v", out, err)
	}
	return marks
}

// TestNavNavMarksTheCurrentPage: nav.js marks the link of the page the
// reader is on, and only that one: the page itself, the page it holds (an
// agent under Teams, a doc page under Docs), and a request, which is an item
// of the Inbox. The top bar and the tab bar keep the mark the server gave
// them: they are the navigation of the narrow screens, and nav.js has no
// business taking the mark away from them.
func TestNavNavMarksTheCurrentPage(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not on PATH")
	}
	env := setupServer(t)
	h := env.srv.Routes()
	cookie := signinWithSession(t, env, h)

	page := navSignedInPage(t, h, cookie, "/")
	sidebar := navSidebar(t, page)
	list := navSidebarListRe.FindStringSubmatch(sidebar)
	if list == nil {
		t.Fatal("the sidebar has no list of links")
	}
	links := []navLink{}
	for _, m := range navLinkRe.FindAllStringSubmatch(list[1], -1) {
		links = append(links, navLink{Href: m[1], Text: m[2]})
	}
	if len(links) < len(navNavLinks) {
		t.Fatalf("the sidebar has %d links, want at least %d", len(links), len(navNavLinks))
	}

	cases := []struct {
		pathname string
		server   string
		want     string
	}{
		{"/", "/", "/"},
		{"/people", "/people", "/people"},
		{"/targets", "/targets", "/targets"},
		{"/agents", "/agents", "/agents"},
		{"/agents/assistant", "/agents", "/agents"},
		{"/rules", "/rules", "/rules"},
		{"/history", "/history", "/history"},
		{"/docs", "/docs", "/docs"},
		{"/docs/how-it-works", "/docs", "/docs"},
		{"/settings", "", "/"},
		{"/r/req_console2", "", "/"},
	}
	for _, c := range cases {
		marks := navMarked(t, links, c.pathname, c.server)
		if len(marks.Sidebar) != 1 {
			t.Errorf("the page %s: %d links of the sidebar are marked as the current page, want 1", c.pathname, len(marks.Sidebar))
			continue
		}
		if marks.Sidebar[0] != c.want {
			t.Errorf("the page %s: the link %q of the sidebar is marked as the current page, want %q", c.pathname, marks.Sidebar[0], c.want)
		}
		for _, nav := range []struct {
			name  string
			marks []string
		}{
			{"the top bar", marks.Topbar},
			{"the tab bar", marks.Tabbar},
		} {
			if c.server == "" {
				if len(nav.marks) != 0 {
					t.Errorf("the page %s: %s marks %v, want no mark", c.pathname, nav.name, nav.marks)
				}
				continue
			}
			if len(nav.marks) != 1 || nav.marks[0] != c.server {
				t.Errorf("the page %s: %s marks %v, want [%s]", c.pathname, nav.name, nav.marks, c.server)
			}
		}
	}
}

// The scripts of the 0.3.9 navigation, run in node against a small DOM:
// nav.js (the attention counts of the menu and the old /teams#agents link)
// and agents.js (the filter Active / Inactive / All and the notes of the
// agents that stopped being active).

// navNavDom is a DOM with the count badges of the three menus and of the
// tabs, and a fetch for GET /api/attention. The tests set globalThis.__path,
// __hash and the answer of the endpoint before the script runs.
const navNavDom = `
globalThis.__listeners = [];
globalThis.__intervals = [];
globalThis.__fetches = [];
globalThis.__replaced = "";
globalThis.__attn = { inbox: 0, agents: 0, rules: 0, site: 0 };
globalThis.__attnFails = false;

// One owner element per link or tab: it has the accessible name the script
// writes (aria-label) and the badges inside it.
function mkOwner(label) {
  return {
    attrs: { "data-attn-label": label },
    getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; },
    setAttribute(k, v) { this.attrs[k] = String(v); },
    removeAttribute(k) { delete this.attrs[k]; },
  };
}
function mkBadge(key, owner, isBadge) {
  return {
    attrs: { "data-attention": key },
    hidden: true,
    textContent: "",
    owner: owner,
    classList: { contains: (c) => isBadge && c === "badge" },
    closest(sel) { return sel === "[data-attn-label]" ? this.owner : null; },
  };
}
globalThis.__badges = [];
globalThis.__owners = {};
function addMenuItem(place, key, label, isBadge) {
  const owner = mkOwner(label);
  globalThis.__owners[place + ":" + key] = owner;
  const badge = mkBadge(key, owner, isBadge !== false);
  globalThis.__badges.push(badge);
  return badge;
}
// The three menus: Inbox, Agents and Rules in each, the Site settings item and
// the dot of the account button, the two tabs inside the pages.
for (const place of ["topbar", "sidebar", "tabbar"]) {
  addMenuItem(place, "inbox", "Inbox");
  addMenuItem(place, "agents", "Agents");
  addMenuItem(place, "rules", "Rules");
}
addMenuItem("menu", "site", "Site settings");
const siteDot = mkBadge("site", null, false);
globalThis.__badges.push(siteDot);
addMenuItem("tab", "agents", "Waiting to join");
addMenuItem("tab", "rules", "Changes");

globalThis.document = {
  documentElement: { removeAttribute() {}, setAttribute() {} },
  querySelectorAll(sel) {
    const m = String(sel).match(/\[data-attention="(\w+)"\]/);
    if (m) {
      return globalThis.__badges.filter((b) => b.attrs["data-attention"] === m[1]);
    }
    return [];
  },
  querySelector(sel) {
    return sel === "[data-attention]" ? globalThis.__badges[0] : null;
  },
  getElementById(id) {
    return id === "needs-list" && globalThis.__inboxPage ? {} : null;
  },
  addEventListener(ev, fn) { globalThis.__listeners.push([ev, fn]); },
  visibilityState: "visible",
};
globalThis.window = {
  location: { pathname: globalThis.__path || "/", hash: globalThis.__hash || "", replace(u) { globalThis.__replaced = u; } },
};
globalThis.location = globalThis.window.location;
globalThis.localStorage = { getItem() { return null; }, setItem() {}, removeItem() {} };
globalThis.meta = () => "";
globalThis.setInterval = (fn, ms) => { const t = { fn: fn, ms: ms }; globalThis.__intervals.push(t); return t; };
globalThis.fetch = (url) => {
  globalThis.__fetches.push(String(url));
  if (String(url) === "/api/attention") {
    if (globalThis.__attnFails) {
      return Promise.reject(new Error("offline"));
    }
    const body = JSON.parse(JSON.stringify(globalThis.__attn));
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(body) });
  }
  return Promise.reject(new Error("unmocked url: " + url));
};
globalThis.ready = () => { for (const [ev, fn] of globalThis.__listeners) { if (ev === "DOMContentLoaded") { fn(); } } };
globalThis.wait = () => new Promise((r) => setTimeout(r, 20));
globalThis.eq = (a, b, m) => { if (a !== b) { throw new Error(m + ": got " + JSON.stringify(a) + ", want " + JSON.stringify(b)); } };
`

// TestNavShowsTheAttentionCounts: setAttention puts the count on every
// badge of a key (the three menus and the tab), hides a count of 0 and writes
// the accessible name of the item ("Agents, 2 need attention").
func TestNavShowsTheAttentionCounts(t *testing.T) {
	t.Parallel()
	runNode(t, navNavDom+srcNavJS+`
window.setAttention({ inbox: 3, agents: 2, rules: 0, site: 1 });
for (const b of __badges) {
  const key = b.attrs["data-attention"];
  const n = { inbox: 3, agents: 2, rules: 0, site: 1 }[key];
  eq(b.hidden, n === 0, "hidden of " + key);
  if (n > 0 && b.classList.contains("badge")) {
    eq(b.textContent, String(n), "count of " + key);
  }
}
for (const place of ["topbar", "sidebar", "tabbar"]) {
  eq(__owners[place + ":agents"].getAttribute("aria-label"), "Agents, 2 need attention", place + " Agents name");
  eq(__owners[place + ":inbox"].getAttribute("aria-label"), "Inbox, 3 need attention", place + " Inbox name");
  eq(__owners[place + ":rules"].getAttribute("aria-label"), null, place + " Rules has no extra name at 0");
}
eq(__owners["tab:agents"].getAttribute("aria-label"), "Waiting to join, 2 need attention", "the tab name");
eq(__owners["menu:site"].getAttribute("aria-label"), "Site settings, 1 needs attention", "one item reads 'needs'");
eq(siteDot.hidden, false, "the account dot shows");

// A count that goes back to 0 hides and takes the name away.
window.setAttention({ inbox: 0, agents: 0, rules: 4, site: 0 });
for (const place of ["topbar", "sidebar", "tabbar"]) {
  eq(__owners[place + ":agents"].getAttribute("aria-label"), null, place + " name after 0");
  eq(__owners[place + ":rules"].getAttribute("aria-label"), "Rules, 4 need attention", place + " Rules name");
}
eq(siteDot.hidden, true, "the account dot hides");
eq(__owners["tab:rules"].getAttribute("aria-label"), "Changes, 4 need attention", "the Changes tab name");
// A missing key is 0.
window.setAttention({});
eq(__badges.every((b) => b.hidden), true, "an empty answer hides everything");
`)
}

// TestNavRefreshesTheCounts: the page asks for the counts when it
// loads and every few seconds; a failure keeps the counts that are on
// screen; the Inbox page, which polls on its own, gets no second timer.
func TestNavRefreshesTheCounts(t *testing.T) {
	t.Parallel()
	runNode(t, navNavDom+`globalThis.__attn = { inbox: 1, agents: 2, rules: 0, site: 0 };
`+srcNavJS+`
ready();
await wait();
eq(__fetches.filter((u) => u === "/api/attention").length, 1, "one fetch on load");
eq(__owners["sidebar:agents"].getAttribute("aria-label"), "Agents, 2 need attention", "the count of the answer");
eq(__intervals.length, 1, "one timer on an ordinary page");

// The timer asks again while the page is visible, and not when it is hidden.
__attn.agents = 5;
__intervals[0].fn();
await wait();
eq(__owners["sidebar:agents"].getAttribute("aria-label"), "Agents, 5 need attention", "the count after a refresh");
document.visibilityState = "hidden";
const before = __fetches.length;
__intervals[0].fn();
await wait();
eq(__fetches.length, before, "no fetch while hidden");
document.visibilityState = "visible";

// A failure leaves what is on screen.
__attnFails = true;
__intervals[0].fn();
await wait();
eq(__owners["sidebar:agents"].getAttribute("aria-label"), "Agents, 5 need attention", "the count after a failure");
`)
	// The Inbox page polls itself (inbox.js asks for the counts): no timer
	// here.
	runNode(t, navNavDom+`globalThis.__inboxPage = true;
`+srcNavJS+`
ready();
await wait();
eq(__fetches.filter((u) => u === "/api/attention").length, 1, "the Inbox page fetches once on load");
eq(__intervals.length, 0, "the Inbox page gets no second timer");
`)
}

// TestNavSendsTheOldAgentsLink: /teams#agents (the fragment never
// reaches the server) goes to /agents; other Teams links stay.
func TestNavSendsTheOldAgentsLink(t *testing.T) {
	t.Parallel()
	runNode(t, `globalThis.__path = "/teams"; globalThis.__hash = "#agents";
`+navNavDom+`globalThis.window.location.pathname = "/teams"; globalThis.window.location.hash = "#agents";
`+srcNavJS+`
eq(__replaced, "/agents", "/teams#agents");
`)
	runNode(t, navNavDom+`globalThis.window.location.pathname = "/teams"; globalThis.window.location.hash = "#people";
`+srcNavJS+`
eq(__replaced, "", "/teams#people stays");
`)
	runNode(t, navNavDom+`globalThis.window.location.pathname = "/agents"; globalThis.window.location.hash = "#agents";
`+srcNavJS+`
eq(__replaced, "", "/agents#agents stays");
`)
}

// navAgentsPage is the Agents page: its elements, the filter buttons and
// the answers of the endpoints.
const navAgentsPage = `
for (const id of ["agents-list", "agents-error", "waiting-section", "waiting-owner-note",
                  "waiting-empty", "waiting-list", "enrollments-error"]) {
  globalThis.__els[id] = mkEl("div");
}
for (const id of ["agents-error", "waiting-owner-note", "waiting-empty", "enrollments-error"]) {
  globalThis.__els[id].hidden = true;
}
globalThis.aja = { el: (id) => globalThis.__els[id] || null };
globalThis.signinNext = () => "%2Fagents";
globalThis.__buttons = [];
for (const show of ["active", "inactive", "all"]) {
  const b = mkEl("button");
  b.setAttribute("data-show", show);
  b.setAttribute("aria-checked", show === "active" ? "true" : "false");
  globalThis.__buttons.push(b);
}
const baseAll = document.querySelectorAll;
document.querySelectorAll = (sel) => (String(sel).indexOf("data-show") >= 0 ? globalThis.__buttons : baseAll(sel));
globalThis.__urls = [];
globalThis.history = {
  replaceState(a, b, url) {
    globalThis.__urls.push(url);
    const q = String(url).indexOf("?");
    window.location.search = q >= 0 ? String(url).slice(q).split("#")[0] : "";
  },
};
globalThis.URLSearchParams = URLSearchParams;
window.location.pathname = "/agents";
globalThis.__me = { person: "gracie", role: "owner", is_owner: true, is_admin: true };
globalThis.__enrollments = [];
const entry = (name, state, cause, extra) => Object.assign({
  name: name, display_name: name, source: "enrolled", inactive: state !== "active", cause: cause || "",
  href: "/agents/" + name, status: { state: state },
}, extra || {});
globalThis.__lists = {
  active: { show: "active", inactive_days: 90, counts: { active: 1, inactive: 5 }, agents: [entry("builder", "active")] },
  inactive: {
    show: "inactive", inactive_days: 90, counts: { active: 1, inactive: 5 },
    agents: [
      entry("stale", "suspended", "inactivity", { status: { state: "suspended", reason: "inactive", by: "aja", at: 1700000000 } }),
      entry("paused", "suspended", "person", { status: { state: "suspended", reason: "maintenance", by: "alice", at: 1700000000 } }),
      entry("gone", "removed", "removed", { href: "/agents/gone?inst=enrolled%3Aenr_1", status: { state: "removed", reason: "retired", by: "gracie", at: 1700000000 } }),
      entry("sup/w1", "ended", "charter_expired", { source: "worker", href: "/charters/chr_1", status: { state: "ended", reason: "charter_expired", at: 1700000000 } }),
      entry("sup/w2", "ended", "charter_revoked", { source: "worker", href: "/charters/chr_2", status: { state: "ended", reason: "charter_revoked", by: "policy_changed" } }),
    ],
  },
  all: { show: "all", inactive_days: 90, counts: { active: 1, inactive: 0 }, agents: [entry("builder", "active")] },
};
globalThis.fetch = (url) => {
  const u = String(url);
  globalThis.__fetched = (globalThis.__fetched || []).concat([u]);
  const copy = (v) => JSON.parse(JSON.stringify(v));
  const ok = (v) => Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(copy(v)) });
  if (u === "/api/me") { return ok(globalThis.__me); }
  if (u === "/api/agents/enrollments") { return ok(globalThis.__enrollments); }
  const m = u.match(/^\/api\/agents\?show=(\w+)$/);
  if (m) { return ok(globalThis.__lists[m[1]]); }
  return Promise.reject(new Error("unmocked url: " + u));
};
globalThis.eq = (a, b, m) => { if (a !== b) { throw new Error(m + ": got " + JSON.stringify(a) + ", want " + JSON.stringify(b)); } };
const checked = () => globalThis.__buttons.filter((b) => b.getAttribute("aria-checked") === "true").map((b) => b.getAttribute("data-show")).join(",");
const rowsNow = () => {
  const t = __els["agents-list"].querySelector("table");
  return t ? rowsOf(t) : [];
};
const nameOf = (row) => row.children[0].children[0].textContent;
`

// TestAgentsFilterAndNotes: the Agents tab reads the filter from the
// query string (Active by default), fetches that list, marks the segment, and
// writes the filter back to the query string when a segment is clicked. The
// Inactive list says when, by whom and why each agent stopped.
func TestAgentsFilterAndNotes(t *testing.T) {
	t.Parallel()
	runNode(t, tablesDom+navAgentsPage+`
// Default: Active.
window.location.search = "";
`+srcAgentsJS+`
__domReady();
await wait();
eq(__fetched.indexOf("/api/agents?show=active") >= 0, true, "the default list is Active");
eq(checked(), "active", "the Active segment is on");
let rows = rowsNow();
eq(rows.length, 1, "one active agent");
eq(nameOf(rows[0]), "builder", "the active agent");

// A link with ?show=inactive: the Inactive list, the segment on.
window.location.search = "?show=inactive";
__buttons[1].dispatch("click");
await wait();
eq(__urls[__urls.length - 1], "/agents?show=inactive", "the filter is in the query string");
eq(checked(), "inactive", "the Inactive segment is on");
rows = rowsNow();
eq(rows.length, 5, "five inactive agents");
const note = (row) => row.children[0].querySelector(".agent-stopped").textContent;
const label = (row) => row.children[1].textContent;
const byName = {};
for (const r of rows) { byName[nameOf(r)] = r; }
eq(note(byName["stale"]), "Suspended automatically after 90 days without use, today 14:02", "inactivity note");
eq(label(byName["stale"]), "Suspended", "inactivity label");
eq(note(byName["paused"]), "Suspended by alice, today 14:02: maintenance", "suspended by a person");
eq(note(byName["gone"]), "Removed by gracie, today 14:02: retired", "removed");
eq(label(byName["gone"]), "Removed", "removed label");
eq(byName["gone"].getAttribute("data-href"), "/agents/gone?inst=enrolled%3Aenr_1", "the removed agent has its own page");
eq(note(byName["sup/w1"]), "Its team-lead permission ended, today 14:02", "expired permission");
eq(label(byName["sup/w1"]), "Ended", "ended label");
eq(byName["sup/w1"].children[2].textContent, "helper agent", "the source of a helper agent");
eq(note(byName["sup/w2"]), "Its team-lead permission was revoked (policy changed)", "revoked permission");
eq(byName["sup/w2"].getAttribute("data-href"), "/charters/chr_2", "a helper agent opens its permission");

// Active again: the default is left out of the query string.
window.location.search = "";
__buttons[0].dispatch("click");
await wait();
eq(__urls[__urls.length - 1], "/agents", "Active leaves the query string");
eq(checked(), "active", "back on Active");
// All.
__buttons[2].dispatch("click");
await wait();
eq(__urls[__urls.length - 1], "/agents?show=all", "All is in the query string");
eq(__fetched.indexOf("/api/agents?show=all") >= 0, true, "the All list is fetched");
`)
}

// TestAgentsPageLoadsTheFilterFromTheLink: a page opened on
// ?show=inactive fetches the Inactive list at once; an unknown value is the
// default; an empty Inactive list says so.
func TestAgentsPageLoadsTheFilterFromTheLink(t *testing.T) {
	t.Parallel()
	runNode(t, tablesDom+navAgentsPage+`
window.location.search = "?show=inactive";
`+srcAgentsJS+`
__domReady();
await wait();
eq(__fetched.indexOf("/api/agents?show=inactive") >= 0, true, "linked Inactive list");
eq(__fetched.indexOf("/api/agents?show=active"), -1, "no Active fetch");
eq(checked(), "inactive", "the linked segment is on");
eq(rowsNow().length, 5, "the linked list is shown");
`)
	runNode(t, tablesDom+navAgentsPage+`
window.location.search = "?show=bogus";
`+srcAgentsJS+`
__domReady();
await wait();
eq(checked(), "active", "an unknown filter is Active");
eq(__fetched.indexOf("/api/agents?show=active") >= 0, true, "Active is fetched");
`)
	runNode(t, tablesDom+navAgentsPage+`
window.location.search = "?show=inactive";
__lists.inactive.agents = [];
`+srcAgentsJS+`
__domReady();
await wait();
const empty = __els["agents-list"].querySelector(".empty");
eq(!!empty && empty.textContent.indexOf("No inactive agents") === 0, true, "the empty Inactive list says so");
`)
}

// TestWaitingToJoinSaysWhenNoneWait: the Waiting to join tab has an
// empty line when no agent waits, and a member sees the owner note.
func TestWaitingToJoinSaysWhenNoneWait(t *testing.T) {
	t.Parallel()
	runNode(t, tablesDom+navAgentsPage+srcAgentsJS+`
__domReady();
await wait();
eq(__els["waiting-empty"].hidden, false, "the empty line shows with none waiting");
`)
	runNode(t, tablesDom+navAgentsPage+`
__enrollments = [{ id: "enr_1", name: "ci-bot", description: "d", requested_at: 1700000000, can_approve: true }];
`+srcAgentsJS+`
__domReady();
await wait();
eq(__els["waiting-empty"].hidden, true, "no empty line with one waiting");
eq(__els["waiting-list"].children.length, 1, "the enrollment card");
`)
	runNode(t, tablesDom+navAgentsPage+`
__me = { person: "bob", role: "member", is_owner: false, is_admin: false };
`+srcAgentsJS+`
__domReady();
await wait();
eq(__els["waiting-owner-note"].hidden, false, "a member reads who approves");
eq(__els["waiting-empty"].hidden, true, "a member sees no empty line");
eq(__fetched.indexOf("/api/agents/enrollments"), -1, "a member does not fetch the enrollments");
`)
}

func navAttention(t *testing.T, h http.Handler, cookie string) navAttn {
	t.Helper()
	code, _, body := enrollSessionReq(t, h, cookie, "GET", "/api/attention", nil)
	if code != 200 {
		t.Fatalf("GET /api/attention: %d %s", code, body)
	}
	var a navAttn
	if err := json.Unmarshal(body, &a); err != nil {
		t.Fatal(err)
	}
	// The body has exactly the six keys.
	var keys map[string]any
	_ = json.Unmarshal(body, &keys)
	if len(keys) != 6 {
		t.Errorf("attention keys = %v, want inbox, agents, rules, people, targets, site", keys)
	}
	return a
}

// TestAttentionCountsPerPerson: each person's counts are about what
// that person can decide. An agent that asks to join counts for the owner
// only (an admin and a member see 0), a request counts for its approvers, a
// policy change for the policy approvers who have not approved it.
func TestAttentionCountsPerPerson(t *testing.T) {
	e := setupAgentAdminServer(t)
	// bob is not in the team that approves anything.
	e.setPolicy(t, strings.Replace(agentAdminPolicyText, `members = ["gracie", "alice", "bob"]`, `members = ["gracie", "alice"]`, 1))

	zero := navAttn{}
	for name, cookie := range map[string]string{"owner": e.ownerCookie, "admin": e.adminCookie, "member": e.memberCookie} {
		if got := navAttention(t, e.h, cookie); got != zero {
			t.Errorf("%s with nothing waiting: %+v, want all 0", name, got)
		}
	}

	// An agent asks to join.
	code, out := enrollPost(t, e.h, "10.7.0.9", enrollBody("newbie", "newbie-token"))
	if code != 202 {
		t.Fatalf("enroll: %d %v", code, out)
	}
	// A request waits for an approver.
	code, _ = e.sshReq(t, "assistant-8")
	if code != 201 {
		t.Fatalf("request: %d", code)
	}
	// A policy change waits for the policy approvers.
	enrollCreateProposal(t, e.h, e.adminCookie, e.srv.PolicyTextForTest()+"\n# note\n")

	if got := navAttention(t, e.h, e.ownerCookie); got.Agents != 1 || got.Inbox != 1 {
		t.Errorf("owner: %+v, want agents 1 and inbox 1", got)
	}
	if got := navAttention(t, e.h, e.adminCookie); got.Agents != 0 || got.Inbox != 1 {
		t.Errorf("admin (cannot decide a join): %+v, want agents 0 and inbox 1", got)
	}
	if got := navAttention(t, e.h, e.memberCookie); got != zero {
		t.Errorf("bob (decides nothing): %+v, want all 0", got)
	}

	// Rules: the number matches the proposals the list says this person can
	// still approve.
	for name, cookie := range map[string]string{"owner": e.ownerCookie, "admin": e.adminCookie, "member": e.memberCookie} {
		_, _, body := enrollSessionReq(t, e.h, cookie, "GET", "/api/policy/proposals", nil)
		var list []struct {
			CanApprove      bool `json:"can_approve"`
			AlreadyApproved bool `json:"already_approved"`
		}
		if err := json.Unmarshal(body, &list); err != nil {
			t.Fatal(err)
		}
		want := 0
		for _, p := range list {
			if p.CanApprove && !p.AlreadyApproved {
				want++
			}
		}
		if got := navAttention(t, e.h, cookie).Rules; got != want {
			t.Errorf("%s: rules = %d, the proposal list says %d", name, got, want)
		}
	}
}

// TestAttentionDropsWhatThePersonDecided: a request the person already
// approved needs somebody else, not them.
func TestAttentionDropsWhatThePersonDecided(t *testing.T) {
	e := setupAgentAdminServer(t)
	// Two approvals, so one approval leaves the request pending.
	text := strings.Replace(agentAdminPolicyText, "  approvals = 1\n}", "  approvals = 2\n}", 1)
	if text == agentAdminPolicyText {
		t.Fatal("the policy text did not change")
	}
	e.setPolicy(t, text)
	code, id := e.sshReq(t, "assistant-8")
	if code != 201 {
		t.Fatalf("request: %d", code)
	}
	if got := navAttention(t, e.h, e.ownerCookie).Inbox; got != 1 {
		t.Fatalf("owner before approving: inbox = %d, want 1", got)
	}
	te := &testEnv{srv: e.srv}
	grantBytes, _ := getGrant(t, te, e.h, id)
	code, out := postAssertion(t, te, e.h, id, "/approve", buildAssertion(t, e.owner, e.owner.credID, grantBytes))
	if code != 200 {
		t.Fatalf("approve: %d %v", code, out)
	}
	if rec := e.srv.RequestForTest(id); rec == nil || rec.StateForTest() != "pending" {
		t.Fatalf("the request is not pending after one of two approvals: %v", rec)
	}
	if got := navAttention(t, e.h, e.ownerCookie).Inbox; got != 0 {
		t.Errorf("owner after approving: inbox = %d, want 0", got)
	}
	if got := navAttention(t, e.h, e.adminCookie).Inbox; got != 1 {
		t.Errorf("admin, who has not approved: inbox = %d, want 1", got)
	}
}

// TestAttentionSiteIsZero: Site settings has nothing that needs a person
// yet, so the number is 0 (the site-hooks work replaces the function).
func TestAttentionSiteIsZero(t *testing.T) {
	e := setupAgentAdminServer(t)
	if got := navAttention(t, e.h, e.ownerCookie); got.Site != 0 {
		t.Errorf("site = %d, want 0", got.Site)
	}
	if code, _ := navGet(t, e.h, "", "/api/attention"); code != 401 {
		t.Errorf("no session: %d, want 401", code)
	}
}

// navPage gets a page with the cookie and returns the status, the body
// and the Location header.
func navPage(t *testing.T, h http.Handler, cookie, path string) (int, string, string) {
	t.Helper()
	req := httptest.NewRequest("GET", path, nil)
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String(), rec.Header().Get("Location")
}

// TestSiteSettingsAreGated: /site is for admins and owners. A member
// gets the not-allowed page (403) with none of the settings, a signed-out
// visitor goes to sign in.
func TestSiteSettingsAreGated(t *testing.T) {
	e := setupAgentAdminServer(t)

	for name, cookie := range map[string]string{"owner": e.ownerCookie, "admin": e.adminCookie} {
		code, body, _ := navPage(t, e.h, cookie, "/site")
		if code != 200 {
			t.Fatalf("%s: GET /site = %d, want 200", name, code)
		}
		if !strings.Contains(body, `<div id="site-notifications-slot"></div>`) {
			t.Errorf("%s: /site has no empty site-notifications-slot", name)
		}
		if !strings.Contains(body, "Site settings") || !strings.Contains(body, testOrigin) {
			t.Errorf("%s: /site does not show the public URL", name)
		}
	}
	code, body, _ := navPage(t, e.h, e.memberCookie, "/site")
	if code != http.StatusForbidden {
		t.Fatalf("member: GET /site = %d, want 403", code)
	}
	if !strings.Contains(body, "Not allowed") || strings.Contains(body, "site-notifications-slot") || strings.Contains(body, testOrigin+"</span>") {
		t.Errorf("member: the not-allowed page shows settings or lacks its text")
	}
	code, _, loc := navPage(t, e.h, "", "/site")
	if code != http.StatusFound || loc != "/signin?next=/site" {
		t.Errorf("signed out: %d %q, want 302 /signin?next=/site", code, loc)
	}
}

// TestSiteSettingsSummary: the summary shows the settings by name and
// kind only: a webhook's name and format, never its URL; the ntfy server,
// never the topic in its path.
func TestSiteSettingsSummary(t *testing.T) {
	// The webhooks go to a local server: nothing leaves the machine.
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer hookSrv.Close()
	e := setupInactiveServer(t, "", func(cfg map[string]any) {
		cfg["webhooks"] = []map[string]any{
			{"name": "audit-slack", "url": hookSrv.URL + "/services/T0/B0/SECRETHOOK", "format": "slack", "insecure": true},
			{"name": "siem", "url": hookSrv.URL + "/in/SECRETSIEM", "format": "loki", "insecure": true},
		}
		cfg["ntfy"] = map[string]any{"allowed_hosts": []string{"ntfy.example.com"}}
		cfg["policy"].(map[string]any)["agent_inactive_days"] = 30
	})
	code, body, _ := navPage(t, e.h, e.ownerCookie, "/site")
	if code != 200 {
		t.Fatalf("GET /site = %d", code)
	}
	for _, want := range []string{"audit-slack", "(slack)", "siem", "(loki)", "ntfy.example.com", "30 days", testOrigin} {
		if !strings.Contains(body, want) {
			t.Errorf("/site does not show %q", want)
		}
	}
	for _, secret := range []string{"SECRETHOOK", "SECRETSIEM", "SECRETTOPIC", hookSrv.URL, "services/T0"} {
		if strings.Contains(body, secret) {
			t.Errorf("/site shows %q", secret)
		}
	}
	// The slot is the first section of the page.
	slot := strings.Index(body, `id="site-notifications-slot"`)
	cfgCard := strings.Index(body, `id="site-config"`)
	if slot < 0 || cfgCard < 0 || slot > cfgCard {
		t.Errorf("the notifications slot (%d) is not before the server settings (%d)", slot, cfgCard)
	}
}

// TestOldAgentLinksStillWork: /teams/agents/{name} goes to
// /agents/{name} (the query kept); the pages need a session.
func TestOldAgentLinksStillWork(t *testing.T) {
	e := setupInactiveServer(t, "", nil)
	code, _, loc := navPage(t, e.h, e.ownerCookie, "/teams/agents/assistant")
	if code != http.StatusFound || loc != "/agents/assistant" {
		t.Errorf("/teams/agents/assistant: %d %q", code, loc)
	}
	code, _, loc = navPage(t, e.h, e.ownerCookie, "/teams/agents/assistant?inst=enrolled:x")
	if code != http.StatusFound || loc != "/agents/assistant?inst=enrolled:x" {
		t.Errorf("with a query: %d %q", code, loc)
	}
	code, body, _ := navPage(t, e.h, e.ownerCookie, "/agents/assistant")
	if code != 200 || !strings.Contains(body, `id="agent-title"`) {
		t.Errorf("/agents/assistant: %d", code)
	}
	code, _, loc = navPage(t, e.h, "", "/agents/assistant")
	if code != http.StatusFound || loc != "/signin?next=/agents/assistant" {
		t.Errorf("signed out: %d %q", code, loc)
	}
	code, _, loc = navPage(t, e.h, "", "/agents/helper?inst=enrolled:x")
	if code != http.StatusFound || !strings.HasPrefix(loc, "/signin?next=") || !strings.Contains(loc, "inst%3Denrolled") {
		t.Errorf("signed out with a query: %d %q", code, loc)
	}
	code, _, loc = navPage(t, e.h, "", "/agents")
	if code != http.StatusFound || loc != "/signin?next=/agents" {
		t.Errorf("signed out /agents: %d %q", code, loc)
	}
}

// TestMenuHasAgentsAndSiteSettings: the account menu has Your settings
// for everyone and Site settings for owners and admins only.
func TestMenuHasAgentsAndSiteSettings(t *testing.T) {
	e := setupAgentAdminServer(t)
	for who, cookie := range map[string]string{"owner": e.ownerCookie, "member": e.memberCookie} {
		_, body, _ := navPage(t, e.h, cookie, "/")
		header := body[strings.Index(body, `<header class="topbar">`):strings.Index(body, `<nav class="tabbar"`)]
		sidebar := navSidebar(t, body)
		for name, block := range map[string]string{"top bar": header, "sidebar": sidebar} {
			if !strings.Contains(block, `href="/settings">Your settings</a>`) {
				t.Errorf("%s, %s: no Your settings link", who, name)
			}
			hasSite := strings.Contains(block, `href="/site"`)
			if (who == "owner") != hasSite {
				t.Errorf("%s, %s: Site settings link present = %v", who, name, hasSite)
			}
		}
	}
}

// TestSettingsIsYourSettings: an owner's /settings points at Site
// settings; a member's does not.
func TestSettingsIsYourSettings(t *testing.T) {
	e := setupAgentAdminServer(t)
	_, owner, _ := navPage(t, e.h, e.ownerCookie, "/settings")
	if !strings.Contains(owner, `href="/site"`) {
		t.Error("an owner's /settings does not point at Site settings")
	}
	_, member, _ := navPage(t, e.h, e.memberCookie, "/settings")
	if strings.Contains(member, `<a href="/site">`) {
		t.Error("a member is pointed at Site settings")
	}
}

// TestAttentionCountsPeopleAndTargetsChanges: a change to the People
// text and a change to the Targets text count under their own keys, for the
// people who approve that text and have not approved yet.
func TestAttentionCountsPeopleAndTargetsChanges(t *testing.T) {
	e := setupAgentAdminServer(t)
	// bob does not approve anything.
	e.setPolicy(t, strings.Replace(agentAdminPolicyText, `members = ["gracie", "alice", "bob"]`, `members = ["gracie", "alice"]`, 1))

	people, _ := getText(t, e.h, e.ownerCookie, "people")
	code, out := proposeText(t, e.h, e.adminCookie, "people", strings.Replace(people, `team "ops" {`, "team \"ops\" {\n  description = \"x\"", 1), "describe the team")
	if code != 201 {
		t.Fatalf("people proposal: %d %v", code, out)
	}
	targets, _ := getText(t, e.h, e.ownerCookie, "targets")
	code, out = proposeText(t, e.h, e.adminCookie, "targets", "limits {\n  ssh_max_ttl = \"2h\"\n}\n\n"+targets, "longer ssh limit")
	if code != 201 {
		t.Fatalf("targets proposal: %d %v", code, out)
	}
	if got := navAttention(t, e.h, e.ownerCookie); got.People != 1 || got.Targets != 1 || got.Rules != 0 {
		t.Errorf("owner: %+v, want people 1, targets 1, rules 0", got)
	}
	if got := navAttention(t, e.h, e.adminCookie); got.People != 1 || got.Targets != 1 {
		t.Errorf("admin (approver, has not approved): %+v, want people 1, targets 1", got)
	}
	if got := navAttention(t, e.h, e.memberCookie); got.People != 0 || got.Targets != 0 {
		t.Errorf("bob (approves nothing): %+v, want people 0, targets 0", got)
	}
}
