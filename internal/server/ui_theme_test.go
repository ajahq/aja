package server_test

import (
	"context"
	_ "embed"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Tests for the console palette and fonts: the tokens of theme.css, the
// fonts the stylesheet asks for and the theme a reader gets when they have
// chosen nothing.
//
// The checks below read theme.css, take the palettes out of it and compute
// the contrast of the text colours on the backgrounds in Go, serve the
// fonts, and run theme.js in node against a minimal DOM.

// themeFonts are the font files the stylesheet asks for.
var themeFonts = []string{
	"inter-latin-400-normal.woff2",
	"inter-latin-500-normal.woff2",
	"inter-latin-600-normal.woff2",
	"jetbrains-mono-latin-400-normal.woff2",
	"jetbrains-mono-latin-500-normal.woff2",
}

// themeBlock returns the body of the rule with the given selector.
func themeBlock(css, selector string) string {
	i := strings.Index(css, selector+" {")
	if i < 0 {
		return ""
	}
	rest := css[i+len(selector)+1:]
	j := strings.Index(rest, "}")
	if j < 0 {
		return ""
	}
	return rest[:j]
}

// themeTokenRe finds a token declaration ("--color-bg: #0D1117;").
var themeTokenRe = regexp.MustCompile(`(?m)^\s*(--[a-zA-Z0-9_-]+):\s*([^;]+);`)

// themeTokens returns the tokens of a block of theme.css.
func themeTokens(block string) map[string]string {
	out := map[string]string{}
	for _, m := range themeTokenRe.FindAllStringSubmatch(block, -1) {
		out[m[1]] = strings.TrimSpace(m[2])
	}
	return out
}

// themeLuminance returns the relative luminance of a hex colour.
func themeLuminance(hex string) float64 {
	h := strings.TrimPrefix(strings.TrimSpace(hex), "#")
	if len(h) == 3 {
		h = string([]byte{h[0], h[0], h[1], h[1], h[2], h[2]})
	}
	if len(h) < 6 {
		return 0
	}
	weights := [3]float64{0.2126, 0.7152, 0.0722}
	var sum float64
	for i := 0; i < 3; i++ {
		v, err := strconv.ParseUint(h[i*2:i*2+2], 16, 8)
		if err != nil {
			return 0
		}
		c := float64(v) / 255
		if c <= 0.03928 {
			c = c / 12.92
		} else {
			c = math.Pow((c+0.055)/1.055, 2.4)
		}
		sum += weights[i] * c
	}
	return sum
}

// themeContrast returns the contrast ratio of two hex colours.
func themeContrast(a, b string) float64 {
	la, lb := themeLuminance(a), themeLuminance(b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

// TestThemeFontsAreServed: the fonts are served by the server, as
// font/woff2, and are cached for a long time: they change with the look of
// the app, not with every release.
func TestThemeFontsAreServed(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	for _, name := range themeFonts {
		req := httptest.NewRequest("GET", "/static/fonts/"+name, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("GET /static/fonts/%s: status = %d, want 200", name, rec.Code)
			continue
		}
		if ct := rec.Result().Header.Get("Content-Type"); ct != "font/woff2" {
			t.Errorf("GET /static/fonts/%s: Content-Type = %q, want font/woff2", name, ct)
		}
		body, _ := io.ReadAll(rec.Body)
		if len(body) == 0 {
			t.Errorf("GET /static/fonts/%s: empty body", name)
			continue
		}
		if string(body[:4]) != "wOF2" {
			t.Errorf("GET /static/fonts/%s: the body is not a woff2 file", name)
		}
		cache := rec.Result().Header.Get("Cache-Control")
		if !strings.Contains(cache, "max-age=31536000") {
			t.Errorf("GET /static/fonts/%s: Cache-Control = %q, want a long cache", name, cache)
		}
	}
}

// TestThemeUnknownFontIsNotFound: nothing else of the fonts folder is
// served: an unknown file, a licence or a path in a subfolder is a 404.
func TestThemeUnknownFontIsNotFound(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	for _, path := range []string{
		"/static/fonts/nope.woff2",
		"/static/fonts/OFL-Inter.txt",
		"/static/fonts/",
		"/static/fonts/sub/inter-latin-400-normal.woff2",
	} {
		req := httptest.NewRequest("GET", path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s: status = %d, want 404", path, rec.Code)
		}
	}
	// A path that climbs out of the folder serves no file of it.
	req := httptest.NewRequest("GET", "/static/fonts/../theme.css", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusOK {
		t.Error("GET /static/fonts/../theme.css: the file was served")
	}
}

// TestThemeContrast: the text of the console is readable on the page and
// on the cards, in both themes: the contrast of the text, the muted text
// and the accent is at least 4.5:1 (WCAG AA), and so is the contrast of the
// state colours.
func TestThemeContrast(t *testing.T) {
	t.Parallel()
	themes := []struct {
		name  string
		block string
	}{
		{"the dark theme", ":root"},
		{"the light theme", `:root[data-theme="light"]`},
	}
	pairs := [][2]string{
		{"--color-text", "--color-bg"},
		{"--color-text", "--color-surface"},
		{"--color-text-muted", "--color-bg"},
		{"--color-text-muted", "--color-surface"},
		{"--color-accent", "--color-bg"},
		{"--color-accent", "--color-surface"},
		{"--color-success", "--color-bg"},
		{"--color-success", "--color-surface"},
		{"--color-warning", "--color-bg"},
		{"--color-warning", "--color-surface"},
		{"--color-danger", "--color-bg"},
		{"--color-danger", "--color-surface"},
	}
	for _, theme := range themes {
		block := themeBlock(srcThemeCSS, theme.block)
		if block == "" {
			t.Errorf("theme.css: no %s block", theme.name)
			continue
		}
		tokens := themeTokens(block)
		for _, pair := range pairs {
			fg, ok := tokens[pair[0]]
			if !ok {
				t.Errorf("theme.css: %s is not defined in %s", pair[0], theme.name)
				continue
			}
			bg, ok := tokens[pair[1]]
			if !ok {
				t.Errorf("theme.css: %s is not defined in %s", pair[1], theme.name)
				continue
			}
			ratio := themeContrast(fg, bg)
			if ratio < 4.5 {
				t.Errorf("theme.css: %s (%s) on %s (%s) in %s: contrast %.2f:1, want at least 4.5:1",
					pair[0], fg, pair[1], bg, theme.name, ratio)
			}
		}
	}
}

// themeDOM is the minimal DOM the theme scripts need: the html element,
// the theme radios of the Appearance panel and a localStorage that holds
// the stored theme.
const themeDOM = `
const store = {};
const ls = {
  getItem: (k) => (k in store ? store[k] : null),
  setItem: (k, v) => { store[k] = String(v); },
  removeItem: (k) => { delete store[k]; },
};
const radios = ["system", "light", "dark"].map((value) => ({ value, checked: false, on: null }));
radios.forEach((r) => {
  r.addEventListener = (ev, fn) => { r.on = fn; };
});
const html = {
  attrs: {},
  setAttribute(k, v) { this.attrs[k] = v; },
  removeAttribute(k) { delete this.attrs[k]; },
};
const meta = { getAttribute: () => "", setAttribute: () => {} };
globalThis.document = {
  documentElement: html,
  readyState: "complete",
  addEventListener: () => {},
  querySelector: (sel) => (sel === 'meta[name="theme-color"]' ? meta : null),
  querySelectorAll: (sel) => (sel === 'input[name="theme"][type="radio"]' ? radios : []),
};
globalThis.localStorage = ls;
globalThis.window = { addEventListener: () => {}, location: { hash: "" } };
`

// themeNode runs the given source in node and returns the stdout.
func themeNode(t *testing.T, source string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "--input-type=module", "-")
	cmd.Stdin = strings.NewReader(source)
	var out, errb strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("node failed: %v\nstdout:\n%s\nstderr:\n%s", err, out.String(), errb.String())
	}
	return out.String()
}

// themeThemeRun runs the real theme.js in node against the minimal DOM,
// with the given stored theme, and returns the theme the html element
// carries afterwards and what the store holds. When navJS is not empty,
// nav.js runs as well and the radio with the given value is clicked.
func themeThemeRun(t *testing.T, themeJS, navJS, seed, click string) (string, string) {
	t.Helper()
	source := themeDOM + "\n"
	if seed != "" {
		source += "store[\"aja-theme\"] = " + seed + ";\n"
	}
	source += themeJS + "\n"
	if navJS != "" {
		source += navJS + "\ninitTheme();\n"
	}
	if click != "" {
		source += `
const radio = radios.find((r) => r.value === "` + click + `");
radio.checked = true;
radio.on("change", radio);
`
	}
	source += `
console.log(html.attrs["data-theme"] || "<none>");
console.log(store["aja-theme"] === undefined ? "<absent>" : store["aja-theme"]);
`
	out := strings.Split(strings.TrimSpace(themeNode(t, source)), "\n")
	if len(out) != 2 {
		t.Fatalf("node printed %q, want the theme and the stored theme", out)
	}
	return out[0], out[1]
}

// TestThemeDarkByDefault: a reader who has chosen nothing gets the dark
// theme, whatever their system asks for; a reader who has chosen Light
// gets the light theme.
func TestThemeDarkByDefault(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not on PATH")
	}
	env := setupServer(t)
	h := env.srv.Routes()
	themeJS := fetchStaticBody(t, h, "/static/theme.js")

	cases := []struct {
		seed  string
		theme string
	}{
		{"", "dark"},
		{`"light"`, "light"},
		{`"dark"`, "dark"},
		{`"system"`, "system"},
	}
	for _, c := range cases {
		theme, stored := themeThemeRun(t, themeJS, "", c.seed, "")
		if theme != c.theme {
			t.Errorf("the stored theme %s: the page is %q, want %q", c.seed, theme, c.theme)
		}
		if c.seed != "" && stored != strings.Trim(c.seed, `"`) {
			t.Errorf("the stored theme %s: the store holds %q, want the choice to survive", c.seed, stored)
		}
	}
}

// TestThemeChoosingLightPersists: the reader chooses Light in Settings
// and the choice survives the next page load.
func TestThemeChoosingLightPersists(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not on PATH")
	}
	env := setupServer(t)
	h := env.srv.Routes()
	themeJS := fetchStaticBody(t, h, "/static/theme.js")
	navJS := fetchStaticBody(t, h, "/static/nav.js")

	theme, stored := themeThemeRun(t, themeJS, navJS, `"dark"`, "light")
	if theme != "light" {
		t.Errorf("choosing Light: the page is %q, want light", theme)
	}
	if stored != "light" {
		t.Errorf("choosing Light: the store holds %q, want light", stored)
	}
	// The next page load: the choice is still there.
	theme, stored = themeThemeRun(t, themeJS, "", `"`+stored+`"`, "")
	if theme != "light" {
		t.Errorf("the next page load: the page is %q, want light", theme)
	}
	if stored != "light" {
		t.Errorf("the next page load: the store holds %q, want light", stored)
	}
}

// The readable light theme: the light tokens keep the text and the accent at
// a readable contrast, the page carries the Inter font, and the skip link
// lands on a main element that takes the focus.

// lightTokenRe finds a token declaration ("--color-bg: #0D1117;").
var lightTokenRe = regexp.MustCompile(`(?m)^\s*(--[a-zA-Z0-9_-]+):\s*([^;]+);`)

// lightTokens returns the tokens of a block of theme.css.
func lightTokens(block string) map[string]string {
	out := map[string]string{}
	for _, m := range lightTokenRe.FindAllStringSubmatch(block, -1) {
		out[m[1]] = strings.TrimSpace(m[2])
	}
	return out
}

// lightContrast returns the contrast ratio of two hex colours.
func lightContrast(a, b string) float64 {
	la, lb := themeLuminance(a), themeLuminance(b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

// lightCheckContrast asserts that every foreground token keeps a
// contrast of at least 4.5:1 on every surface token that exists in the
// theme.
func lightCheckContrast(t *testing.T, name string, tokens map[string]string, foregrounds []string) {
	t.Helper()
	surfaces := []string{"--color-bg", "--color-surface", "--color-surface-raised"}
	for _, fgName := range foregrounds {
		fg, ok := tokens[fgName]
		if !ok {
			t.Errorf("%s: %s is not defined", name, fgName)
			continue
		}
		for _, bgName := range surfaces {
			bg, ok := tokens[bgName]
			if !ok {
				continue
			}
			ratio := lightContrast(fg, bg)
			if ratio < 4.5 {
				t.Errorf("%s: %s (%s) on %s (%s): contrast %.2f:1, want at least 4.5:1",
					name, fgName, fg, bgName, bg, ratio)
			}
		}
	}
}

// TestLightThemeContrast: the text and the accent of every theme
// are readable on every surface the page has, and the on-accent colour is
// readable on the accent.
func TestLightThemeContrast(t *testing.T) {
	t.Parallel()
	themes := []struct {
		name  string
		block string
	}{
		{"the default dark theme", ":root"},
		{"the light theme", `:root[data-theme="light"]`},
		{"the chosen dark theme", `:root[data-theme="dark"]`},
	}
	for _, theme := range themes {
		block := themeBlock(srcThemeCSS, theme.block)
		if block == "" {
			t.Fatalf("theme.css: no %s block (%q)", theme.name, theme.block)
		}
		tokens := lightTokens(block)
		lightCheckContrast(t, theme.name, tokens, []string{
			"--color-text",
			"--color-text-muted",
			"--color-text-faint",
			"--color-accent",
		})
		// The on-accent colour is the text on the accent button.
		onAccent, ok := tokens["--color-on-accent"]
		if !ok {
			t.Errorf("%s: --color-on-accent is not defined", theme.name)
			continue
		}
		accent, ok := tokens["--color-accent"]
		if !ok {
			t.Errorf("%s: --color-accent is not defined", theme.name)
			continue
		}
		ratio := lightContrast(onAccent, accent)
		if ratio < 4.5 {
			t.Errorf("%s: --color-on-accent (%s) on --color-accent (%s): contrast %.2f:1, want at least 4.5:1",
				theme.name, onAccent, accent, ratio)
		}
	}
}

// Tests for the chosen theme is applied before the page paints.
//
// The theme is stored in localStorage under "aja-theme" and applied by
// theme.js, which is loaded synchronously in <head>, before the stylesheet.
// Without it, every page (the sign-in page included) first paints with the
// system theme and then switches to the chosen one.

// themeScriptTag is the script tag the layout must carry for theme.js.
const themeScriptTag = `<script src="/static/theme.js"></script>`

// TestThemeScriptLoadedBeforeStylesheet: every page loads theme.js
// synchronously in <head>, before the stylesheet: the first paint already
// uses the chosen theme, so the sign-in page no longer flips from the system
// theme to the chosen one.
func TestThemeScriptLoadedBeforeStylesheet(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	cookie := signinWithSession(t, env, h)

	cases := []struct {
		path     string
		signedIn bool
	}{
		{"/signin", false},
		{"/", true},
		{"/settings", true},
	}
	for _, c := range cases {
		session := ""
		if c.signedIn {
			session = cookie
		}
		code, body := rolesGetPage(t, h, c.path, session)
		if code != http.StatusOK {
			t.Fatalf("GET %s: status = %d, want 200", c.path, code)
		}
		themeAt := strings.Index(body, themeScriptTag)
		if themeAt < 0 {
			t.Errorf("GET %s: page does not load %s", c.path, themeScriptTag)
			continue
		}
		cssAt := strings.Index(body, "/static/app.css")
		if cssAt < 0 {
			t.Errorf("GET %s: page does not load the stylesheet", c.path)
			continue
		}
		if themeAt > cssAt {
			t.Errorf("GET %s: theme.js is loaded after the stylesheet: it must run before the first paint", c.path)
		}
		// The script must not be deferred: a deferred script runs after the
		// document is parsed, too late for the first paint.
		tag := regexp.MustCompile(`(?s)<script[^>]*theme\.js[^>]*>`).FindString(body)
		if strings.Contains(tag, "defer") || strings.Contains(tag, "async") {
			t.Errorf("GET %s: the theme script is deferred or async: %s", c.path, tag)
		}
	}
}

// Tests for the account menu (order, no theme buttons), the Appearance tab
// in Settings (theme radios) and the docs link to the agent skill.

// uimenuDOM is the minimal DOM the theme scripts need: the html element,
// the three theme radios of the Appearance panel and a localStorage that
// seeds the stored theme. The test reads back the store and the html
// element's data-theme attribute after the scripts run.
const uimenuDOM = `
const store = {};
const ls = {
  getItem: (k) => (k in store ? store[k] : null),
  setItem: (k, v) => { store[k] = String(v); },
  removeItem: (k) => { delete store[k]; },
};
const radios = [
  { value: "system", checked: false, on: null },
  { value: "light", checked: false, on: null },
  { value: "dark", checked: false, on: null },
];
radios.forEach((r) => {
  r.addEventListener = (ev, fn) => { r.on = fn; };
});
const html = {
  attrs: {},
  setAttribute(k, v) { this.attrs[k] = v; },
  removeAttribute(k) { delete this.attrs[k]; },
};
const meta = {
  getAttribute: () => "",
  setAttribute: (k, v) => {},
};
globalThis.document = {
  documentElement: html,
  readyState: "complete",
  addEventListener: () => {},
  querySelector: (sel) => {
    if (sel === 'meta[name="theme-color"]') return meta;
    return null;
  },
  querySelectorAll: (sel) => {
    if (sel === 'input[name="theme"][type="radio"]') return radios;
    return [];
  },
};
globalThis.localStorage = ls;
globalThis.window = { THEME_KEY: "aja-theme", addEventListener: () => {}, location: { hash: "" } };
globalThis.location = { hash: "" };
globalThis.history = { replaceState: () => {} };
globalThis.fetch = () => Promise.reject(new Error("no fetch in test"));
`

// uimenuRun seeds the stored theme ("" for none), runs the real theme.js
// and nav.js, applies the stored theme, optionally clicks a radio (value
// ""), and returns the resulting "data-theme" attribute and the store
// contents as a single line.
func uimenuRun(t *testing.T, themeJS, navJS, seed, click string) string {
	t.Helper()
	source := uimenuDOM + "\n"
	if seed != "" {
		source += "store[\"aja-theme\"] = " + seed + ";\n\n"
	}
	source += themeJS + "\n" + navJS + "\n"
	source += `
// nav.js registers its DOMContentLoaded listeners; the mock document's
// addEventListener is a no-op, so run initTheme explicitly.
initTheme();
`
	if click != "" {
		source += `
const r = radios.find((x) => x.value === "` + click + `");
r.checked = true;
r.on("change", r);
`
	}
	source += `
const t = html.attrs["data-theme"] || "";
const k = store["aja-theme"] === undefined ? "<absent>" : store["aja-theme"];
console.log("data-theme=" + t + " stored=" + k);
`
	return themeNode(t, source)
}

// TestAppearanceThemeNodeRun: the real theme.js + nav.js, run in node
// against a minimal DOM, apply the stored theme and persist a radio change
// under the same key ("aja-theme") as the old menu buttons did.
func TestAppearanceThemeNodeRun(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not on PATH")
	}
	env := setupServer(t)
	h := env.srv.Routes()
	themeJS := fetchStaticBody(t, h, "/static/theme.js")
	navJS := fetchStaticBody(t, h, "/static/nav.js")

	// The stored theme is applied on load.
	out := uimenuRun(t, themeJS, navJS, `"dark"`, "")
	if !strings.Contains(out, "data-theme=dark") || !strings.Contains(out, "stored=dark") {
		t.Errorf("the stored theme is not applied on load: %q", out)
	}

	// Choosing Light persists under "aja-theme".
	out = uimenuRun(t, themeJS, navJS, `"dark"`, "light")
	if !strings.Contains(out, "data-theme=light") || !strings.Contains(out, "stored=light") {
		t.Errorf("choosing Light does not apply and persist under aja-theme: %q", out)
	}

	// Choosing System removes the key (the system theme is the default,
	// stored by absence, exactly as the menu buttons did).
	out = uimenuRun(t, themeJS, navJS, `"light"`, "system")
	if !strings.Contains(out, "data-theme=") || !strings.Contains(out, "stored=<absent>") {
		t.Errorf("choosing System does not clear the key: %q", out)
	}

	// No stored choice means the system theme (no data-theme attribute).
	out = uimenuRun(t, themeJS, navJS, "", "")
	if !strings.Contains(out, "stored=<absent>") {
		t.Errorf("no stored choice does not fall back to the system theme: %q", out)
	}
}
