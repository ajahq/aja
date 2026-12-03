package server_test

import (
	_ "embed"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The design tokens live in their own file.
//
// The palette, the fonts and the sizes moved from the top of app.css to
// static/theme.css: that file is the one to edit for a new look, and
// app.css keeps the rules that use the tokens with var(--token). The
// tests below check that the split happened, that every token a rule
// uses is defined in theme.css, that the pages load the tokens before
// the rules, and that the tokens carry the values of the console palette.

// cssWithoutComments returns the CSS without its /* … */ comments: the
// checks below are about the rules and the tokens, not about the prose.
var cssCommentRe = regexp.MustCompile(`(?s)/\*.*?\*/`)

func cssWithoutComments(css string) string {
	return cssCommentRe.ReplaceAllString(css, "")
}

// cssTokenDeclRe finds a custom property declaration anywhere on a
// line ("--token:"), not only at the start of one.
var cssTokenDeclRe = regexp.MustCompile(`--[a-zA-Z0-9_-]+\s*:`)

// TestCSSAppCSSDeclaresNoCustomProperty: app.css declares no custom
// property at all, not even in the middle of a line: every token it
// uses is defined in theme.css.
func TestCSSAppCSSDeclaresNoCustomProperty(t *testing.T) {
	t.Parallel()
	code := cssWithoutComments(srcAppCSS)
	for _, m := range cssTokenDeclRe.FindAllString(code, -1) {
		t.Errorf("app.css: declares a custom property: %q (the tokens live in theme.css)", m)
	}
}

// The colours come from the tokens.
//
// A new palette in static/theme.css must recolour the whole app, so no
// colour is written in app.css: every colour is a var(--token), and the
// tokens live in theme.css — in the light block and in the two dark ones
// (the media query and the chosen theme). The dark overrides that
// hard-coded a dark colour in app.css are gone, and the toast and the
// skeleton sections exist once each.
//
// The checks below read the stylesheets (static checks): they look at the
// rules, not at the prose, so the comments may talk about colours.

// cssTokenValue returns the value of a custom property in a block of
// theme.css ("--color-bg: #f4f5f2" gives "#f4f5f2"), or "" when the block does
// not define it.
func cssTokenValue(block, name string) string {
	for _, line := range strings.Split(block, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, name+":") {
			continue
		}
		return strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(line, name+":")), ";")
	}
	return ""
}

// The blocks of theme.css: the default (the dark theme), the light theme
// a reader chooses, the dark theme a reader chooses and the system theme.
const (
	cssDefaultSel   = ":root"
	cssLightSel     = `:root[data-theme="light"]`
	cssDarkThemeSel = `:root[data-theme="dark"]`
	cssSystemSel    = `:root[data-theme="system"]`
)

// TestCSSAppCSSHasNoThemeSelector: app.css does not know about the
// themes: no [data-theme] selector and no prefers-color-scheme query.
// The dark colours live in the dark blocks of theme.css.
func TestCSSAppCSSHasNoThemeSelector(t *testing.T) {
	t.Parallel()
	if strings.Contains(srcAppCSS, "data-theme") {
		t.Error("app.css: a [data-theme] selector: the dark colours live in theme.css")
	}
	if strings.Contains(srcAppCSS, "prefers-color-scheme") {
		t.Error("app.css: a prefers-color-scheme query: the dark colours live in theme.css")
	}
}

// TestCSSColourTokensAreInEveryBlock: the tokens that carry the
// colours of app.css are defined in every block of theme.css, so every
// theme has them.
func TestCSSColourTokensAreInEveryBlock(t *testing.T) {
	t.Parallel()
	blocks := map[string]string{
		"the default (dark)": themeBlock(srcThemeCSS, cssDefaultSel),
		"the light theme":    themeBlock(srcThemeCSS, cssLightSel),
		"the dark theme":     themeBlock(srcThemeCSS, cssDarkThemeSel),
		"the system theme":   themeBlock(srcThemeCSS, cssSystemSel),
	}
	for _, name := range []string{
		"--color-bg", "--color-surface", "--color-surface-raised", "--color-text",
		"--color-text-muted", "--color-border", "--color-accent", "--color-on-accent",
		"--color-risk-low", "--color-risk-med", "--color-risk-high", "--color-success",
		"--color-warning", "--color-danger", "--color-accent-overlay",
		"--color-diff-add-bg", "--color-diff-del-bg", "--color-text-faint",
		"--color-accent-hover", "--color-focus",
	} {
		for where, block := range blocks {
			if cssTokenValue(block, name) == "" {
				t.Errorf("theme.css: %s is not defined in %s", name, where)
			}
		}
	}
}

// The three stylesheets have one job each: theme.css holds the tokens,
// base.css the plain elements, app.css (and docs.css) the components.
// The cascade layers keep that order whatever the specificity, and the
// checks below keep it that way: no colour and no px font size is written
// outside theme.css, base.css holds the plain elements only, every rule of
// app.css and docs.css lives in a layer, and every page loads the
// stylesheets in the order the layers need.

// The stylesheets, in the order the pages load them.
var cssGuardStylesheets = []string{"theme.css", "base.css", "app.css"}

// cssGuardCommentRe finds a /* … */ comment.
var cssGuardCommentRe = regexp.MustCompile(`(?s)/\*.*?\*/`)

// cssGuardStripComments returns the CSS without its comments: the checks
// below are about the rules, not about the prose.
func cssGuardStripComments(css string) string {
	return cssGuardCommentRe.ReplaceAllString(css, " ")
}

// cssGuardHexRe finds a hex colour (#abc, #aabbcc, #aabbccdd).
var cssGuardHexRe = regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b`)

// cssGuardFuncRe finds a colour function (rgb(), rgba(), hsl(), …).
var cssGuardFuncRe = regexp.MustCompile(`(?i)\b(?:rgb|rgba|hsl|hsla|hwb|lab|lch|oklab|oklch|color)\(`)

// cssGuardNamedColours are the CSS colour keywords. The keywords that are
// not colours (transparent, currentColor, inherit) are not in the list.
const cssGuardNamedColours = `aliceblue antiquewhite aqua aquamarine azure beige bisque black blanchedalmond blue ` +
	`blueviolet brown burlywood cadetblue chartreuse chocolate coral cornflowerblue cornsilk crimson cyan ` +
	`darkblue darkcyan darkgoldenrod darkgray darkgreen darkgrey darkkhaki darkmagenta darkolivegreen ` +
	`darkorange darkorchid darkred darksalmon darkseagreen darkslateblue darkslategray darkslategrey ` +
	`darkturquoise darkviolet deeppink deepskyblue dimgray dimgrey dodgerblue firebrick floralwhite ` +
	`forestgreen fuchsia gainsboro ghostwhite gold goldenrod gray green greenyellow grey honeydew hotpink ` +
	`indianred indigo ivory khaki lavender lavenderblush lawngreen lemonchiffon lightblue lightcoral ` +
	`lightcyan lightgoldenrodyellow lightgray lightgreen lightgrey lightpink lightsalmon lightseagreen ` +
	`lightskyblue lightslategray lightslategrey lightsteelblue lightyellow lime limegreen linen magenta ` +
	`maroon mediumaquamarine mediumblue mediumorchid mediumpurple mediumseagreen mediumslateblue ` +
	`mediumspringgreen mediumturquoise mediumvioletred midnightblue mintcream mistyrose moccasin ` +
	`navajowhite navy oldlace olive olivedrab orange orangered orchid palegoldenrod palegreen ` +
	`paleturquoise palevioletred papayawhip peachpuff peru pink plum powderblue purple rebeccapurple red ` +
	`rosybrown royalblue saddlebrown salmon sandybrown seagreen seashell sienna silver skyblue slateblue ` +
	`slategray slategrey snow springgreen steelblue tan teal thistle tomato turquoise violet wheat white ` +
	`whitesmoke yellow yellowgreen`

// cssGuardNamedRe finds a named colour.
var cssGuardNamedRe = regexp.MustCompile(`(?i)\b(?:` + strings.ReplaceAll(cssGuardNamedColours, " ", "|") + `)\b`)

// cssGuardPxRe finds a px length.
var cssGuardPxRe = regexp.MustCompile(`\d+(\.\d+)?px\b`)

// cssGuardRule is a style rule of a stylesheet: its selector, the layers
// it sits in and its body.
type cssGuardRule struct {
	selector string
	layers   []string
	body     string
}

// cssGuardParse returns every style rule of the stylesheet. The steps of a
// @keyframes block are not style rules, so they are left out.
func cssGuardParse(css string) []cssGuardRule {
	return cssGuardBlock(cssGuardStripComments(css), nil)
}

// cssGuardBlock parses the content of a block and returns the style rules
// it holds. The layers are the layers the block sits in.
func cssGuardBlock(content string, layers []string) []cssGuardRule {
	var out []cssGuardRule
	i := 0
	for i < len(content) {
		j := strings.IndexAny(content[i:], "{;")
		if j < 0 {
			break
		}
		prelude := strings.TrimSpace(content[i : i+j])
		i += j
		if content[i] == ';' {
			// An at-rule without a block: the layer statement
			// ("@layer reset, base;") or an import.
			i++
			continue
		}
		body, next := cssGuardBody(content, i)
		switch {
		case strings.HasPrefix(prelude, "@layer"):
			name := strings.TrimSpace(strings.TrimPrefix(prelude, "@layer"))
			out = append(out, cssGuardBlock(body, append(append([]string{}, layers...), name))...)
		case strings.HasPrefix(prelude, "@keyframes"):
			// The steps of the animation, not style rules.
		case strings.HasPrefix(prelude, "@"):
			// A media query or another at-rule: the rules inside keep
			// the layers of the block they sit in.
			out = append(out, cssGuardBlock(body, layers)...)
		default:
			out = append(out, cssGuardRule{selector: prelude, layers: layers, body: body})
		}
		i = next
	}
	return out
}

// cssGuardBody returns the content of the block whose opening brace is at
// index i, and the index just after its closing brace.
func cssGuardBody(content string, i int) (string, int) {
	depth := 0
	var quote byte
	for j := i; j < len(content); j++ {
		c := content[j]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return content[i+1 : j], j + 1
			}
		}
	}
	return content[i+1:], len(content)
}

// cssGuardDeclarations returns the property and the value of every
// declaration of a rule body.
func cssGuardDeclarations(body string) [][2]string {
	var out [][2]string
	for _, decl := range strings.Split(body, ";") {
		i := strings.Index(decl, ":")
		if i < 0 {
			continue
		}
		property := strings.TrimSpace(decl[:i])
		value := strings.TrimSpace(decl[i+1:])
		if property == "" || value == "" {
			continue
		}
		out = append(out, [2]string{property, value})
	}
	return out
}

// TestCSSGuardNoColourLiteral: no colour and no px font size is written
// in base.css, app.css or docs.css. Every colour is a var(--token) and
// every font size a var(--text-*), so a new palette in theme.css changes
// the look of the whole app.
//
// The check runs on the stylesheets without their comments: a colour named
// in a comment is prose. A hex colour or a colour function is looked for
// in the whole file; a named colour is looked for in the value of a
// declaration, because the name of a property ("white-space") is not a
// colour.
func TestCSSGuardNoColourLiteral(t *testing.T) {
	t.Parallel()
	for _, sheet := range []struct {
		name string
		css  string
	}{
		{"base.css", srcBaseCSS},
		{"app.css", srcAppCSS},
		{"docs.css", srcDocsCSS},
	} {
		code := cssGuardStripComments(sheet.css)
		if m := cssGuardHexRe.FindString(code); m != "" {
			t.Errorf("%s: the colour %s: use a var(--token) instead", sheet.name, m)
		}
		if m := cssGuardFuncRe.FindString(code); m != "" {
			t.Errorf("%s: the colour %s: use a var(--token) instead", sheet.name, m)
		}
		values := 0
		for _, rule := range cssGuardParse(sheet.css) {
			for _, decl := range cssGuardDeclarations(rule.body) {
				values++
				if m := cssGuardNamedRe.FindString(decl[1]); m != "" {
					t.Errorf("%s: the colour %q in %q: use a var(--token) instead", sheet.name, m, decl[1])
				}
				if decl[0] == "font-size" || decl[0] == "font" {
					if m := cssGuardPxRe.FindString(decl[1]); m != "" {
						t.Errorf("%s: the font size %s: use a var(--text-*) instead", sheet.name, m)
					}
				}
			}
		}
		if values == 0 {
			t.Errorf("%s: no declaration found: the check is not testing anything", sheet.name)
		}
	}
}

// TestCSSGuardRulesAreInLayers: every rule of app.css and docs.css sits in
// a layer. A rule outside a layer would win over the layers that come
// before it, whatever the specificity.
func TestCSSGuardRulesAreInLayers(t *testing.T) {
	t.Parallel()
	for _, sheet := range []struct {
		name   string
		css    string
		layers []string
	}{
		{"app.css", srcAppCSS, []string{"components", "utilities"}},
		{"docs.css", srcDocsCSS, []string{"components"}},
	} {
		rules := cssGuardParse(sheet.css)
		if len(rules) == 0 {
			t.Errorf("%s: no rule found: the check is not testing anything", sheet.name)
			continue
		}
		for _, rule := range rules {
			if len(rule.layers) == 0 {
				t.Errorf("%s: the rule %q is outside a layer: it would win over the layers before it", sheet.name, rule.selector)
				continue
			}
			known := false
			for _, layer := range rule.layers {
				for _, want := range sheet.layers {
					if layer == want {
						known = true
					}
				}
			}
			if !known {
				t.Errorf("%s: the rule %q is in the layer %v, want one of %v", sheet.name, rule.selector, rule.layers, sheet.layers)
			}
		}
	}
}

// cssGuardLinkRe finds a stylesheet link of a page.
var cssGuardLinkRe = regexp.MustCompile(`<link[^>]*href="/static/([a-z]+)\.css"[^>]*>`)

// cssGuardLinks returns the position of the first link of every
// stylesheet the page loads.
func cssGuardLinks(body string) map[string]int {
	links := map[string]int{}
	for _, m := range cssGuardLinkRe.FindAllStringSubmatchIndex(body, -1) {
		name := body[m[2]:m[3]] + ".css"
		if _, ok := links[name]; !ok {
			links[name] = m[0]
		}
	}
	return links
}

// cssGuardGet fetches a page and follows the redirects (the People page
// redirects to the Teams page). It returns the status code and the body of
// the page it ends at.
func cssGuardGet(t *testing.T, h http.Handler, path, cookie string) (int, string) {
	t.Helper()
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest("GET", path, nil)
		if cookie != "" {
			req.Header.Set("Cookie", "aja_session="+cookie)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusFound && rec.Code != http.StatusMovedPermanently {
			body, _ := io.ReadAll(rec.Body)
			return rec.Code, string(body)
		}
		next := rec.Header().Get("Location")
		if next == "" {
			return rec.Code, ""
		}
		path = next
	}
	return 0, ""
}

// TestCSSGuardPagesLinkTheStylesheetsInOrder: every page loads the tokens
// first, then the plain elements, then the components: the layers are
// named in that order, so the stylesheets have to be loaded in it too.
func TestCSSGuardPagesLinkTheStylesheetsInOrder(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	cookie := signinWithSession(t, env, h)

	cases := []struct {
		path   string
		cookie string
		docs   bool
	}{
		{"/", cookie, false},                // the inbox
		{"/r/req_css_guard", cookie, false}, // the request page
		{"/targets", cookie, false},         // the targets
		{"/people", cookie, false},          // the people (on the Teams page)
		{"/rules", cookie, false},           // the rules
		{"/history", cookie, false},         // the audit
		{"/docs", "", true},                 // the documentation
	}
	for _, c := range cases {
		code, body := cssGuardGet(t, h, c.path, c.cookie)
		if code != http.StatusOK {
			t.Errorf("GET %s: status = %d, want 200", c.path, code)
			continue
		}
		links := cssGuardLinks(body)
		for _, name := range cssGuardStylesheets {
			if _, ok := links[name]; !ok {
				t.Errorf("GET %s: the page does not load /static/%s", c.path, name)
			}
		}
		for i := 1; i < len(cssGuardStylesheets); i++ {
			before, after := cssGuardStylesheets[i-1], cssGuardStylesheets[i]
			if links[before] == 0 && links[after] == 0 {
				continue
			}
			if links[before] > links[after] {
				t.Errorf("GET %s: %s is loaded after %s: the layers would come in the wrong order", c.path, after, before)
			}
		}
		if !c.docs {
			continue
		}
		// The documentation has its own stylesheet, and it comes last.
		if _, ok := links["docs.css"]; !ok {
			t.Errorf("GET %s: the page does not load /static/docs.css", c.path)
			continue
		}
		if links["docs.css"] < links["app.css"] {
			t.Errorf("GET %s: docs.css is loaded before app.css: the documentation styles would lose", c.path)
		}
	}
}

// cssGuardTokenUseRe finds a var(--token) use.
var cssGuardTokenUseRe = regexp.MustCompile(`var\(--([a-zA-Z0-9_-]+)`)

// cssGuardTokenDefRe finds a custom property definition.
var cssGuardTokenDefRe = regexp.MustCompile(`(?m)^\s*--([a-zA-Z0-9_-]+)\s*:`)

// cssGuardThemeSelectors are the selectors theme.css may use: the default
// (the dark theme), the light theme, the dark theme and the system theme
// the reader chose.
var cssGuardThemeSelectors = map[string]bool{
	":root":                      true,
	`:root[data-theme="light"]`:  true,
	`:root[data-theme="dark"]`:   true,
	`:root[data-theme="system"]`: true,
}

// cssGuardFontFaceRe finds an @font-face rule.
var cssGuardFontFaceRe = regexp.MustCompile(`(?s)@font-face\s*\{(.*?)\}`)

// TestCSSGuardEveryTokenUsedIsDefined: every token the stylesheets read is
// defined in theme.css, so no rule reads a token that does not exist.
func TestCSSGuardEveryTokenUsedIsDefined(t *testing.T) {
	t.Parallel()
	defined := map[string]bool{}
	for _, m := range cssGuardTokenDefRe.FindAllStringSubmatch(cssGuardStripComments(srcThemeCSS), -1) {
		defined[m[1]] = true
	}
	if len(defined) == 0 {
		t.Fatal("theme.css: no token found: the check is not testing anything")
	}
	used := map[string]string{}
	for _, sheet := range []struct {
		name string
		css  string
	}{
		{"base.css", srcBaseCSS},
		{"app.css", srcAppCSS},
		{"docs.css", srcDocsCSS},
	} {
		for _, m := range cssGuardTokenUseRe.FindAllStringSubmatch(cssGuardStripComments(sheet.css), -1) {
			used[m[1]] = sheet.name
		}
	}
	if len(used) == 0 {
		t.Fatal("no token is used: the check is not testing anything")
	}
	for name, sheet := range used {
		if !defined[name] {
			t.Errorf("theme.css does not define --%s, but %s uses it", name, sheet)
		}
	}
}

// TestCSSGuardThemeCSSHoldsOnlyTokens: theme.css holds the tokens and
// nothing else. A rule of its own would win over the stylesheets that
// follow it, whatever the specificity, and a colour written in it would
// not change with the theme.
func TestCSSGuardThemeCSSHoldsOnlyTokens(t *testing.T) {
	t.Parallel()
	rules := cssGuardParse(srcThemeCSS)
	if len(rules) == 0 {
		t.Fatal("theme.css: no rule found: the check is not testing anything")
	}
	for _, rule := range rules {
		if !cssGuardThemeSelectors[rule.selector] {
			t.Errorf("theme.css: the rule %q: theme.css holds the tokens only", rule.selector)
		}
		decls := cssGuardDeclarations(rule.body)
		if len(decls) == 0 {
			t.Errorf("theme.css: the rule %q holds no token", rule.selector)
		}
		for _, decl := range decls {
			if strings.HasPrefix(decl[0], "--") || decl[0] == "color-scheme" {
				continue
			}
			t.Errorf("theme.css: the declaration %q: theme.css holds the tokens only",
				decl[0]+": "+decl[1])
		}
	}
	// The at-rules of theme.css are the @font-face rules of the fonts, the
	// media query of the system theme, the touch screens and the forced
	// colours.
	code := cssGuardStripComments(srcThemeCSS)
	fontFaces := strings.Count(code, "@font-face")
	if n := strings.Count(code, "@") - fontFaces; n != 3 ||
		!strings.Contains(code, "@media (prefers-color-scheme: dark)") ||
		!strings.Contains(code, "@media (pointer: coarse)") ||
		!strings.Contains(code, "@media (forced-colors: active)") {
		t.Error("theme.css: an at-rule that is not the media query of the system theme, the touch screens or the forced colours")
	}
	// The @font-face rules declare the fonts: each of them names a
	// family, a file and swaps the font in.
	fonts := cssGuardFontFaceRe.FindAllStringSubmatch(srcThemeCSS, -1)
	if len(fonts) == 0 {
		t.Error("theme.css: no @font-face rule: the fonts are not declared")
	}
	for _, font := range fonts {
		for _, want := range []string{"font-family:", "src:", "font-display: swap"} {
			if !strings.Contains(font[1], want) {
				t.Errorf("theme.css: the font rule %q has no %q", strings.TrimSpace(font[1]), want)
			}
		}
	}
}

// cssStringRe (with cssCommentRe) strips what may hold braces that are
// not structure: comments and quoted strings.
var cssStringRe = regexp.MustCompile(`"[^"\n]*"|'[^'\n]*'`)

// TestStylesheetsHaveBalancedBraces fails when a stylesheet leaves a block
// open. A browser does not report it: every rule after the missing brace is
// silently nested in the open block and stops applying (a hand-resolved merge
// of app.css once dropped two closing braces and switched off the settings,
// proposal and keyboard styles).
func TestStylesheetsHaveBalancedBraces(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("static/*.css")
	if err != nil || len(files) == 0 {
		t.Fatalf("no stylesheets found: %v", err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src := cssStringRe.ReplaceAllString(cssCommentRe.ReplaceAllString(string(b), ""), "")
		depth, line := 0, 1
		for _, c := range src {
			switch c {
			case '\n':
				line++
			case '{':
				depth++
			case '}':
				depth--
				if depth < 0 {
					t.Fatalf("%s: unexpected } near line %d", f, line)
				}
			}
		}
		if depth != 0 {
			t.Errorf("%s: %d block(s) left open at the end of the file", f, depth)
		}
	}
}
