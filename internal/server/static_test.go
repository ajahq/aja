package server_test

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// TestStaticCacheAndGzip: /static/* is served with Cache-Control: public,
// max-age=300, and text assets are gzip-encoded when the client accepts it
// (slow-network fix).
func TestStaticCacheAndGzip(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	// Cache-Control on a request that does not accept gzip.
	req := httptest.NewRequest("GET", "/static/app.css", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /static/app.css: status = %d, want 200", rec.Code)
	}
	if got := rec.Result().Header.Get("Cache-Control"); got != "public, max-age=300" {
		t.Errorf("Cache-Control = %q, want %q", got, "public, max-age=300")
	}
	if got := rec.Result().Header.Get("Content-Encoding"); got != "" {
		t.Errorf("Content-Encoding = %q, want empty (client does not accept gzip)", got)
	}

	// gzip when the client accepts it: the body must decode back to the
	// same bytes the plain response served.
	plain := rec.Body.Bytes()

	reqGz := httptest.NewRequest("GET", "/static/app.css", nil)
	reqGz.Header.Set("Accept-Encoding", "gzip, deflate")
	recGz := httptest.NewRecorder()
	h.ServeHTTP(recGz, reqGz)
	if recGz.Code != http.StatusOK {
		t.Fatalf("GET /static/app.css (gzip): status = %d, want 200", recGz.Code)
	}
	if got := recGz.Result().Header.Get("Cache-Control"); got != "public, max-age=300" {
		t.Errorf("Cache-Control = %q, want %q", got, "public, max-age=300")
	}
	if got := recGz.Result().Header.Get("Content-Encoding"); got != "gzip" {
		t.Fatalf("Content-Encoding = %q, want %q", got, "gzip")
	}
	zr, err := gzip.NewReader(recGz.Body)
	if err != nil {
		t.Fatalf("gzip body does not decompress: %v", err)
	}
	got, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("read gzip body: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Errorf("gzip body differs from plain body (%d vs %d bytes)", len(got), len(plain))
	}
}

// TestStaticGzipHonoursQValues: Accept-Encoding with gzip;q=0 refuses gzip;
// a positive q-value, or no q-value, accepts it.
func TestStaticGzipHonoursQValues(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	cases := []struct {
		header string
		gzip   bool
	}{
		{"gzip", true},
		{"gzip, deflate", true},
		{"deflate, gzip;q=0.5", true},
		{"GZIP;Q=1.0", true},
		{"gzip;q=0", false},
		{"gzip; q=0.0", false},
		{"deflate, gzip;q=0, br", false},
		{"gzip;q=bad", false},
		{"deflate", false},
		{"", false},
	}
	for _, c := range cases {
		req := httptest.NewRequest("GET", "/static/app.css", nil)
		if c.header != "" {
			req.Header.Set("Accept-Encoding", c.header)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		got := rec.Result().Header.Get("Content-Encoding") == "gzip"
		if got != c.gzip {
			t.Errorf("Accept-Encoding %q: gzip = %v, want %v", c.header, got, c.gzip)
		}
	}
}

// TestStaticScriptsNeverUseInnerHTML: no script served from static/ writes
// markup into the page. Names, commands, reasons and every other value a
// person or an agent typed reach the DOM as text (textContent, createElement),
// so a stray "<script>" in them is shown, never run. The scan covers every
// static/*.js, including scripts added later.
func TestStaticScriptsNeverUseInnerHTML(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("static/*.js")
	if err != nil || len(files) == 0 {
		t.Fatalf("no static scripts found (err %v)", err)
	}
	bad := regexp.MustCompile(`\b(innerHTML|outerHTML|insertAdjacentHTML)\b|document\.write`)
	lineComment := regexp.MustCompile(`//.*$`)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		inBlock := false
		for i, line := range strings.Split(string(b), "\n") {
			trimmed := strings.TrimSpace(line)
			if inBlock {
				if strings.Contains(trimmed, "*/") {
					inBlock = false
				}
				continue
			}
			if strings.HasPrefix(trimmed, "/*") {
				inBlock = !strings.Contains(trimmed, "*/")
				continue
			}
			code := lineComment.ReplaceAllString(line, "")
			if m := bad.FindString(code); m != "" {
				t.Errorf("%s:%d writes markup with %s: %s", f, i+1, m, trimmed)
			}
		}
	}
}

// TestStaticScriptsArmedDeclared: every static script may use the two-tap
// confirm variable `armed` only if it declares it. The scripts run in strict
// mode inside IIFEs, so a use of `armed` without a `var armed` declaration in
// the same function scope throws ReferenceError (e.g. the standing-approval
// revoke button in inbox.js before the fix). This test greps every static JS
// file and fails if any file uses `armed` without declaring it.
func TestStaticScriptsArmedDeclared(t *testing.T) {
	t.Parallel()
	dir := filepath.Join("static")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read static dir: %v", err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if filepath.Ext(e.Name()) != ".js" {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	if len(names) == 0 {
		t.Fatalf("no static JS files found in %s", dir)
	}
	useRe := regexp.MustCompile(`\barmed\b`)
	declRe := regexp.MustCompile(`\bvar\s+armed\b|\blet\s+armed\b|\bconst\s+armed\b`)
	for _, name := range names {
		src, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if useRe.Match(src) && !declRe.Match(src) {
			t.Errorf("%s uses `armed` without declaring it (var/let/const armed)", name)
		}
	}
}
