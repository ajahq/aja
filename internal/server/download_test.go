package server_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"
)

// TestDownloadServesExecutable: the download is the running executable,
// the hash is in sha256sum format and matches, and the platform and
// version headers are present. No session or token is needed.
func TestDownloadServesExecutable(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(want)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/download/aja", nil))
	if rec.Code != 200 {
		t.Fatalf("GET /download/aja: status %d", rec.Code)
	}
	if !bytes.Equal(rec.Body.Bytes(), want) {
		t.Fatalf("download differs from the executable (%d vs %d bytes)", rec.Body.Len(), len(want))
	}
	hd := rec.Header()
	if hd.Get("Content-Type") != "application/octet-stream" {
		t.Errorf("Content-Type = %q", hd.Get("Content-Type"))
	}
	if hd.Get("Content-Disposition") != "attachment; filename=aja" {
		t.Errorf("Content-Disposition = %q", hd.Get("Content-Disposition"))
	}
	if got := hd.Get("X-Aja-Platform"); got != runtime.GOOS+"/"+runtime.GOARCH {
		t.Errorf("X-Aja-Platform = %q", got)
	}
	if hd.Get("X-Aja-Version") == "" {
		t.Error("X-Aja-Version missing")
	}
	if hd.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("security headers missing")
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/download/aja.sha256", nil))
	if rec.Code != 200 {
		t.Fatalf("GET /download/aja.sha256: status %d", rec.Code)
	}
	if got, w := rec.Body.String(), hex.EncodeToString(sum[:])+"  aja\n"; got != w {
		t.Fatalf("sha256 body = %q, want %q", got, w)
	}
	if rec.Header().Get("X-Aja-Platform") == "" || rec.Header().Get("X-Aja-Version") == "" {
		t.Error("sha256 response lacks the platform or version header")
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/download/other", nil))
	if rec.Code != 404 {
		t.Fatalf("GET /download/other: status %d", rec.Code)
	}
}

// TestDownloadConditionalRangeAndLimit: If-None-Match gives 304, Range gives
// 206, HEAD has no body, the cache header allows a day, and the sixth
// download in a minute from one IP gets 429 with Retry-After.
func TestDownloadConditionalRangeAndLimit(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/download/aja.sha256", nil))
	etag := `"` + strings.Fields(rec.Body.String())[0] + `"`

	req := httptest.NewRequest("GET", "/download/aja", nil)
	req.Header.Set("If-None-Match", etag)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 304 || rec.Body.Len() != 0 {
		t.Fatalf("If-None-Match: status %d, %d body bytes", rec.Code, rec.Body.Len())
	}

	req = httptest.NewRequest("GET", "/download/aja", nil)
	req.Header.Set("Range", "bytes=0-3")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 206 || rec.Body.Len() != 4 {
		t.Fatalf("Range: status %d, %d body bytes", rec.Code, rec.Body.Len())
	}
	if rec.Header().Get("ETag") != etag {
		t.Errorf("ETag = %q, want %q", rec.Header().Get("ETag"), etag)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "public, max-age=86400" {
		t.Errorf("Cache-Control = %q", cc)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("HEAD", "/download/aja", nil))
	if rec.Code != 200 || rec.Body.Len() != 0 || rec.Header().Get("X-Aja-Platform") == "" {
		t.Fatalf("HEAD: status %d, %d body bytes", rec.Code, rec.Body.Len())
	}

	// Three downloads so far (304, 206, HEAD): the budget is five a minute,
	// so a 429 comes within the next three.
	var last *httptest.ResponseRecorder
	for i := 0; i < 5; i++ {
		last = httptest.NewRecorder()
		req = httptest.NewRequest("GET", "/download/aja", nil)
		req.Header.Set("Range", "bytes=0-0")
		h.ServeHTTP(last, req)
		if last.Code == 429 {
			break
		}
	}
	if last.Code != 429 || last.Header().Get("Retry-After") == "" {
		t.Fatalf("limiter: status %d, Retry-After %q", last.Code, last.Header().Get("Retry-After"))
	}
}
