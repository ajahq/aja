package server

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"github.com/ajahq/aja/internal/config"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/nacl/box"
)

// TestDownloadFixedAtStart: the served bytes are the ones hashed at start,
// even when the file changes later.
func TestDownloadFixedAtStart(t *testing.T) {
	p := filepath.Join(t.TempDir(), "aja")
	if err := os.WriteFile(p, []byte("first"), 0o755); err != nil {
		t.Fatal(err)
	}
	d := openDownloadPath(p)
	if d == nil {
		t.Fatal("openDownloadPath returned nil")
	}
	defer d.f.Close()
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("second!"), 0o755); err != nil {
		t.Fatal(err)
	}
	s := &Server{dl: d}
	rec := httptest.NewRecorder()
	s.handleDownloadBinary(rec, httptest.NewRequest("GET", "/download/aja", nil))
	sum := sha256.Sum256([]byte("first"))
	if rec.Body.String() != "first" || d.sha256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("body %q hash %s", rec.Body.String(), d.sha256)
	}
}

// TestSealedFormatMatchesSkill: the format that the skill documents (standard
// base64 of a libsodium sealed box to the 32-byte standard-base64
// recipient_key) is what sealToRecipient produces, and box.OpenAnonymous (the
// client) opens it.
func TestSealedFormatMatchesSkill(t *testing.T) {
	pub, sec, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte(`{"access_key_id":"AKIA","secret_access_key":"s","session_token":"t","expiration":"x"}`)
	sealed, err := sealToRecipient(plain, base64.StdEncoding.EncodeToString(pub[:]))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil {
		t.Fatalf("sealed is not standard base64: %v", err)
	}
	got, ok := box.OpenAnonymous(nil, raw, pub, sec)
	if !ok || !bytes.Equal(got, plain) {
		t.Fatalf("OpenAnonymous: ok=%v got=%q", ok, got)
	}
	// A key of the wrong length is refused.
	if _, err := sealToRecipient(plain, base64.StdEncoding.EncodeToString(pub[:16])); err == nil {
		t.Fatal("short recipient key accepted")
	}
}

// TestSkillPythonRecipe runs the Python snippet of the skill against the real
// sealing function. It is skipped without python3 and PyNaCl.
func TestSkillPythonRecipe(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3")
	}
	if exec.Command(py, "-c", "import nacl.public").Run() != nil {
		t.Skip("no PyNaCl")
	}
	var b strings.Builder
	if err := skillAjaTmpl.Execute(&b, skillDoc{URL: "http://x"}); err != nil {
		t.Fatal(err)
	}
	doc := b.String()
	i := strings.Index(doc, "```python\n")
	if i < 0 {
		t.Fatal("skill has no python block")
	}
	code := doc[i+len("```python\n"):]
	code = code[:strings.Index(code, "```")]
	first, second, ok := strings.Cut(code, "# After approval")
	if !ok {
		t.Fatal("skill snippet lacks the After approval part")
	}
	// The two parts may run in separate scripts: both need the imports.
	var imports string
	for _, l := range strings.Split(first, "\n") {
		if strings.HasPrefix(l, "import ") || strings.HasPrefix(l, "from ") {
			imports += l + "\n"
		}
	}
	second = imports + "# After approval" + second

	dir := t.TempDir()
	run := func(src string, env ...string) string {
		t.Helper()
		f := filepath.Join(t.TempDir(), "s.py")
		if err := os.WriteFile(f, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(py, f)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), env...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("python: %v\n%s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	recipient := run(first + "\nprint(recipient_key)\n")
	// The first part prints "key directory: <dir>" before the key.
	keydir := strings.TrimSpace(strings.TrimPrefix(strings.SplitN(recipient, "\n", 2)[0], "key directory:"))
	recipient = strings.TrimSpace(strings.SplitN(recipient, "\n", 2)[1])
	fi, err := os.Stat(filepath.Join(keydir, "recipient.key"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("recipient.key: %v %v", fi, err)
	}
	if di, err := os.Stat(keydir); err != nil || di.Mode().Perm() != 0o700 {
		t.Fatalf("key directory: %v %v", di, err)
	}
	second = strings.Replace(second, "/path/printed/above", keydir, 1)
	sealed, err := sealToRecipient([]byte("tok-123"), recipient)
	if err != nil {
		t.Fatal(err)
	}
	got := run("import os\nsealed = os.environ['SEALED']\n"+second+"\nprint(plain.decode())\n", "SEALED="+sealed)
	if got != "tok-123" {
		t.Fatalf("python opened %q", got)
	}
	if _, err := os.Stat(keydir); err == nil {
		t.Fatal("the recipe left the key directory behind")
	}
}

var allClients = []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"}

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// clientsFixture writes a fake client for each platform with SHA256SUMS and
// returns the dir and the bytes by "os/arch".
func clientsFixture(t *testing.T, platforms []string) (string, map[string][]byte) {
	t.Helper()
	dir := t.TempDir()
	content := map[string][]byte{}
	var sums strings.Builder
	for _, p := range platforms {
		name := "aja-" + strings.ReplaceAll(p, "/", "-")
		b := []byte("#!/bin/sh\necho fake client " + p + "\n")
		content[p] = b
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o755); err != nil {
			t.Fatal(err)
		}
		sums.WriteString(hexSum(b) + "  " + name + "\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir, content
}

func clientsServer(t *testing.T, dir, publicURL string) (*Server, http.Handler) {
	t.Helper()
	own := filepath.Join(t.TempDir(), "own")
	if err := os.WriteFile(own, []byte("own binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	d := openDownloadPath(own)
	if d == nil {
		t.Fatal("cannot open the own binary")
	}
	s := &Server{dl: d, clients: loadClients(dir), cfg: &config.Config{PublicURL: publicURL}}
	t.Cleanup(func() {
		d.f.Close()
		for _, c := range s.clients {
			c.f.Close()
		}
	})
	mux := http.NewServeMux()
	s.registerDownloads(mux)
	return s, mux
}

func get(h http.Handler, target string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", target, nil))
	return rec
}

// TestClientsServedPerPlatform: each os/arch gives its own bytes, headers and
// checksum line.
func TestClientsServedPerPlatform(t *testing.T) {
	dir, content := clientsFixture(t, allClients)
	_, h := clientsServer(t, dir, "https://aja.example.com")
	for _, p := range allClients {
		osName, arch := strings.Split(p, "/")[0], strings.Split(p, "/")[1]
		q := "?os=" + osName + "&arch=" + arch
		rec := get(h, "/download/aja"+q)
		if rec.Code != 200 || rec.Body.String() != string(content[p]) {
			t.Fatalf("%s: status %d body %q", p, rec.Code, rec.Body.String())
		}
		if rec.Header().Get("Content-Type") != "application/octet-stream" ||
			rec.Header().Get("Content-Disposition") != "attachment; filename=aja" ||
			rec.Header().Get("X-Aja-Platform") != p {
			t.Errorf("%s: headers %v", p, rec.Header())
		}
		sum := get(h, "/download/aja.sha256"+q)
		if sum.Code != 200 || sum.Body.String() != hexSum(content[p])+"  aja\n" {
			t.Errorf("%s: sum %d %q", p, sum.Code, sum.Body.String())
		}
	}
}

// TestClientsDefaultUnchanged: with no query the server's own binary is served.
func TestClientsDefaultUnchanged(t *testing.T) {
	dir, _ := clientsFixture(t, allClients)
	_, h := clientsServer(t, dir, "https://aja.example.com")
	rec := get(h, "/download/aja")
	if rec.Code != 200 || rec.Body.String() != "own binary" || rec.Header().Get("X-Aja-Platform") != runtime.GOOS+"/"+runtime.GOARCH {
		t.Fatalf("default: %d %q %v", rec.Code, rec.Body.String(), rec.Header())
	}
	if get(h, "/download/aja.sha256").Body.String() != hexSum([]byte("own binary"))+"  aja\n" {
		t.Error("default checksum changed")
	}
}

// TestClientsBadQuery: an unknown or hostile os or arch gives 400 with the
// valid values, and never a file.
func TestClientsBadQuery(t *testing.T) {
	dir, _ := clientsFixture(t, allClients)
	// A file outside the set that a path built from the query could reach.
	if err := os.WriteFile(filepath.Join(dir, "aja-linux-mips"), []byte("secret"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(dir), "secret"), []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, h := clientsServer(t, dir, "https://aja.example.com")
	for _, q := range []string{
		"?os=windows&arch=amd64", "?os=linux&arch=mips", "?os=&arch=", "?os=linux&arch=",
		"?os=../..&arch=secret", "?os=linux&arch=../secret", "?os=linux/../../x&arch=amd64",
		"?os=%2e%2e%2f&arch=%2e%2e", "?os=LINUX&arch=amd64", "?os=linux&arch=amd64%00", "?arch=mips",
	} {
		for _, p := range []string{"/download/aja", "/download/aja.sha256"} {
			rec := get(h, p+q)
			if rec.Code != 400 {
				t.Errorf("%s%s: status %d, want 400", p, q, rec.Code)
			}
			if !strings.Contains(rec.Body.String(), "linux or darwin") || !strings.Contains(rec.Body.String(), "amd64 or arm64") {
				t.Errorf("%s%s: body %q does not list the valid values", p, q, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "secret") {
				t.Errorf("%s%s: leaked a file", p, q)
			}
		}
	}
}

// TestClientsMissingAndTampered: a platform without a file is 404 with a
// message; a file that differs from SHA256SUMS is never served; a file that
// is not in the set is never loaded.
func TestClientsMissingAndTampered(t *testing.T) {
	dir, _ := clientsFixture(t, []string{"linux/amd64", "darwin/arm64"})
	if err := os.WriteFile(filepath.Join(dir, "aja-darwin-arm64"), []byte("tampered"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, h := clientsServer(t, dir, "https://aja.example.com")
	if rec := get(h, "/download/aja?os=linux&arch=amd64"); rec.Code != 200 {
		t.Errorf("linux/amd64: %d", rec.Code)
	}
	for _, q := range []string{"?os=linux&arch=arm64", "?os=darwin&arch=arm64", "?os=darwin"} {
		rec := get(h, "/download/aja"+q)
		if rec.Code != 404 || !strings.Contains(rec.Body.String(), "no client for") {
			t.Errorf("%s: %d %q", q, rec.Code, rec.Body.String())
		}
	}
	if len(loadClients(filepath.Join(dir, "missing"))) != 0 {
		t.Error("a missing dir must load nothing")
	}
}

// TestInstallScriptContent: the script has the public_url and not the Host
// header, and it verifies the checksum.
func TestInstallScriptContent(t *testing.T) {
	_, h := clientsServer(t, t.TempDir(), "https://aja.example.com/")
	req := httptest.NewRequest("GET", "/download/install.sh", nil)
	req.Host = "evil.example"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body := rec.Body.String()
	if rec.Code != 200 || !strings.HasPrefix(body, "#!/bin/sh\n") {
		t.Fatalf("status %d body %.40q", rec.Code, body)
	}
	if !strings.Contains(body, "SERVER='https://aja.example.com'\n") || strings.Contains(body, "evil.example") {
		t.Error("the script must use public_url, not the Host header")
	}
	for _, want := range []string{"sha256sum", "shasum -a 256", "does not match", "uname -s", "uname -m", "/download/aja.sha256?os="} {
		if !strings.Contains(body, want) {
			t.Errorf("the script lacks %q", want)
		}
	}
	if strings.Contains(body, "sudo ") || strings.Contains(body, "[[") {
		t.Error("the script has sudo or an unexpanded template field")
	}
	// A quote in the URL cannot end the shell string.
	_, h2 := clientsServer(t, t.TempDir(), "https://x'; touch /tmp/pwn; '")
	if b := get(h2, "/download/install.sh").Body.String(); !strings.Contains(b, `SERVER='https://x'\''; touch /tmp/pwn; '\'''`) {
		t.Errorf("the URL is not shell-quoted: %q", b)
	}
}

// TestInstallScriptRuns runs the script with sh against a test server: it
// installs a good file and refuses a wrong checksum.
func TestInstallScriptRuns(t *testing.T) {
	for _, tool := range []string{"sh", "curl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	if _, err := exec.LookPath("sha256sum"); err != nil {
		if _, err := exec.LookPath("shasum"); err != nil {
			t.Skip("no sha256sum or shasum")
		}
	}
	here := runtime.GOOS + "/" + runtime.GOARCH
	dir, content := clientsFixture(t, allClients)
	want, ok := content[here]
	if !ok {
		t.Skipf("no client for %s", here)
	}
	run := func(lie bool) (string, string, error) {
		var inner http.Handler
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if lie && r.URL.Path == "/download/aja.sha256" {
				io.WriteString(w, strings.Repeat("0", 64)+"  aja\n")
				return
			}
			inner.ServeHTTP(w, r)
		}))
		defer ts.Close()
		_, inner = clientsServer(t, dir, ts.URL)
		script := get(inner, "/download/install.sh").Body.String()
		sp := filepath.Join(t.TempDir(), "install.sh")
		if err := os.WriteFile(sp, []byte(script), 0o644); err != nil {
			t.Fatal(err)
		}
		dest := filepath.Join(t.TempDir(), "bin")
		out, err := exec.Command("sh", sp, dest).CombinedOutput()
		return dest, string(out), err
	}

	dest, out, err := run(false)
	if err != nil {
		t.Fatalf("install failed: %v\n%s", err, out)
	}
	got, err := os.ReadFile(filepath.Join(dest, "aja"))
	if err != nil || string(got) != string(want) {
		t.Fatalf("installed file %q, %v", got, err)
	}
	if fi, _ := os.Stat(filepath.Join(dest, "aja")); fi.Mode().Perm()&0o100 == 0 {
		t.Error("the installed file is not executable")
	}
	if !strings.Contains(out, "checksum OK") {
		t.Errorf("the script did not print the checksum step:\n%s", out)
	}

	dest, out, err = run(true)
	if err == nil || !strings.Contains(out, "does not match") {
		t.Fatalf("a wrong checksum must fail: %v\n%s", err, out)
	}
	entries, _ := os.ReadDir(dest)
	if len(entries) != 0 {
		t.Errorf("a failed install left files: %v", entries)
	}
}
