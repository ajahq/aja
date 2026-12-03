// The /download endpoints: the running binary is also the agent client (the
// CLI and the MCP server), so the server hands out its own executable and
// its SHA-256. Public and session-less like /skills: it is the same binary
// as the server image. The file is opened and hashed once at start; every
// request serves that same open file, so a later replacement of the file on
// disk changes nothing and the hash always matches the bytes.
package server

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"text/template"
	"time"
)

// ClientsDir is the directory with the agent clients that the image holds
// (aja-<os>-<arch> and SHA256SUMS). The AJA_CLIENTS_DIR environment variable
// overrides it. A build without the directory serves only its own binary.
var ClientsDir = "/clients"

// clientPlatforms is the whole set of platforms that the server may serve.
// A request is matched against these keys. No path comes from a request.
var clientPlatforms = map[string][]string{
	"linux":  {"amd64", "arm64"},
	"darwin": {"amd64", "arm64"},
}

//go:embed install.sh
var installScript string

var installTmpl = template.Must(template.New("install.sh").Delims("[[", "]]").Parse(installScript))

// BuildVersion is the version of the product, set by the main package at
// start. It goes in the X-Aja-Version header of the downloads.
var BuildVersion = "dev"

// downloadRateLimit is the number of binary downloads one client IP may make
// in a minute.
const downloadRateLimit = 5

// downloadFile is the executable that the server serves.
type downloadFile struct {
	f       *os.File
	size    int64
	sha256  string
	modTime time.Time
}

// openDownload opens and hashes the running executable. It returns nil when
// the executable cannot be read: the endpoints then answer 404.
func openDownload() *downloadFile {
	path, err := os.Executable()
	if err != nil {
		return nil
	}
	return openDownloadPath(path)
}

func openDownloadPath(path string) *downloadFile {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(f, 0, fi.Size())); err != nil {
		f.Close()
		return nil
	}
	return &downloadFile{f: f, size: fi.Size(), sha256: hex.EncodeToString(h.Sum(nil)), modTime: fi.ModTime()}
}

// downloadHeaders says what the agent gets: the platform and the version.
func downloadHeaders(w http.ResponseWriter, platform string) {
	w.Header().Set("X-Aja-Platform", platform)
	w.Header().Set("X-Aja-Version", BuildVersion)
	// The content is fixed for the life of the process.
	w.Header().Set("Cache-Control", "public, max-age=86400")
}

// handleDownloadBinary implements GET /download/aja, with an optional
// ?os=&arch= to choose a client from ClientsDir.
func (s *Server) handleDownloadBinary(w http.ResponseWriter, r *http.Request) {
	d, platform, ok := s.pickDownload(w, r)
	if !ok {
		return
	}
	// The binary is large: a per-IP limit protects the bandwidth. A 304 or
	// a Range request counts like any other.
	if !s.allowRate("download:"+s.clientIP(r), downloadRateLimit) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	downloadHeaders(w, platform)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename=aja`)
	w.Header().Set("ETag", `"`+d.sha256+`"`)
	// ServeContent gives HEAD, Range and If-None-Match (304). A section
	// reader on the one open file is safe for concurrent requests and keeps
	// no copy of the file in memory.
	http.ServeContent(w, r, "aja", d.modTime, io.NewSectionReader(d.f, 0, d.size))
}

// handleDownloadSum implements GET /download/aja.sha256, in sha256sum format.
func (s *Server) handleDownloadSum(w http.ResponseWriter, r *http.Request) {
	d, platform, ok := s.pickDownload(w, r)
	if !ok {
		return
	}
	downloadHeaders(w, platform)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(d.sha256 + "  aja\n"))
}

// loadClients opens the client files of dir. When dir has a SHA256SUMS file,
// a file whose hash differs from the list is left out (fail closed). It
// returns an empty map when dir is missing.
func loadClients(dir string) map[string]*downloadFile {
	out := map[string]*downloadFile{}
	sums := map[string]string{}
	if raw, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS")); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if f := strings.Fields(line); len(f) == 2 {
				sums[f[1]] = f[0]
			}
		}
	}
	for goos, arches := range clientPlatforms {
		for _, arch := range arches {
			name := "aja-" + goos + "-" + arch
			d := openDownloadPath(filepath.Join(dir, name))
			if d == nil {
				continue
			}
			if want, ok := sums[name]; len(sums) > 0 && (!ok || want != d.sha256) {
				d.f.Close()
				continue
			}
			out[goos+"/"+arch] = d
		}
	}
	return out
}

// pickDownload chooses the file for a request. With no os and no arch it is
// the running executable. It answers false after it wrote the error.
func (s *Server) pickDownload(w http.ResponseWriter, r *http.Request) (*downloadFile, string, bool) {
	q := r.URL.Query()
	_, hasOS := q["os"]
	_, hasArch := q["arch"]
	if !hasOS && !hasArch {
		if s.dl == nil {
			http.Error(w, "not found", http.StatusNotFound)
			return nil, "", false
		}
		return s.dl, runtime.GOOS + "/" + runtime.GOARCH, true
	}
	goos, arch := q.Get("os"), q.Get("arch")
	if !hasOS {
		goos = runtime.GOOS
	}
	if !hasArch {
		arch = runtime.GOARCH
	}
	valid := false
	for o, arches := range clientPlatforms {
		for _, a := range arches {
			if o == goos && a == arch {
				valid = true
			}
		}
	}
	if !valid {
		http.Error(w, "os must be linux or darwin and arch must be amd64 or arm64", http.StatusBadRequest)
		return nil, "", false
	}
	key := goos + "/" + arch
	d := s.clients[key]
	if d == nil {
		http.Error(w, "this server has no client for "+key, http.StatusNotFound)
		return nil, "", false
	}
	return d, key, true
}

// handleInstallScript implements GET /download/install.sh. The server URL in
// the script is the public_url of the config, never the Host header.
func (s *Server) handleInstallScript(w http.ResponseWriter, r *http.Request) {
	var b strings.Builder
	url := strings.TrimSuffix(s.cfg.PublicURL, "/")
	quoted := "'" + strings.ReplaceAll(url, "'", `'\''`) + "'"
	if err := installTmpl.Execute(&b, map[string]string{"URL": quoted}); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write([]byte(b.String()))
}

// registerDownloads adds the download routes.
func (s *Server) registerDownloads(mux *http.ServeMux) {
	mux.HandleFunc("GET /download/aja", s.handleDownloadBinary)
	mux.HandleFunc("GET /download/aja.sha256", s.handleDownloadSum)
	mux.HandleFunc("GET /download/install.sh", s.handleInstallScript)
	mux.HandleFunc("GET /download/", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	})
}

// clientsDir is ClientsDir, or the AJA_CLIENTS_DIR override.
func clientsDir() string {
	if d := os.Getenv("AJA_CLIENTS_DIR"); d != "" {
		return d
	}
	return ClientsDir
}
