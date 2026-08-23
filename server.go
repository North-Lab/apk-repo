package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const (
	defaultMaxUpload = 1 << 30 // 1 GiB
	pubKeyName       = "melange.rsa.pub"
)

type Config struct {
	DataDir    string
	Token      string
	BundledKey string
	MaxUpload  int64
	Logger     *slog.Logger
}

type Server struct {
	dataDir    string
	tokenHash  [sha256.Size]byte
	tokenSet   bool
	bundledKey string
	maxUpload  int64
	log        *slog.Logger
}

func NewServer(cfg Config) (*Server, error) {
	if cfg.DataDir == "" {
		return nil, fmt.Errorf("DATA_DIR is required")
	}
	if cfg.MaxUpload <= 0 {
		cfg.MaxUpload = defaultMaxUpload
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if err := os.MkdirAll(filepath.Join(cfg.DataDir, "os"), 0o755); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	s := &Server{
		dataDir:    cfg.DataDir,
		bundledKey: cfg.BundledKey,
		maxUpload:  cfg.MaxUpload,
		log:        cfg.Logger,
	}
	if cfg.Token != "" {
		s.tokenSet = true
		s.tokenHash = sha256.Sum256([]byte(cfg.Token))
	} else {
		s.log.Warn("PUBLISH_TOKEN is empty; all writes will return 401")
	}
	if err := s.seedPublicKey(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Server) seedPublicKey() error {
	dest := filepath.Join(s.dataDir, pubKeyName)
	if _, err := os.Stat(dest); err == nil {
		return nil
	}
	if s.bundledKey == "" {
		s.log.Warn("no public key in data dir and no BUNDLED_KEY; GET /melange.rsa.pub will 404 until one is dropped in")
		return nil
	}
	in, err := os.Open(s.bundledKey)
	if err != nil {
		if os.IsNotExist(err) {
			s.log.Warn("bundled public key not found", "path", s.bundledKey)
			return nil
		}
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(s.dataDir, ".pubkey-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, dest); err != nil {
		os.Remove(tmpName)
		return err
	}
	s.log.Info("seeded public key", "dest", dest, "from", s.bundledKey)
	return nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.handleStatus)
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /melange.rsa.pub", s.handlePublicKey)
	mux.HandleFunc("GET /os/{$}", s.handleOSIndex)
	mux.HandleFunc("GET /os/{arch}/{$}", s.handleArchIndex)
	mux.HandleFunc("GET /os/{arch}/{name}", s.handleGetObject)
	mux.HandleFunc("PUT /os/{arch}/{name}", s.handlePutObject)
	mux.HandleFunc("DELETE /os/{arch}/{name}", s.handleDeleteObject)
	mux.HandleFunc("POST /publish", s.handlePublish)
	return mux
}

func (s *Server) authorized(r *http.Request) bool {
	if !s.tokenSet {
		return false
	}
	raw := r.Header.Get("Authorization")
	scheme, rest, ok := strings.Cut(raw, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || rest == "" {
		return false
	}
	got := sha256.Sum256([]byte(rest))
	return subtle.ConstantTimeCompare(got[:], s.tokenHash[:]) == 1
}

func (s *Server) requireAuth(w http.ResponseWriter, r *http.Request) bool {
	if s.authorized(r) {
		return true
	}
	w.Header().Set("WWW-Authenticate", `Bearer realm="apk-repo"`)
	http.Error(w, "unauthorized\n", http.StatusUnauthorized)
	return false
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true,"service":"apk-repo"}` + "\n"))
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	arches, _ := s.listArches()
	hasKey := fileExists(filepath.Join(s.dataDir, pubKeyName))
	var b strings.Builder
	b.WriteString("<!doctype html><meta charset=utf-8><title>North-Lab APK repo</title>")
	b.WriteString("<h1>North-Lab APK repository</h1>")
	b.WriteString("<p>Dumb HTTP store for Wolfi-style packages signed by North-Lab/builds. This server does not sign or rebuild indexes.</p>")
	b.WriteString("<ul>")
	b.WriteString("<li>Public GET <code>/os/&lt;arch&gt;/…</code> and <code>/melange.rsa.pub</code></li>")
	b.WriteString("<li>Authenticated PUT/DELETE (Bearer <code>PUBLISH_TOKEN</code>)</li>")
	b.WriteString("<li>Optional <code>POST /publish</code> of a packages/ archive</li>")
	b.WriteString("</ul>")
	fmt.Fprintf(&b, "<p>Public key present: <strong>%t</strong></p>", hasKey)
	b.WriteString("<p>Architectures:</p><ul>")
	if len(arches) == 0 {
		b.WriteString("<li><em>empty — publish an arch directory to populate /os</em></li>")
	}
	for _, a := range arches {
		fmt.Fprintf(&b, `<li><a href="/os/%s/">%s</a></li>`, html.EscapeString(a), html.EscapeString(a))
	}
	b.WriteString("</ul>")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, b.String())
}

func (s *Server) handlePublicKey(w http.ResponseWriter, r *http.Request) {
	path := filepath.Join(s.dataDir, pubKeyName)
	s.serveFile(w, r, path, "application/x-pem-file")
}

func (s *Server) handleOSIndex(w http.ResponseWriter, _ *http.Request) {
	arches, err := s.listArches()
	if err != nil {
		http.Error(w, "internal error\n", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if len(arches) == 0 {
		_, _ = io.WriteString(w, "# empty repository\n")
		return
	}
	for _, a := range arches {
		_, _ = fmt.Fprintf(w, "%s/\n", a)
	}
}

func (s *Server) handleArchIndex(w http.ResponseWriter, r *http.Request) {
	arch := r.PathValue("arch")
	if !allowedArch(arch) {
		http.Error(w, "invalid architecture\n", http.StatusBadRequest)
		return
	}
	dir := filepath.Join(s.dataDir, "os", arch)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = io.WriteString(w, "# empty architecture\n")
			return
		}
		http.Error(w, "internal error\n", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		_, _ = fmt.Fprintf(w, "%s\t%d\n", e.Name(), info.Size())
	}
}

func (s *Server) handleGetObject(w http.ResponseWriter, r *http.Request) {
	dest, err := resolveOSPath(s.dataDir, r.PathValue("arch"), r.PathValue("name"))
	if err != nil {
		http.Error(w, err.Error()+"\n", http.StatusBadRequest)
		return
	}
	ctype := contentType(r.PathValue("name"))
	if r.PathValue("name") == "APKINDEX.tar.gz" {
		w.Header().Set("Cache-Control", "no-cache")
	}
	s.serveFile(w, r, dest, ctype)
}

func (s *Server) handlePutObject(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r) {
		return
	}
	dest, err := resolveOSPath(s.dataDir, r.PathValue("arch"), r.PathValue("name"))
	if err != nil {
		http.Error(w, err.Error()+"\n", http.StatusBadRequest)
		return
	}
	if err := s.writeFile(dest, r.Body); err != nil {
		s.writeError(w, err)
		return
	}
	s.log.Info("stored", "path", dest)
	w.WriteHeader(http.StatusCreated)
}

func (s *Server) handleDeleteObject(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r) {
		return
	}
	dest, err := resolveOSPath(s.dataDir, r.PathValue("arch"), r.PathValue("name"))
	if err != nil {
		http.Error(w, err.Error()+"\n", http.StatusBadRequest)
		return
	}
	if err := os.Remove(dest); err != nil {
		if os.IsNotExist(err) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "internal error\n", http.StatusInternalServerError)
		return
	}
	s.log.Info("deleted", "path", dest)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handlePublish(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r) {
		return
	}
	arch := r.URL.Query().Get("arch")
	if arch != "" && !allowedArch(arch) {
		http.Error(w, "invalid architecture\n", http.StatusBadRequest)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, s.maxUpload)
	uploaded, err := s.extractArchive(r.Body, r.Header.Get("Content-Type"), arch)
	if err != nil {
		s.writeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"uploaded": uploaded})
}

func (s *Server) writeFile(dest string, body io.Reader) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	limited := http.MaxBytesReader(nil, io.NopCloser(body), s.maxUpload)
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			os.Remove(tmpName)
		}
	}()
	if _, err := io.Copy(tmp, limited); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dest); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (s *Server) serveFile(w http.ResponseWriter, r *http.Request, path, ctype string) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "internal error\n", http.StatusInternalServerError)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.IsDir() {
		http.NotFound(w, r)
		return
	}
	if ctype != "" {
		w.Header().Set("Content-Type", ctype)
	}
	http.ServeContent(w, r, info.Name(), info.ModTime(), f)
}

func (s *Server) listArches() ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(s.dataDir, "os"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() && allowedArch(e.Name()) {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

func (s *Server) writeError(w http.ResponseWriter, err error) {
	switch {
	case err == nil:
		return
	case isMaxBytes(err):
		http.Error(w, "payload too large\n", http.StatusRequestEntityTooLarge)
	case os.IsNotExist(err):
		http.NotFound(w, nil)
	default:
		msg := err.Error()
		if strings.Contains(msg, "invalid") || strings.Contains(msg, "traversal") || strings.Contains(msg, "cannot place") {
			http.Error(w, msg+"\n", http.StatusBadRequest)
			return
		}
		s.log.Error("request failed", "err", err)
		http.Error(w, "internal error\n", http.StatusInternalServerError)
	}
}

func isMaxBytes(err error) bool {
	var maxErr *http.MaxBytesError
	return errors.As(err, &maxErr) || (err != nil && strings.Contains(err.Error(), "http: request body too large"))
}

func contentType(name string) string {
	switch {
	case name == "APKINDEX.tar.gz":
		return "application/gzip"
	case strings.HasSuffix(name, ".apk"):
		return "application/vnd.alpine.apk"
	case strings.HasPrefix(name, ".SIGN."):
		return "application/octet-stream"
	default:
		return "application/octet-stream"
	}
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func findBundledKey() string {
	if p := os.Getenv("BUNDLED_KEY"); p != "" {
		return p
	}
	for _, p := range []string{
		"/usr/share/apk-repo/melange.rsa.pub",
		"keys/melange.rsa.pub",
	} {
		if fileExists(p) {
			return p
		}
	}
	return ""
}
