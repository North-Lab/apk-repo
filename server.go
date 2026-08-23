package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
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
	"sync"
)

const (
	defaultMaxUpload = 1 << 30 // 1 GiB
	pubKeyName       = "melange.rsa.pub"
)

var (
	errConflict      = errors.New("package already exists with different contents")
	errNoSigningKey  = errors.New("SIGNING_KEY is not configured; the server cannot rebuild APKINDEX")
	errIndexOwned    = errors.New("the server owns APKINDEX.tar.gz; upload .apk files only")
	errIndexOwnedDel = errors.New("the server owns APKINDEX.tar.gz; delete .apk files only")
)

type apkConflict struct {
	Filename string
	Existing []byte
	Uploaded []byte
}

func (e *apkConflict) Error() string { return errConflict.Error() }
func (e *apkConflict) Unwrap() error { return errConflict }

type storeOutcome int

const (
	storedCreated storeOutcome = iota
	storedUnchanged
)

type Config struct {
	DataDir    string
	Token      string
	BundledKey string
	SigningKey string // path to PKCS#1 or PKCS#8 RSA PEM (same as North-Lab/builds)
	MelangeBin string
	Indexer    Indexer
	MaxUpload  int64
	Logger     *slog.Logger
}

type Server struct {
	dataDir    string
	tokenHash  [sha256.Size]byte
	tokenSet   bool
	bundledKey string
	signingKey string
	indexer    Indexer
	archLocks  sync.Map // arch -> *sync.Mutex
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
	idx := cfg.Indexer
	if idx == nil {
		idx = MelangeIndexer{Bin: cfg.MelangeBin}
	}
	s := &Server{
		dataDir:    cfg.DataDir,
		bundledKey: cfg.BundledKey,
		signingKey: strings.TrimSpace(cfg.SigningKey),
		indexer:    idx,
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

func (s *Server) publicKeyPath() string {
	return filepath.Join(s.dataDir, "os", pubKeyName)
}

func (s *Server) seedPublicKey() error {
	dest := s.publicKeyPath()
	if _, err := os.Stat(dest); err == nil {
		return nil
	}
	if s.bundledKey == "" {
		s.log.Warn("no public key in data dir and no BUNDLED_KEY; GET /os/melange.rsa.pub will 404 until one is dropped in")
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
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".pubkey-*")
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
	mux.HandleFunc("GET /melange.rsa.pub", s.redirectPublicKey)
	mux.HandleFunc("GET /os/melange.rsa.pub", s.handlePublicKey)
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
	hasKey := fileExists(s.publicKeyPath())
	var b strings.Builder
	b.WriteString("<!doctype html><meta charset=utf-8><title>North-Lab APK repo</title>")
	b.WriteString("<h1>North-Lab APK repository</h1>")
	b.WriteString("<p>HTTP store for Wolfi-style packages signed by North-Lab/builds. Traffic is served by in-process Caddy (one binary). After each successful <code>.apk</code> PUT or DELETE the server rebuilds a full signed <code>APKINDEX.tar.gz</code> from every package on disk for that arch. Do not upload an index from CI.</p>")
	b.WriteString("<ul>")
	b.WriteString("<li>Public GET <code>/os/&lt;arch&gt;/…</code> and <code>/os/melange.rsa.pub</code></li>")
	b.WriteString("<li>Authenticated PUT/DELETE of <code>.apk</code> files (Bearer <code>PUBLISH_TOKEN</code>)</li>")
	b.WriteString("<li>Optional <code>POST /publish</code> of a packages/ archive (<code>.apk</code> only)</li>")
	b.WriteString("</ul>")
	fmt.Fprintf(&b, "<p>Public key present: <strong>%t</strong></p>", hasKey)
	fmt.Fprintf(&b, "<p>Signing key configured: <strong>%t</strong></p>", s.signingKeyReady())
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

func (s *Server) redirectPublicKey(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/os/"+pubKeyName, http.StatusMovedPermanently)
}

func (s *Server) handlePublicKey(w http.ResponseWriter, r *http.Request) {
	s.serveFile(w, r, s.publicKeyPath(), "application/x-pem-file", cacheControl(pubKeyName))
}

func (s *Server) handleOSIndex(w http.ResponseWriter, _ *http.Request) {
	arches, err := s.listArches()
	if err != nil {
		http.Error(w, "internal error\n", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if fileExists(s.publicKeyPath()) {
		_, _ = fmt.Fprintf(w, "%s\n", pubKeyName)
	}
	if len(arches) == 0 {
		_, _ = io.WriteString(w, "# no architecture directories yet\n")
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
	name := r.PathValue("name")
	s.serveFile(w, r, dest, contentType(name), cacheControl(name))
}

func (s *Server) handlePutObject(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r) {
		return
	}
	name := r.PathValue("name")
	if name == "APKINDEX.tar.gz" {
		http.Error(w, errIndexOwned.Error()+"\n", http.StatusBadRequest)
		return
	}
	if !s.requireSigningKey(w) {
		return
	}
	dest, err := resolveOSPath(s.dataDir, r.PathValue("arch"), name)
	if err != nil {
		http.Error(w, err.Error()+"\n", http.StatusBadRequest)
		return
	}
	arch := r.PathValue("arch")
	unlock := s.lockArch(arch)
	defer unlock()

	outcome, err := s.writeFile(dest, r.Body, isAPK(name))
	if err != nil {
		s.writeError(w, err)
		return
	}
	// Reindex even on identical bytes so a previous failed rebuild can heal.
	if err := s.reindex(arch); err != nil {
		if outcome == storedCreated {
			// New file must not stay on disk if it cannot be indexed.
			_ = os.Remove(dest)
		}
		s.writeError(w, err)
		return
	}
	s.log.Info("stored", "path", dest, "unchanged", outcome == storedUnchanged)
	if outcome == storedUnchanged {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

func (s *Server) handleDeleteObject(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r) {
		return
	}
	name := r.PathValue("name")
	if name == "APKINDEX.tar.gz" {
		http.Error(w, errIndexOwnedDel.Error()+"\n", http.StatusBadRequest)
		return
	}
	if !s.requireSigningKey(w) {
		return
	}
	dest, err := resolveOSPath(s.dataDir, r.PathValue("arch"), name)
	if err != nil {
		http.Error(w, err.Error()+"\n", http.StatusBadRequest)
		return
	}
	arch := r.PathValue("arch")
	unlock := s.lockArch(arch)
	defer unlock()

	if err := os.Remove(dest); err != nil {
		if os.IsNotExist(err) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "internal error\n", http.StatusInternalServerError)
		return
	}
	if err := s.reindex(arch); err != nil {
		s.writeError(w, err)
		return
	}
	s.log.Info("deleted", "path", dest)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handlePublish(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r) {
		return
	}
	if !s.requireSigningKey(w) {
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
	for _, a := range uniqueArches(uploaded) {
		unlock := s.lockArch(a)
		err := s.reindex(a)
		unlock()
		if err != nil {
			s.writeError(w, err)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"uploaded": uploaded})
}

func (s *Server) lockArch(arch string) func() {
	v, _ := s.archLocks.LoadOrStore(arch, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

func (s *Server) signingKeyReady() bool {
	return s.signingKey != "" && fileExists(s.signingKey)
}

func (s *Server) requireSigningKey(w http.ResponseWriter) bool {
	if s.signingKeyReady() {
		return true
	}
	http.Error(w, errNoSigningKey.Error()+"\n", http.StatusServiceUnavailable)
	return false
}

func (s *Server) reindex(arch string) error {
	if !s.signingKeyReady() {
		return errNoSigningKey
	}
	dir := filepath.Join(s.dataDir, "os", arch)
	dest := filepath.Join(dir, "APKINDEX.tar.gz")
	return s.indexer.Rebuild(arch, dir, s.signingKey, dest)
}

func uniqueArches(uploaded []string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, p := range uploaded {
		p = strings.Trim(filepath.ToSlash(p), "/")
		parts := strings.Split(p, "/")
		if len(parts) < 3 || parts[0] != "os" {
			continue
		}
		arch := parts[1]
		if _, ok := seen[arch]; ok {
			continue
		}
		seen[arch] = struct{}{}
		out = append(out, arch)
	}
	return out
}

func (s *Server) writeFile(dest string, body io.Reader, immutable bool) (storeOutcome, error) {
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return 0, err
	}
	limited := http.MaxBytesReader(nil, io.NopCloser(body), s.maxUpload)
	data, err := io.ReadAll(limited)
	if err != nil {
		return 0, err
	}
	if isAPK(filepath.Base(dest)) {
		if err := plausibleAPK(data); err != nil {
			return 0, err
		}
	}
	newSum := sha256.Sum256(data)
	if immutable && fileExists(dest) {
		oldSum, err := hashFile(dest)
		if err != nil {
			return 0, err
		}
		if bytes.Equal(oldSum, newSum[:]) {
			return storedUnchanged, nil
		}
		return 0, &apkConflict{
			Filename: filepath.Base(dest),
			Existing: oldSum,
			Uploaded: newSum[:],
		}
	}
	if err := writeAtomic(dest, data); err != nil {
		return 0, err
	}
	return storedCreated, nil
}

func (s *Server) serveFile(w http.ResponseWriter, r *http.Request, path, ctype, cache string) {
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
	if cache != "" {
		w.Header().Set("Cache-Control", cache)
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

func (s *Server) writeConflict(w http.ResponseWriter, err error) {
	var c *apkConflict
	filename := ""
	var existing, uploaded []byte
	if errors.As(err, &c) {
		filename = c.Filename
		existing = c.Existing
		uploaded = c.Uploaded
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusConflict)
	_ = json.NewEncoder(w).Encode(struct {
		Error          string `json:"error"`
		Filename       string `json:"filename"`
		ExistingSHA256 string `json:"existing_sha256"`
		UploadedSHA256 string `json:"uploaded_sha256"`
		Hint           string `json:"hint"`
	}{
		Error:          errConflict.Error(),
		Filename:       filename,
		ExistingSHA256: hex.EncodeToString(existing),
		UploadedSHA256: hex.EncodeToString(uploaded),
		Hint:           epochHint(filename),
	})
}

func (s *Server) writeError(w http.ResponseWriter, err error) {
	switch {
	case err == nil:
		return
	case isMaxBytes(err):
		http.Error(w, "payload too large\n", http.StatusRequestEntityTooLarge)
	case os.IsNotExist(err):
		http.NotFound(w, nil)
	case errors.Is(err, errNotAPK):
		http.Error(w, err.Error()+"\n", http.StatusBadRequest)
	case errors.Is(err, errConflict):
		s.writeConflict(w, err)
	case errors.Is(err, errNoSigningKey):
		http.Error(w, err.Error()+"\n", http.StatusServiceUnavailable)
	case errors.Is(err, errIndexOwned), errors.Is(err, errIndexOwnedDel):
		http.Error(w, err.Error()+"\n", http.StatusBadRequest)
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
	case name == pubKeyName:
		return "application/x-pem-file"
	case strings.HasSuffix(name, ".apk"):
		return "application/vnd.alpine.apk"
	default:
		return "application/octet-stream"
	}
}

func cacheControl(name string) string {
	switch {
	case name == "APKINDEX.tar.gz":
		return "no-store"
	case strings.HasSuffix(name, ".apk"):
		return "public, max-age=31536000, immutable"
	case name == pubKeyName:
		return "public, max-age=86400"
	default:
		return ""
	}
}

func hashFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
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
