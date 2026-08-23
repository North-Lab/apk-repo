package main

import (
	"bytes"
	"context"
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
	"path"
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
	Store      Store
	StoreKind  string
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
	store      Store
	storeKind  string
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
	st := cfg.Store
	kind := cfg.StoreKind
	if st == nil {
		fs, err := NewFSStore(cfg.DataDir)
		if err != nil {
			return nil, err
		}
		st = fs
	}
	if kind == "" {
		switch st.(type) {
		case *FSStore:
			kind = "fs"
		case *MemStore:
			kind = "mem"
		default:
			kind = "s3"
		}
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
		store:      st,
		storeKind:  kind,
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
	ctx := context.Background()
	if _, err := s.store.Head(ctx, pubKeyKey()); err == nil {
		return nil
	}
	if s.bundledKey == "" {
		s.log.Warn("no public key in store and no BUNDLED_KEY; GET /os/melange.rsa.pub will 404 until one is published")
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
	data, err := io.ReadAll(in)
	if err != nil {
		return err
	}
	if err := s.store.Put(ctx, pubKeyKey(), bytes.NewReader(data), int64(len(data)), PutOpts{
		ContentType:  contentType(pubKeyName),
		CacheControl: cacheControl(pubKeyName),
	}); err != nil {
		return err
	}
	s.log.Info("seeded public key", "key", pubKeyKey(), "from", s.bundledKey)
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
	_, keyErr := s.store.Head(context.Background(), pubKeyKey())
	hasKey := keyErr == nil
	var b strings.Builder
	b.WriteString("<!doctype html><meta charset=utf-8><title>North-Lab APK repo</title>")
	b.WriteString("<h1>North-Lab APK repository</h1>")
	b.WriteString("<p>HTTP store for Wolfi-style packages signed by North-Lab/builds. Traffic is served by in-process Caddy (one binary) through the Store backend. After each successful <code>.apk</code> PUT or DELETE the server rebuilds a full signed <code>APKINDEX.tar.gz</code> from every package for that arch. Do not upload an index from CI.</p>")
	b.WriteString("<ul>")
	b.WriteString("<li>Public GET <code>/os/&lt;arch&gt;/…</code> and <code>/os/melange.rsa.pub</code></li>")
	b.WriteString("<li>Authenticated PUT/DELETE of <code>.apk</code> files (Bearer <code>PUBLISH_TOKEN</code>)</li>")
	b.WriteString("<li>Optional <code>POST /publish</code> of a packages/ archive (<code>.apk</code> only)</li>")
	b.WriteString("</ul>")
	fmt.Fprintf(&b, "<p>Public key present: <strong>%t</strong></p>", hasKey)
	fmt.Fprintf(&b, "<p>Store: <strong>%s</strong> (single-writer; do not run two replicas against one bucket)</p>", html.EscapeString(s.storeKind))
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
	s.serveObject(w, r, pubKeyKey(), "application/x-pem-file", cacheControl(pubKeyName))
}

func (s *Server) handleOSIndex(w http.ResponseWriter, r *http.Request) {
	arches, err := s.listArches()
	if err != nil {
		http.Error(w, "internal error\n", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if _, err := s.store.Head(r.Context(), pubKeyKey()); err == nil {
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
	objs, err := s.store.List(r.Context(), "os/"+arch+"/")
	if err != nil {
		http.Error(w, "internal error\n", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if len(objs) == 0 {
		_, _ = io.WriteString(w, "# empty architecture\n")
		return
	}
	for _, o := range objs {
		_, _ = fmt.Fprintf(w, "%s\t%d\n", path.Base(o.Key), o.Size)
	}
}

func (s *Server) handleGetObject(w http.ResponseWriter, r *http.Request) {
	key, err := objectKey(r.PathValue("arch"), r.PathValue("name"))
	if err != nil {
		http.Error(w, err.Error()+"\n", http.StatusBadRequest)
		return
	}
	name := r.PathValue("name")
	s.serveObject(w, r, key, contentType(name), cacheControl(name))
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
	key, err := objectKey(r.PathValue("arch"), name)
	if err != nil {
		http.Error(w, err.Error()+"\n", http.StatusBadRequest)
		return
	}
	arch := r.PathValue("arch")
	unlock := s.lockArch(arch)
	defer unlock()

	outcome, err := s.writeObject(r.Context(), key, r.Body, isAPK(name))
	if err != nil {
		s.writeError(w, err)
		return
	}
	// Reindex even on identical bytes so a previous failed rebuild can heal.
	if err := s.reindexPut(r.Context(), arch, []string{name}); err != nil {
		if outcome == storedCreated {
			_ = s.store.Delete(r.Context(), key)
		}
		s.writeError(w, err)
		return
	}
	s.log.Info("stored", "key", key, "unchanged", outcome == storedUnchanged)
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
	key, err := objectKey(r.PathValue("arch"), name)
	if err != nil {
		http.Error(w, err.Error()+"\n", http.StatusBadRequest)
		return
	}
	arch := r.PathValue("arch")
	unlock := s.lockArch(arch)
	defer unlock()

	if _, err := s.store.Head(r.Context(), key); err != nil {
		if errors.Is(err, errNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "internal error\n", http.StatusInternalServerError)
		return
	}
	if err := s.store.Delete(r.Context(), key); err != nil {
		http.Error(w, "internal error\n", http.StatusInternalServerError)
		return
	}
	if err := s.reindexDelete(r.Context(), arch, []string{name}); err != nil {
		s.writeError(w, err)
		return
	}
	s.log.Info("deleted", "key", key)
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
	for arch, names := range groupUploadedByArch(uploaded) {
		unlock := s.lockArch(arch)
		err := s.reindexPut(r.Context(), arch, names)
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

func (s *Server) reindexPut(ctx context.Context, arch string, apkNames []string) error {
	if !s.signingKeyReady() {
		return errNoSigningKey
	}
	if len(apkNames) == 0 {
		return nil
	}
	scratch, err := os.MkdirTemp("", "apk-reindex-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(scratch)

	indexKey := "os/" + arch + "/APKINDEX.tar.gz"
	source := filepath.Join(scratch, "APKINDEX.tar.gz")
	if _, err := s.fetchObject(ctx, indexKey, source); err != nil && !errors.Is(err, errNotFound) {
		return err
	}
	for _, name := range apkNames {
		if !isAPK(name) {
			continue
		}
		key, err := objectKey(arch, name)
		if err != nil {
			return err
		}
		if err := s.fetchObjectRequired(ctx, key, filepath.Join(scratch, name)); err != nil {
			return err
		}
	}
	dest := filepath.Join(scratch, "APKINDEX.out.tar.gz")
	sourceArg := ""
	if fileExists(source) {
		sourceArg = source
	}
	if err := s.indexer.Merge(arch, scratch, s.signingKey, dest, sourceArg, apkNames); err != nil {
		if isUnsupportedIncremental(err) {
			s.log.Warn("incremental merge unsupported; falling back to full-tree reindex", "arch", arch, "err", err)
			return s.reindexFull(ctx, arch)
		}
		return err
	}
	return s.commitIndex(ctx, indexKey, dest)
}

func (s *Server) reindexDelete(ctx context.Context, arch string, names []string) error {
	if !s.signingKeyReady() {
		return errNoSigningKey
	}
	scratch, err := os.MkdirTemp("", "apk-reindex-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(scratch)

	indexKey := "os/" + arch + "/APKINDEX.tar.gz"
	source := filepath.Join(scratch, "APKINDEX.tar.gz")
	ok, err := s.fetchObject(ctx, indexKey, source)
	if err != nil && !errors.Is(err, errNotFound) {
		return err
	}
	if !ok {
		return s.deleteIndex(ctx, indexKey)
	}
	dest := filepath.Join(scratch, "APKINDEX.out.tar.gz")
	if err := s.indexer.Remove(arch, scratch, s.signingKey, dest, source, names); err != nil {
		if isUnsupportedIncremental(err) {
			s.log.Warn("incremental remove unsupported; falling back to full-tree reindex", "arch", arch, "err", err)
			return s.reindexFull(ctx, arch)
		}
		return err
	}
	return s.commitIndex(ctx, indexKey, dest)
}

// reindexFull downloads every apk for arch. Used only when incremental
// merge/remove cannot produce a signed index (old melange without --merge).
func (s *Server) reindexFull(ctx context.Context, arch string) error {
	prefix := "os/" + arch + "/"
	objs, err := s.store.List(ctx, prefix)
	if err != nil {
		return err
	}
	scratch, err := os.MkdirTemp("", "apk-reindex-full-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(scratch)

	var apks []string
	for _, o := range objs {
		name := path.Base(o.Key)
		if !isAPK(name) {
			continue
		}
		if err := s.fetchObjectRequired(ctx, o.Key, filepath.Join(scratch, name)); err != nil {
			return err
		}
		apks = append(apks, name)
	}
	indexKey := prefix + "APKINDEX.tar.gz"
	dest := filepath.Join(scratch, "APKINDEX.tar.gz")
	if len(apks) == 0 {
		return s.deleteIndex(ctx, indexKey)
	}
	if err := s.indexer.Rebuild(arch, scratch, s.signingKey, dest); err != nil {
		return err
	}
	return s.commitIndex(ctx, indexKey, dest)
}

func (s *Server) fetchObject(ctx context.Context, key, dest string) (bool, error) {
	rc, _, err := s.store.Get(ctx, key)
	if err != nil {
		if errors.Is(err, errNotFound) {
			return false, errNotFound
		}
		return false, err
	}
	defer rc.Close()
	data, err := io.ReadAll(rc)
	if err != nil {
		return false, err
	}
	if err := os.WriteFile(dest, data, 0o644); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Server) fetchObjectRequired(ctx context.Context, key, dest string) error {
	ok, err := s.fetchObject(ctx, key, dest)
	if err != nil {
		return err
	}
	if !ok {
		return errNotFound
	}
	return nil
}

func (s *Server) commitIndex(ctx context.Context, indexKey, dest string) error {
	if !fileExists(dest) {
		return s.deleteIndex(ctx, indexKey)
	}
	idx, err := os.ReadFile(dest)
	if err != nil {
		return err
	}
	return s.store.Put(ctx, indexKey, bytes.NewReader(idx), int64(len(idx)), PutOpts{
		ContentType:  contentType("APKINDEX.tar.gz"),
		CacheControl: cacheControl("APKINDEX.tar.gz"),
	})
}

func (s *Server) deleteIndex(ctx context.Context, indexKey string) error {
	if err := s.store.Delete(ctx, indexKey); err != nil && !errors.Is(err, errNotFound) {
		return err
	}
	return nil
}

func groupUploadedByArch(uploaded []string) map[string][]string {
	out := make(map[string][]string)
	seen := make(map[string]map[string]struct{})
	for _, p := range uploaded {
		p = strings.Trim(filepath.ToSlash(p), "/")
		parts := strings.Split(p, "/")
		if len(parts) < 3 || parts[0] != "os" {
			continue
		}
		arch, name := parts[1], parts[2]
		if !isAPK(name) {
			continue
		}
		if seen[arch] == nil {
			seen[arch] = make(map[string]struct{})
		}
		if _, ok := seen[arch][name]; ok {
			continue
		}
		seen[arch][name] = struct{}{}
		out[arch] = append(out[arch], name)
	}
	return out
}

func (s *Server) writeObject(ctx context.Context, key string, body io.Reader, immutable bool) (storeOutcome, error) {
	limited := http.MaxBytesReader(nil, io.NopCloser(body), s.maxUpload)
	data, err := io.ReadAll(limited)
	if err != nil {
		return 0, err
	}
	name := path.Base(key)
	if isAPK(name) {
		if err := plausibleAPK(data); err != nil {
			return 0, err
		}
	}
	newSum := sha256.Sum256(data)
	newHex := hex.EncodeToString(newSum[:])
	if immutable {
		info, err := s.store.Head(ctx, key)
		if err == nil {
			oldSum, err := s.existingSHA(ctx, key, info)
			if err != nil {
				return 0, err
			}
			if bytes.Equal(oldSum, newSum[:]) {
				return storedUnchanged, nil
			}
			return 0, &apkConflict{
				Filename: name,
				Existing: oldSum,
				Uploaded: newSum[:],
			}
		}
		if !errors.Is(err, errNotFound) {
			return 0, err
		}
	}
	if err := s.store.Put(ctx, key, bytes.NewReader(data), int64(len(data)), PutOpts{
		ContentType:  contentType(name),
		CacheControl: cacheControl(name),
		SHA256:       newHex,
	}); err != nil {
		return 0, err
	}
	return storedCreated, nil
}

func (s *Server) existingSHA(ctx context.Context, key string, info ObjectInfo) ([]byte, error) {
	if info.SHA256 != "" {
		if b, err := hex.DecodeString(info.SHA256); err == nil && len(b) == sha256.Size {
			return b, nil
		}
	}
	rc, _, err := s.store.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	h := sha256.New()
	if _, err := io.Copy(h, rc); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

func (s *Server) serveObject(w http.ResponseWriter, r *http.Request, key, ctype, cache string) {
	rc, info, err := s.store.Get(r.Context(), key)
	if err != nil {
		if errors.Is(err, errNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "internal error\n", http.StatusInternalServerError)
		return
	}
	defer rc.Close()
	if info.ContentType != "" {
		ctype = info.ContentType
	}
	if info.CacheControl != "" {
		cache = info.CacheControl
	}
	if ctype != "" {
		w.Header().Set("Content-Type", ctype)
	}
	if cache != "" {
		w.Header().Set("Cache-Control", cache)
	}
	if info.Size > 0 {
		w.Header().Set("Content-Length", fmt.Sprintf("%d", info.Size))
	}
	_, _ = io.Copy(w, rc)
}

func (s *Server) listArches() ([]string, error) {
	objs, err := s.store.List(context.Background(), "os/")
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{})
	var out []string
	for _, o := range objs {
		parts := strings.Split(o.Key, "/")
		if len(parts) < 3 || parts[0] != "os" || !allowedArch(parts[1]) {
			continue
		}
		if _, ok := seen[parts[1]]; ok {
			continue
		}
		seen[parts[1]] = struct{}{}
		out = append(out, parts[1])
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
	case os.IsNotExist(err), errors.Is(err, errNotFound):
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
