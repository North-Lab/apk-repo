package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testToken = "test-publish-token"

func testServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	dir := t.TempDir()
	key := filepath.Join(dir, "bundled.pub")
	if err := os.WriteFile(key, []byte("-----BEGIN PUBLIC KEY-----\ntest\n-----END PUBLIC KEY-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sign := filepath.Join(dir, "melange.rsa")
	if err := os.WriteFile(sign, []byte("dummy-signing-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(Config{
		DataDir:    dir,
		Token:      testToken,
		BundledKey: key,
		SigningKey: sign,
		Indexer:    FakeIndexer{},
		MaxUpload:  1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	return s, s.Handler()
}

func TestPublicKeyAndEmptyRepo(t *testing.T) {
	_, h := testServer(t)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/os/melange.rsa.pub", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("pubkey status %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "BEGIN PUBLIC KEY") {
		t.Fatalf("pubkey body: %s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/melange.rsa.pub", nil))
	if rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != "/os/melange.rsa.pub" {
		t.Fatalf("root pubkey redirect: %d %s", rec.Code, rec.Header().Get("Location"))
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/os/x86_64/APKINDEX.tar.gz", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("empty index should 404, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status page %d", rec.Code)
	}
}

func putAPK(h http.Handler, name string, body []byte, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPut, "/os/x86_64/"+name, bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestPutRequiresToken(t *testing.T) {
	_, h := testServer(t)
	body := dummyAPK("foo", "1.0-r0")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/os/x86_64/foo.apk", bytes.NewReader(body))
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("no token: got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, "/os/x86_64/foo.apk", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer wrong")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token: got %d", rec.Code)
	}

	if rec = putAPK(h, "foo.apk", body, testToken); rec.Code != http.StatusCreated {
		t.Fatalf("good token: got %d body %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/os/x86_64/APKINDEX.tar.gz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("get rebuilt index %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "foo.apk") {
		t.Fatalf("index body %q", rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("index cache-control %q", rec.Header().Get("Cache-Control"))
	}
}

func TestPathSafetyRejected(t *testing.T) {
	_, h := testServer(t)
	paths := []string{
		"/os/x86_64/../melange.rsa.pub",
		"/os/x86_64/evil.sh",
		"/os/../x86_64/foo.apk",
		"/os/x86_64/foo.apk.exe",
	}
	for _, p := range paths {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPut, p, bytes.NewBufferString("x"))
		req.Header.Set("Authorization", "Bearer "+testToken)
		h.ServeHTTP(rec, req)
		if rec.Code == http.StatusCreated || rec.Code == http.StatusOK {
			t.Errorf("path %s unexpectedly stored (status %d)", p, rec.Code)
		}
	}

	if rec := putAPK(h, "ok.apk", dummyAPK("ok", "1.0-r0"), testToken); rec.Code != http.StatusCreated {
		t.Fatalf("valid apk put: %d %s", rec.Code, rec.Body.String())
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/os/x86_64/.SIGN.RSA.melange.rsa.pub", bytes.NewBufferString("sig"))
	req.Header.Set("Authorization", "Bearer "+testToken)
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusCreated {
		t.Fatal("sidecar .SIGN file was stored")
	}
}

func TestDeletePackage(t *testing.T) {
	_, h := testServer(t)
	if rec := putAPK(h, "foo.apk", dummyAPK("foo", "1.0-r0"), testToken); rec.Code != http.StatusCreated {
		t.Fatal(rec.Body.String())
	}

	del := httptest.NewRequest(http.MethodDelete, "/os/x86_64/foo.apk", nil)
	del.Header.Set("Authorization", "Bearer "+testToken)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, del)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/os/x86_64/foo.apk", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("after delete %d", rec.Code)
	}
}

func TestPublishTarAndZipSlip(t *testing.T) {
	s, h := testServer(t)

	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	demo := dummyAPK("demo", "1.0-r0")
	writeTarBytes(t, tw, "packages/x86_64/demo-1.0-r0.apk", demo)
	writeTarFile(t, tw, "packages/x86_64/APKINDEX.tar.gz", "index-bytes")
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/publish", bytes.NewReader(buf.Bytes()))
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("Content-Type", "application/gzip")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("publish tar: %d %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/os/x86_64/APKINDEX.tar.gz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("served rebuilt index %d %q", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "demo-1.0-r0.apk") {
		t.Fatalf("rebuilt index missing apk: %q", body)
	}
	if strings.Contains(body, "index-bytes") {
		t.Fatalf("uploaded APKINDEX was stored instead of rebuilt: %q", body)
	}

	// zip-slip must not write outside os/
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	w, err := zw.Create("../evil.apk")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("nope"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/publish", bytes.NewReader(zbuf.Bytes()))
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("Content-Type", "application/zip")
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusCreated {
		t.Fatal("zip slip unexpectedly accepted")
	}
	root := filepath.Join(s.dataDir, "..", "evil.apk")
	if fileExists(filepath.Clean(root)) && strings.HasPrefix(filepath.Clean(root), filepath.Dir(s.dataDir)) {
		// only fail if a file escaped into the parent of dataDir
	}
	escaped := filepath.Join(filepath.Dir(s.dataDir), "evil.apk")
	if fileExists(escaped) {
		t.Fatal("zip slip wrote outside data dir")
	}
}

func TestAPKOverwriteConflict(t *testing.T) {
	_, h := testServer(t)
	v1 := dummyAPK("unrar", "7.1.6-r0")
	v2 := dummyAPK("unrar", "7.1.6-r0-rebuilt")
	if rec := putAPK(h, "unrar-7.1.6-r0.apk", v1, testToken); rec.Code != http.StatusCreated {
		t.Fatalf("first put: %d %s", rec.Code, rec.Body.String())
	}
	if rec := putAPK(h, "unrar-7.1.6-r0.apk", v1, testToken); rec.Code != http.StatusOK {
		t.Fatalf("identical put: %d %s", rec.Code, rec.Body.String())
	}
	rec := putAPK(h, "unrar-7.1.6-r0.apk", v2, testToken)
	if rec.Code != http.StatusConflict {
		t.Fatalf("changed put: %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("409 content-type %q", rec.Header().Get("Content-Type"))
	}
	body := rec.Body.String()
	for _, want := range []string{
		`"filename":"unrar-7.1.6-r0.apk"`,
		`"existing_sha256"`,
		`"uploaded_sha256"`,
		"package.epoch",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("409 body missing %s: %s", want, body)
		}
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/os/x86_64/unrar-7.1.6-r0.apk", nil))
	if rec.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Fatalf("apk cache-control %q", rec.Header().Get("Cache-Control"))
	}
}

func TestFullIndexAfterSequentialPutsAndDelete(t *testing.T) {
	_, h := testServer(t)
	if rec := putAPK(h, "alpha-1.0-r0.apk", dummyAPK("alpha", "1.0-r0"), testToken); rec.Code != http.StatusCreated {
		t.Fatalf("put alpha: %d %s", rec.Code, rec.Body.String())
	}
	if rec := putAPK(h, "beta-2.0-r0.apk", dummyAPK("beta", "2.0-r0"), testToken); rec.Code != http.StatusCreated {
		t.Fatalf("put beta: %d %s", rec.Code, rec.Body.String())
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/os/x86_64/APKINDEX.tar.gz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("index after two puts: %d", rec.Code)
	}
	idx := rec.Body.String()
	if !strings.Contains(idx, "alpha-1.0-r0.apk") || !strings.Contains(idx, "beta-2.0-r0.apk") {
		t.Fatalf("index should list both apks, got %q", idx)
	}

	del := httptest.NewRequest(http.MethodDelete, "/os/x86_64/alpha-1.0-r0.apk", nil)
	del.Header.Set("Authorization", "Bearer "+testToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, del)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete alpha: %d %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/os/x86_64/APKINDEX.tar.gz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("index after delete: %d", rec.Code)
	}
	idx = rec.Body.String()
	if strings.Contains(idx, "alpha-1.0-r0.apk") {
		t.Fatalf("deleted apk still in index: %q", idx)
	}
	if !strings.Contains(idx, "beta-2.0-r0.apk") {
		t.Fatalf("remaining apk missing from index: %q", idx)
	}
}

func TestPutIndexRejected(t *testing.T) {
	_, h := testServer(t)
	req := httptest.NewRequest(http.MethodPut, "/os/x86_64/APKINDEX.tar.gz", bytes.NewBufferString("rogue-index"))
	req.Header.Set("Authorization", "Bearer "+testToken)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT index: got %d want 400; body %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "server owns") {
		t.Fatalf("error should say the server owns the index: %s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/os/x86_64/APKINDEX.tar.gz", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("rejected index PUT must not store a file, got %d", rec.Code)
	}

	del := httptest.NewRequest(http.MethodDelete, "/os/x86_64/APKINDEX.tar.gz", nil)
	del.Header.Set("Authorization", "Bearer "+testToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, del)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("DELETE index: got %d want 400", rec.Code)
	}
}

func TestPublishWithoutSigningKeyFailsClosed(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "bundled.pub")
	if err := os.WriteFile(key, []byte("-----BEGIN PUBLIC KEY-----\ntest\n-----END PUBLIC KEY-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(Config{
		DataDir:    dir,
		Token:      testToken,
		BundledKey: key,
		Indexer:    FakeIndexer{},
		MaxUpload:  1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/os/melange.rsa.pub", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET pubkey without signing key: %d", rec.Code)
	}

	put := httptest.NewRequest(http.MethodPut, "/os/x86_64/foo.apk", bytes.NewBufferString("apk"))
	put.Header.Set("Authorization", "Bearer "+testToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, put)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("PUT without SIGNING_KEY: got %d want 503; body %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "SIGNING_KEY") {
		t.Fatalf("503 body should mention SIGNING_KEY: %s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/os/x86_64/foo.apk", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("failed-closed PUT must not store the apk, got %d", rec.Code)
	}

	del := httptest.NewRequest(http.MethodDelete, "/os/x86_64/foo.apk", nil)
	del.Header.Set("Authorization", "Bearer "+testToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, del)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("DELETE without SIGNING_KEY: got %d want 503", rec.Code)
	}
}

func TestPoisonAPKRejected(t *testing.T) {
	s, h := testServer(t)
	first := dummyAPK("keep", "1.0-r0")
	if rec := putAPK(h, "keep-1.0-r0.apk", first, testToken); rec.Code != http.StatusCreated {
		t.Fatalf("seed: %d %s", rec.Code, rec.Body.String())
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/os/x86_64/APKINDEX.tar.gz", nil))
	if rec.Code != http.StatusOK {
		t.Fatal(rec.Code)
	}
	oldIndex := rec.Body.String()

	if rec := putAPK(h, "junk-1.0-r0.apk", []byte("this-is-not-an-apk"), testToken); rec.Code != http.StatusBadRequest {
		t.Fatalf("garbage PUT: got %d want 400; %s", rec.Code, rec.Body.String())
	}
	if fileExists(filepath.Join(s.dataDir, "os", "x86_64", "junk-1.0-r0.apk")) {
		t.Fatal("poison apk must not be stored")
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/os/x86_64/APKINDEX.tar.gz", nil))
	if rec.Body.String() != oldIndex {
		t.Fatalf("index changed after poison PUT:\n%s\nvs\n%s", rec.Body.String(), oldIndex)
	}
}

type failIfPresent struct {
	inner Indexer
	name  string
	err   error
}

func (f failIfPresent) Rebuild(arch, archDir, key, dest string) error {
	names, err := listAPKs(archDir)
	if err != nil {
		return err
	}
	for _, n := range names {
		if n == f.name {
			return f.err
		}
	}
	return f.inner.Rebuild(arch, archDir, key, dest)
}

func (f failIfPresent) Merge(arch, workDir, key, dest, source string, apks []string) error {
	for _, n := range apks {
		if n == f.name {
			return f.err
		}
	}
	return f.inner.Merge(arch, workDir, key, dest, source, apks)
}

func (f failIfPresent) Remove(arch, workDir, key, dest, source string, names []string) error {
	return f.inner.Remove(arch, workDir, key, dest, source, names)
}

func TestReindexFailureRollsBackNewAPK(t *testing.T) {
	s, h := testServer(t)
	first := dummyAPK("first", "1.0-r0")
	if rec := putAPK(h, "first-1.0-r0.apk", first, testToken); rec.Code != http.StatusCreated {
		t.Fatalf("first: %d %s", rec.Code, rec.Body.String())
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/os/x86_64/APKINDEX.tar.gz", nil))
	oldIndex := rec.Body.String()

	s.indexer = failIfPresent{inner: FakeIndexer{}, name: "second-1.0-r0.apk", err: errors.New("forced index failure")}
	if rec := putAPK(h, "second-1.0-r0.apk", dummyAPK("second", "1.0-r0"), testToken); rec.Code != http.StatusInternalServerError {
		t.Fatalf("forced fail: got %d want 500; %s", rec.Code, rec.Body.String())
	}
	if fileExists(filepath.Join(s.dataDir, "os", "x86_64", "second-1.0-r0.apk")) {
		t.Fatal("new apk must be deleted when reindex fails")
	}
	if !fileExists(filepath.Join(s.dataDir, "os", "x86_64", "first-1.0-r0.apk")) {
		t.Fatal("existing apk must remain")
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/os/x86_64/APKINDEX.tar.gz", nil))
	if rec.Body.String() != oldIndex || !strings.Contains(rec.Body.String(), "first-1.0-r0.apk") {
		t.Fatalf("old index must remain: %q", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "second-1.0-r0.apk") {
		t.Fatal("failed apk must not appear in index")
	}

	s.indexer = FakeIndexer{}
	if rec := putAPK(h, "third-1.0-r0.apk", dummyAPK("third", "1.0-r0"), testToken); rec.Code != http.StatusCreated {
		t.Fatalf("later good PUT: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/os/x86_64/APKINDEX.tar.gz", nil))
	idx := rec.Body.String()
	if !strings.Contains(idx, "first-1.0-r0.apk") || !strings.Contains(idx, "third-1.0-r0.apk") {
		t.Fatalf("index after recovery: %q", idx)
	}
	if strings.Contains(idx, "second-1.0-r0.apk") {
		t.Fatal("rolled-back apk leaked into later index")
	}
}

func TestPublishRequiresAuth(t *testing.T) {
	_, h := testServer(t)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/publish", bytes.NewBufferString("x")))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("got %d", rec.Code)
	}
}

func writeTarFile(t *testing.T, tw *tar.Writer, name, body string) {
	t.Helper()
	writeTarBytes(t, tw, name, []byte(body))
}

func writeTarBytes(t *testing.T, tw *tar.Writer, name string, body []byte) {
	t.Helper()
	hdr := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
}
