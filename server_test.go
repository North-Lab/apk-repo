package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"io"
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

func TestPutRequiresToken(t *testing.T) {
	_, h := testServer(t)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/os/x86_64/foo.apk", bytes.NewBufferString("apk"))
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("no token: got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, "/os/x86_64/foo.apk", bytes.NewBufferString("apk"))
	req.Header.Set("Authorization", "Bearer wrong")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token: got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, "/os/x86_64/foo.apk", bytes.NewBufferString("apk"))
	req.Header.Set("Authorization", "Bearer "+testToken)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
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

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/os/x86_64/ok.apk", bytes.NewBufferString("apk"))
	req.Header.Set("Authorization", "Bearer "+testToken)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("valid apk put: %d %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, "/os/x86_64/.SIGN.RSA.melange.rsa.pub", bytes.NewBufferString("sig"))
	req.Header.Set("Authorization", "Bearer "+testToken)
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusCreated {
		t.Fatal("sidecar .SIGN file was stored")
	}
}

func TestDeletePackage(t *testing.T) {
	_, h := testServer(t)
	put := httptest.NewRequest(http.MethodPut, "/os/x86_64/foo.apk", bytes.NewBufferString("apk"))
	put.Header.Set("Authorization", "Bearer "+testToken)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, put)
	if rec.Code != http.StatusCreated {
		t.Fatal(rec.Body.String())
	}

	del := httptest.NewRequest(http.MethodDelete, "/os/x86_64/foo.apk", nil)
	del.Header.Set("Authorization", "Bearer "+testToken)
	rec = httptest.NewRecorder()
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
	writeTarFile(t, tw, "packages/x86_64/demo-1.0-r0.apk", "apk-bytes")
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
	put := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut, "/os/x86_64/unrar-7.1.6-r0.apk", bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+testToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	if rec := put("apk-v1"); rec.Code != http.StatusCreated {
		t.Fatalf("first put: %d %s", rec.Code, rec.Body.String())
	}
	if rec := put("apk-v1"); rec.Code != http.StatusOK {
		t.Fatalf("identical put: %d %s", rec.Code, rec.Body.String())
	}
	if rec := put("apk-v2"); rec.Code != http.StatusConflict {
		t.Fatalf("changed put: %d %s", rec.Code, rec.Body.String())
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/os/x86_64/unrar-7.1.6-r0.apk", nil))
	if rec.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Fatalf("apk cache-control %q", rec.Header().Get("Cache-Control"))
	}
}

func TestFullIndexAfterSequentialPutsAndDelete(t *testing.T) {
	_, h := testServer(t)
	put := func(name, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut, "/os/x86_64/"+name, bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+testToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	if rec := put("alpha-1.0-r0.apk", "alpha"); rec.Code != http.StatusCreated {
		t.Fatalf("put alpha: %d %s", rec.Code, rec.Body.String())
	}
	if rec := put("beta-2.0-r0.apk", "beta"); rec.Code != http.StatusCreated {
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
	hdr := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(tw, body); err != nil {
		t.Fatal(err)
	}
}
