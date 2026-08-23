package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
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

func putIndex(h http.Handler, body []byte, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPut, "/os/x86_64/APKINDEX.tar.gz", bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestGetAPKHonorsByteRange(t *testing.T) {
	stores := []struct {
		name  string
		store func(t *testing.T) Store
	}{
		{"fs", func(t *testing.T) Store {
			st, err := NewFSStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			return st
		}},
		{"mem", func(t *testing.T) Store { return NewMemStore() }},
		{"s3", func(t *testing.T) Store { return NewS3StoreWithClient(newFakeS3(), "apk-repo", "repo") }},
	}
	for _, tc := range stores {
		t.Run(tc.name, func(t *testing.T) {
			s, err := NewServer(Config{
				DataDir:    t.TempDir(),
				Token:      testToken,
				BundledKey: writeTempPub(t),
				Store:      tc.store(t),
				MaxUpload:  1 << 20,
			})
			if err != nil {
				t.Fatal(err)
			}
			h := s.Handler()
			body := dummyAPK("foo", "1.0-r0")
			if rec := putAPK(h, "foo-1.0-r0.apk", body, testToken); rec.Code != http.StatusCreated {
				t.Fatalf("PUT: %d %s", rec.Code, rec.Body.String())
			}

			req := httptest.NewRequest(http.MethodGet, "/os/x86_64/foo-1.0-r0.apk", nil)
			req.Header.Set("Range", "bytes=0-0")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusPartialContent {
				t.Fatalf("Range GET: got %d want 206; body %q", rec.Code, rec.Body.String())
			}
			if rec.Body.Len() != 1 {
				t.Fatalf("Range GET length %d want 1", rec.Body.Len())
			}
			if rec.Body.Bytes()[0] != body[0] {
				t.Fatalf("Range GET byte %x want %x", rec.Body.Bytes()[0], body[0])
			}
			cr := rec.Header().Get("Content-Range")
			if cr == "" {
				t.Fatal("206 missing Content-Range")
			}
			if !strings.HasPrefix(cr, "bytes 0-0/") {
				t.Fatalf("Content-Range %q", cr)
			}
			if rec.Header().Get("Accept-Ranges") != "bytes" {
				t.Fatalf("Accept-Ranges %q", rec.Header().Get("Accept-Ranges"))
			}

			full := httptest.NewRecorder()
			h.ServeHTTP(full, httptest.NewRequest(http.MethodGet, "/os/x86_64/foo-1.0-r0.apk", nil))
			if full.Code != http.StatusOK {
				t.Fatalf("full GET: %d", full.Code)
			}
			if full.Body.Len() != len(body) {
				t.Fatalf("full GET length %d want %d", full.Body.Len(), len(body))
			}
			if !bytes.Equal(full.Body.Bytes(), body) {
				t.Fatal("full GET body mismatch")
			}
			if full.Header().Get("Accept-Ranges") != "bytes" {
				t.Fatalf("full GET Accept-Ranges %q", full.Header().Get("Accept-Ranges"))
			}
			if full.Header().Get("Content-Length") != fmt.Sprintf("%d", len(body)) {
				t.Fatalf("full GET Content-Length %q", full.Header().Get("Content-Length"))
			}
		})
	}
}

func TestGetAPKRangeDataTarballChecksum(t *testing.T) {
	_, h := testServer(t)
	apk := dummySignedAPK("unrar", "7.2.7-r1", "payload-for-data-tarball")
	if rec := putAPK(h, "unrar-7.2.7-r1.apk", apk, testToken); rec.Code != http.StatusCreated {
		t.Fatalf("PUT: %d %s", rec.Code, rec.Body.String())
	}
	offsets := gzipMemberOffsets(apk)
	if len(offsets) < 2 {
		t.Fatalf("expected concatenated gzip members, got %v", offsets)
	}
	dataStart := offsets[len(offsets)-1]
	data := apk[dataStart:]
	want := sha256.Sum256(data)

	req := httptest.NewRequest(http.MethodGet, "/os/x86_64/unrar-7.2.7-r1.apk", nil)
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-", dataStart))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusPartialContent {
		t.Fatalf("data range: %d %s", rec.Code, rec.Body.String())
	}
	got := sha256.Sum256(rec.Body.Bytes())
	if got != want {
		t.Fatalf("ranged data sha256 %x want %x (start=%d len=%d)", got, want, dataStart, rec.Body.Len())
	}
	if rec.Header().Get("Content-Range") == "" {
		t.Fatal("missing Content-Range on data tarball range")
	}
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
	if rec.Code != http.StatusNotFound {
		t.Fatalf("PUT apk must not create an index, got %d", rec.Code)
	}

	if rec = putIndex(h, makeIndexArchive([]string{"foo-1.0-r0.apk"}, true), testToken); rec.Code != http.StatusCreated {
		t.Fatalf("PUT index: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/os/x86_64/APKINDEX.tar.gz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("get CI index %d", rec.Code)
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
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/os/x86_64/demo-1.0-r0.apk", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("published apk %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/os/x86_64/APKINDEX.tar.gz", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("archive APKINDEX members are ignored; got %d", rec.Code)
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

func TestIndexDropGuardAndSuperset(t *testing.T) {
	_, h := testServer(t)
	if rec := putAPK(h, "alpha-1.0-r0.apk", dummyAPK("alpha", "1.0-r0"), testToken); rec.Code != http.StatusCreated {
		t.Fatalf("put alpha: %d %s", rec.Code, rec.Body.String())
	}
	if rec := putAPK(h, "beta-2.0-r0.apk", dummyAPK("beta", "2.0-r0"), testToken); rec.Code != http.StatusCreated {
		t.Fatalf("put beta: %d %s", rec.Code, rec.Body.String())
	}
	two := makeIndexArchive([]string{"alpha-1.0-r0.apk", "beta-2.0-r0.apk"}, true)
	if rec := putIndex(h, two, testToken); rec.Code != http.StatusCreated {
		t.Fatalf("two-package index: %d %s", rec.Code, rec.Body.String())
	}

	one := makeIndexArchive([]string{"alpha-1.0-r0.apk"}, true)
	rec := putIndex(h, one, testToken)
	if rec.Code != http.StatusConflict {
		t.Fatalf("one-package over two: got %d want 409; %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "beta-2.0-r0.apk") {
		t.Fatalf("409 should list dropped names: %s", rec.Body.String())
	}

	got := httptest.NewRecorder()
	h.ServeHTTP(got, httptest.NewRequest(http.MethodGet, "/os/x86_64/APKINDEX.tar.gz", nil))
	if got.Code != http.StatusOK {
		t.Fatal(got.Code)
	}
	oldPkgs, _, err := inspectIndexArchive(got.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if dropped := droppedPackageIDs(oldPkgs, []string{"alpha-1.0-r0.apk", "beta-2.0-r0.apk"}); len(dropped) != 0 {
		t.Fatalf("catalog changed after rejected drop: %v", oldPkgs)
	}

	three := makeIndexArchive([]string{"alpha-1.0-r0.apk", "beta-2.0-r0.apk", "gamma-3.0-r0.apk"}, true)
	if rec := putIndex(h, three, testToken); rec.Code != http.StatusCreated {
		t.Fatalf("superset index: %d %s", rec.Code, rec.Body.String())
	}

	del := httptest.NewRequest(http.MethodDelete, "/os/x86_64/APKINDEX.tar.gz", nil)
	del.Header.Set("Authorization", "Bearer "+testToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, del)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("DELETE index: got %d want 400", rec.Code)
	}
}

func TestPutIndexRejectsWrongSigner(t *testing.T) {
	_, h := testServer(t)
	for _, name := range []string{".SIGN.RSA.other.pub", ".SIGN.RSA256.other.rsa"} {
		body := indexArchiveWithSigner([]string{"foo-1.0-r0.apk"}, name)
		if rec := putIndex(h, body, testToken); rec.Code != http.StatusBadRequest {
			t.Fatalf("wrong signer %s: got %d want 400; %s", name, rec.Code, rec.Body.String())
		}
	}

	ok := indexArchiveWithSigner([]string{"foo-1.0-r0.apk"}, ".SIGN.RSA256.melange.rsa")
	if rec := putIndex(h, ok, testToken); rec.Code != http.StatusCreated {
		t.Fatalf("lab RSA256 signer: got %d want 201; %s", rec.Code, rec.Body.String())
	}
}

func TestPutIndexIdenticalBytesOK(t *testing.T) {
	_, h := testServer(t)
	idx := makeIndexArchive([]string{"foo-1.0-r0.apk"}, true)
	if rec := putIndex(h, idx, testToken); rec.Code != http.StatusCreated {
		t.Fatalf("first index: %d %s", rec.Code, rec.Body.String())
	}
	if rec := putIndex(h, idx, testToken); rec.Code != http.StatusOK {
		t.Fatalf("identical index: %d %s", rec.Code, rec.Body.String())
	}
}

func TestPutIndexRejectsJunk(t *testing.T) {
	_, h := testServer(t)
	req := httptest.NewRequest(http.MethodPut, "/os/x86_64/APKINDEX.tar.gz", bytes.NewBufferString("rogue-index"))
	req.Header.Set("Authorization", "Bearer "+testToken)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT junk index: got %d want 400; body %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/os/x86_64/APKINDEX.tar.gz", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("junk index must not be stored, got %d", rec.Code)
	}
}

func TestServerStartsWithoutSigningKey(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "bundled.pub")
	if err := os.WriteFile(key, []byte("-----BEGIN PUBLIC KEY-----\ntest\n-----END PUBLIC KEY-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(Config{
		DataDir:    dir,
		Token:      testToken,
		BundledKey: key,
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

	body := dummyAPK("foo", "1.0-r0")
	if rec := putAPK(h, "foo-1.0-r0.apk", body, testToken); rec.Code != http.StatusCreated {
		t.Fatalf("PUT apk without SIGNING_KEY: got %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/os/x86_64/foo-1.0-r0.apk", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET apk: %d", rec.Code)
	}
	if rec := putIndex(h, makeIndexArchive([]string{"foo-1.0-r0.apk"}, true), testToken); rec.Code != http.StatusCreated {
		t.Fatalf("PUT index without SIGNING_KEY: %d %s", rec.Code, rec.Body.String())
	}

	del := httptest.NewRequest(http.MethodDelete, "/os/x86_64/foo-1.0-r0.apk", nil)
	del.Header.Set("Authorization", "Bearer "+testToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, del)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE without SIGNING_KEY: got %d", rec.Code)
	}
}

func TestPoisonAPKRejected(t *testing.T) {
	s, h := testServer(t)
	first := dummyAPK("keep", "1.0-r0")
	if rec := putAPK(h, "keep-1.0-r0.apk", first, testToken); rec.Code != http.StatusCreated {
		t.Fatalf("seed: %d %s", rec.Code, rec.Body.String())
	}
	idx := makeIndexArchive([]string{"keep-1.0-r0.apk"}, true)
	if rec := putIndex(h, idx, testToken); rec.Code != http.StatusCreated {
		t.Fatalf("seed index: %d %s", rec.Code, rec.Body.String())
	}

	if rec := putAPK(h, "junk-1.0-r0.apk", []byte("this-is-not-an-apk"), testToken); rec.Code != http.StatusBadRequest {
		t.Fatalf("garbage PUT: got %d want 400; %s", rec.Code, rec.Body.String())
	}
	if fileExists(filepath.Join(s.dataDir, "os", "x86_64", "junk-1.0-r0.apk")) {
		t.Fatal("poison apk must not be stored")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/os/x86_64/APKINDEX.tar.gz", nil))
	if rec.Code != http.StatusOK {
		t.Fatal(rec.Code)
	}
	pkgs, _, err := inspectIndexArchive(rec.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if dropped := droppedPackageIDs(pkgs, []string{"keep-1.0-r0.apk"}); len(dropped) != 0 {
		t.Fatalf("index changed after poison PUT: %v", pkgs)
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
