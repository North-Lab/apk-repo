package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestFSStoreRoundTrip(t *testing.T) {
	st, err := NewFSStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	body := dummyAPK("a", "1.0-r0")
	if err := st.Put(ctx, "os/x86_64/a-1.0-r0.apk", bytes.NewReader(body), int64(len(body)), PutOpts{
		CacheControl: cacheControl("a-1.0-r0.apk"),
		SHA256:       "abc",
	}); err != nil {
		t.Fatal(err)
	}
	info, err := st.Head(ctx, "os/x86_64/a-1.0-r0.apk")
	if err != nil {
		t.Fatal(err)
	}
	if info.Size != int64(len(body)) {
		t.Fatalf("size %d", info.Size)
	}
	rc, got, err := st.Get(ctx, "os/x86_64/a-1.0-r0.apk")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(rc)
	rc.Close()
	if !bytes.Equal(raw, body) || got.Key != "os/x86_64/a-1.0-r0.apk" {
		t.Fatalf("get mismatch key=%s", got.Key)
	}
	list, err := st.List(ctx, "os/x86_64/")
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %v %#v", err, list)
	}
	if err := st.Delete(ctx, "os/x86_64/a-1.0-r0.apk"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Head(ctx, "os/x86_64/a-1.0-r0.apk"); !isNotFound(err) {
		t.Fatalf("expected not found, got %v", err)
	}
}

func TestFSStoreTwoApksIndex(t *testing.T) {
	st, err := NewFSStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	assertTwoApkIndex(t, st)
}

func TestMemStoreTwoApksIndex(t *testing.T) {
	assertTwoApkIndex(t, NewMemStore())
}

func assertTwoApkIndex(t *testing.T, st Store) {
	t.Helper()
	s, err := NewServer(Config{
		DataDir:    t.TempDir(),
		Token:      testToken,
		BundledKey: writeTempPub(t),
		SigningKey: writeTempSign(t),
		Indexer:    FakeIndexer{},
		Store:      st,
		MaxUpload:  1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	if rec := putAPK(h, "one-1.0-r0.apk", dummyAPK("one", "1.0-r0"), testToken); rec.Code != http.StatusCreated {
		t.Fatalf("one: %d %s", rec.Code, rec.Body.String())
	}
	if rec := putAPK(h, "two-1.0-r0.apk", dummyAPK("two", "1.0-r0"), testToken); rec.Code != http.StatusCreated {
		t.Fatalf("two: %d %s", rec.Code, rec.Body.String())
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/os/x86_64/APKINDEX.tar.gz", nil))
	if rec.Code != http.StatusOK {
		t.Fatal(rec.Code)
	}
	idx := rec.Body.String()
	if !strings.Contains(idx, "one-1.0-r0.apk") || !strings.Contains(idx, "two-1.0-r0.apk") {
		t.Fatalf("store index: %q", idx)
	}
}

func isNotFound(err error) bool {
	return err != nil && (err == errNotFound || strings.Contains(err.Error(), "not found"))
}

func writeTempPub(t *testing.T) string {
	t.Helper()
	p := t.TempDir() + "/bundled.pub"
	if err := os.WriteFile(p, []byte("-----BEGIN PUBLIC KEY-----\ntest\n-----END PUBLIC KEY-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func writeTempSign(t *testing.T) string {
	t.Helper()
	p := t.TempDir() + "/melange.rsa"
	if err := os.WriteFile(p, []byte("dummy-signing-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
