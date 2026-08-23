package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMelangeIndexArgs(t *testing.T) {
	got := MelangeIndexArgs("x86_64", "/secrets/melange.rsa", "APKINDEX.tar.gz", []string{"a.apk", "b.apk"})
	want := []string{"index", "-o", "APKINDEX.tar.gz", "-a", "x86_64", "--signing-key", "/secrets/melange.rsa", "a.apk", "b.apk"}
	if len(got) != len(want) {
		t.Fatalf("argc %d want %d: %#v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("argv[%d]=%q want %q\nfull: %#v", i, got[i], want[i], got)
		}
	}
}

func TestFakeIndexerListsEveryAPK(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"z-1.apk", "a-1.apk"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dest := filepath.Join(dir, "APKINDEX.tar.gz")
	if err := (FakeIndexer{}).Rebuild("x86_64", dir, "/unused", dest); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	if !strings.HasPrefix(text, "# fake APKINDEX\n") {
		t.Fatalf("prefix: %q", text)
	}
	if !strings.Contains(text, "a-1.apk") || !strings.Contains(text, "z-1.apk") {
		t.Fatalf("missing apk names: %q", text)
	}
	// Deterministic order: sorted basenames.
	if !strings.Contains(text, "a-1.apk\nz-1.apk\n") {
		t.Fatalf("expected sorted listing: %q", text)
	}

	if err := os.Remove(filepath.Join(dir, "a-1.apk")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "z-1.apk")); err != nil {
		t.Fatal(err)
	}
	if err := (FakeIndexer{}).Rebuild("x86_64", dir, "/unused", dest); err != nil {
		t.Fatal(err)
	}
	if fileExists(dest) {
		t.Fatal("empty arch should remove APKINDEX.tar.gz")
	}
}

func TestMelangeProductionCommandDocumented(t *testing.T) {
	args := MelangeIndexArgs("aarch64", "$SIGNING_KEY", "APKINDEX.tar.gz", []string{"pkg.apk"})
	joined := "melange " + strings.Join(args, " ")
	if !strings.Contains(joined, "index -o APKINDEX.tar.gz -a aarch64 --signing-key $SIGNING_KEY pkg.apk") {
		t.Fatalf("first-publish command drifted: %s", joined)
	}
	merge := MelangeIndexMergeArgs("aarch64", "$SIGNING_KEY", "APKINDEX.tar.gz", "APKINDEX.tar.gz", []string{"pkg.apk"})
	merged := "melange " + strings.Join(merge, " ")
	if !strings.Contains(merged, "index -o APKINDEX.tar.gz -a aarch64 --signing-key $SIGNING_KEY --merge --source APKINDEX.tar.gz pkg.apk") {
		t.Fatalf("merge command drifted: %s", merged)
	}
	sign := MelangeSignIndexArgs("$SIGNING_KEY", "APKINDEX.tar.gz")
	if strings.Join(sign, " ") != "sign-index --signing-key $SIGNING_KEY --force APKINDEX.tar.gz" {
		t.Fatalf("sign-index drifted: %#v", sign)
	}
	script, err := os.ReadFile("scripts/reindex.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(script), "melange index -o APKINDEX.tar.gz -a") {
		t.Fatal("scripts/reindex.sh should document the real melange index command")
	}
}

func TestFakeIndexerMergeAndRemove(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "APKINDEX.tar.gz")
	if err := writeFakeIndex(src, []string{"one-1.0-r0.apk"}); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "out.tar.gz")
	if err := (FakeIndexer{}).Merge("x86_64", dir, "/unused", dest, src, []string{"two-1.0-r0.apk"}); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "one-1.0-r0.apk") || !strings.Contains(string(body), "two-1.0-r0.apk") {
		t.Fatalf("merge: %q", body)
	}
	if err := (FakeIndexer{}).Remove("x86_64", dir, "/unused", dest, dest, []string{"one-1.0-r0.apk"}); err != nil {
		t.Fatal(err)
	}
	body, err = os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "one-1.0-r0.apk") || !strings.Contains(string(body), "two-1.0-r0.apk") {
		t.Fatalf("remove: %q", body)
	}
}
