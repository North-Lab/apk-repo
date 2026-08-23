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
	// Production shells out to:
	//   melange index -o APKINDEX.tar.gz -a <arch> --signing-key $SIGNING_KEY *.apk
	// scripts/reindex.sh runs the same command. This test pins the argv builder.
	args := MelangeIndexArgs("aarch64", "$SIGNING_KEY", "APKINDEX.tar.gz", []string{"pkg.apk"})
	joined := "melange " + strings.Join(args, " ")
	if !strings.Contains(joined, "index -o APKINDEX.tar.gz -a aarch64 --signing-key $SIGNING_KEY pkg.apk") {
		t.Fatalf("production command drifted: %s", joined)
	}
	script, err := os.ReadFile("scripts/reindex.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(script), "melange index -o APKINDEX.tar.gz -a") {
		t.Fatal("scripts/reindex.sh should document the real melange index command")
	}
}
