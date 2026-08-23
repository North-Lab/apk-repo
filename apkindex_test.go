package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"strings"
	"testing"
)

func TestFilterAPKINDEXRemovesNamedPackage(t *testing.T) {
	text := []byte("C:aaa\nP:one\nV:1.0-r0\n\nC:bbb\nP:two\nV:1.0-r0\n\n")
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	hdr := &tar.Header{Name: "APKINDEX", Mode: 0o644, Size: int64(len(text))}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(text); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}

	out, kept, err := removeNamesFromIndexArchive(buf.Bytes(), []string{"one-1.0-r0.apk"})
	if err != nil {
		t.Fatal(err)
	}
	if kept != 1 {
		t.Fatalf("kept %d", kept)
	}
	if strings.Contains(string(out), "P:one") || !strings.Contains(string(out), "P:two") {
		t.Fatalf("filtered: %q", out)
	}
}

func TestValidateUploadedIndex(t *testing.T) {
	signed := makeIndexArchive([]string{"foo-1.0-r0.apk"}, true)
	pkgs, err := validateUploadedIndex(signed)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 1 || pkgs[0] != "foo-1.0-r0.apk" {
		t.Fatalf("signed packages: %v", pkgs)
	}

	for _, name := range allowedIndexSigners {
		got, err := validateUploadedIndex(indexArchiveWithSigner([]string{"foo-1.0-r0.apk"}, name))
		if err != nil {
			t.Fatalf("lab signer %s: %v", name, err)
		}
		if len(got) != 1 || got[0] != "foo-1.0-r0.apk" {
			t.Fatalf("lab signer %s packages: %v", name, got)
		}
	}

	unsigned := makeIndexArchive([]string{"foo-1.0-r0.apk"}, false)
	if _, err := validateUploadedIndex(unsigned); err != nil {
		t.Fatalf("unsigned index (no SIGN member) should be accepted: %v", err)
	}

	if _, err := validateUploadedIndex([]byte("not-gzip")); !errors.Is(err, errNotIndex) {
		t.Fatalf("junk: %v", err)
	}

	for _, name := range []string{
		".SIGN.RSA.other.pub",
		".SIGN.RSA256.other.rsa",
		".SIGN.RSA256.other.rsa.pub",
	} {
		wrong := indexArchiveWithSigner([]string{"foo-1.0-r0.apk"}, name)
		if _, err := validateUploadedIndex(wrong); !errors.Is(err, errNotIndex) {
			t.Fatalf("foreign signer %s: %v", name, err)
		}
	}
}

func TestDroppedPackageIDs(t *testing.T) {
	existing := []string{"alpha-1.0-r0.apk", "beta-2.0-r0.apk"}
	if got := droppedPackageIDs(existing, []string{"alpha-1.0-r0.apk", "beta-2.0-r0.apk", "gamma-3.0-r0.apk"}); len(got) != 0 {
		t.Fatalf("superset dropped %v", got)
	}
	got := droppedPackageIDs(existing, []string{"alpha-1.0-r0.apk"})
	if len(got) != 1 || got[0] != "beta-2.0-r0.apk" {
		t.Fatalf("drop: %v", got)
	}
	if got := droppedPackageIDs(nil, []string{"alpha-1.0-r0.apk"}); len(got) != 0 {
		t.Fatalf("first upload dropped %v", got)
	}
}

func indexArchiveWithSigner(packages []string, signer string) []byte {
	var text strings.Builder
	for _, name := range packages {
		pkg, ver, ok := splitAPKIdentity(name)
		if !ok {
			continue
		}
		text.WriteString("P:" + pkg + "\nV:" + ver + "\n\n")
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := []byte(text.String())
	_ = tw.WriteHeader(&tar.Header{Name: "APKINDEX", Mode: 0o644, Size: int64(len(body))})
	_, _ = tw.Write(body)
	sig := []byte("test-signature")
	_ = tw.WriteHeader(&tar.Header{Name: signer, Mode: 0o644, Size: int64(len(sig))})
	_, _ = tw.Write(sig)
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}
