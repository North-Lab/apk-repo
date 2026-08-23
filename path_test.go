package main

import (
	"path/filepath"
	"testing"
)

func TestAllowedFilename(t *testing.T) {
	ok := []string{
		"unrar-7.1.6-r0.apk",
		"foo.apk",
		"APKINDEX.tar.gz",
		"pkg+compat-1.0-r0.apk",
	}
	for _, name := range ok {
		if !allowedFilename(name) {
			t.Errorf("expected allowed filename %q", name)
		}
	}
	bad := []string{
		"",
		"..",
		"../evil.apk",
		"evil.sh",
		".bashrc",
		"APKINDEX",
		"foo.apk.exe",
		"foo.apk/../bar.apk",
		"..apk",
		".SIGN.RSA.melange.rsa.pub",
	}
	for _, name := range bad {
		if allowedFilename(name) {
			t.Errorf("expected rejected filename %q", name)
		}
	}
}

func TestAllowedArch(t *testing.T) {
	for _, arch := range []string{"x86_64", "aarch64", "armv7", "riscv64"} {
		if !allowedArch(arch) {
			t.Errorf("expected allowed arch %q", arch)
		}
	}
	for _, arch := range []string{"", "..", "../x86_64", "x86_64/..", "x86/64", ".", "foo/bar"} {
		if allowedArch(arch) {
			t.Errorf("expected rejected arch %q", arch)
		}
	}
}

func TestResolveOSPathTraversal(t *testing.T) {
	dir := t.TempDir()
	if _, err := resolveOSPath(dir, "x86_64", "../etc/passwd"); err == nil {
		t.Fatal("expected traversal reject")
	}
	if _, err := resolveOSPath(dir, "..", "foo.apk"); err == nil {
		t.Fatal("expected bad arch reject")
	}
	got, err := resolveOSPath(dir, "x86_64", "foo.apk")
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(dir, "os", "x86_64", "foo.apk")
	if got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

func TestArchiveDest(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name, arch string
		ok         bool
		wantSuffix string
	}{
		{"packages/x86_64/foo.apk", "", true, filepath.Join("os", "x86_64", "foo.apk")},
		{"x86_64/APKINDEX.tar.gz", "", false, ""},
		{"packages/x86_64/APKINDEX.tar.gz", "", false, ""},
		{"foo.apk", "x86_64", true, filepath.Join("os", "x86_64", "foo.apk")},
		{"foo.apk", "", false, ""},
		{"../x86_64/foo.apk", "", false, ""},
		{"packages/x86_64/../foo.apk", "", false, ""},
		{"__MACOSX/x86_64/foo.apk", "", false, ""},
		{"readme.txt", "x86_64", false, ""},
	}
	for _, tc := range cases {
		dest, ok, err := archiveDest(dir, tc.name, tc.arch)
		if tc.ok {
			if err != nil || !ok {
				t.Errorf("%q: expected ok, err=%v ok=%v", tc.name, err, ok)
				continue
			}
			if dest != filepath.Join(dir, tc.wantSuffix) {
				t.Errorf("%q: dest=%s", tc.name, dest)
			}
			continue
		}
		if err == nil && ok {
			t.Errorf("%q: expected reject, dest=%s", tc.name, dest)
		}
	}
}
