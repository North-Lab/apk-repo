package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"testing"
)

// dummyAPK builds a minimal APKv2 (control gzip/tar with .PKGINFO, empty data gzip).
func dummyAPK(pkgname, pkgver string) []byte {
	info := "pkgname = " + pkgname + "\npkgver = " + pkgver + "\narch = x86_64\n"
	var out bytes.Buffer
	out.Write(gzipTarFile(".PKGINFO", []byte(info)))
	out.Write(gzipTarFile("", nil))
	return out.Bytes()
}

func gzipTarFile(name string, body []byte) []byte {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	if name != "" {
		hdr := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))}
		_ = tw.WriteHeader(hdr)
		_, _ = tw.Write(body)
	}
	_ = tw.Close()
	_ = gw.Close()
	return buf.Bytes()
}

func TestPlausibleAPK(t *testing.T) {
	good := dummyAPK("foo", "1.0-r0")
	if err := plausibleAPK(good); err != nil {
		t.Fatalf("dummy apk rejected: %v", err)
	}
	if err := plausibleAPK([]byte("not-an-apk")); err == nil {
		t.Fatal("garbage should be rejected")
	}
	if err := plausibleAPK([]byte{0x1f, 0x8b, 0x00}); err == nil {
		t.Fatal("truncated gzip should be rejected")
	}
	var gzOnly bytes.Buffer
	gw := gzip.NewWriter(&gzOnly)
	_, _ = gw.Write([]byte("hello"))
	_ = gw.Close()
	if err := plausibleAPK(gzOnly.Bytes()); err == nil {
		t.Fatal("gzip without .PKGINFO tar should be rejected")
	}
	noInfo := gzipTarFile("README", []byte("nope"))
	if err := plausibleAPK(noInfo); err == nil {
		t.Fatal("tar without .PKGINFO should be rejected")
	}
}
