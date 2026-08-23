package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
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
