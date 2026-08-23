package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"path"
	"strings"
)

// extractAPKINDEX returns the APKINDEX text member from an APKINDEX.tar.gz.
func extractAPKINDEX(tarGz []byte) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(tarGz))
	if err != nil {
		return nil, fmt.Errorf("apkindex gzip: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("apkindex tar: %w", err)
		}
		if path.Base(hdr.Name) == "APKINDEX" {
			return io.ReadAll(tr)
		}
	}
	return nil, fmt.Errorf("APKINDEX member not found")
}

func writeUnsignedAPKINDEX(dest string, apkindex []byte) error {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	hdr := &tar.Header{
		Name: "APKINDEX",
		Mode: 0o644,
		Size: int64(len(apkindex)),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	if _, err := tw.Write(apkindex); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	return writeAtomic(dest, buf.Bytes())
}

func apkFilenameFromRecord(rec string) string {
	var pkg, ver string
	for _, line := range strings.Split(rec, "\n") {
		switch {
		case strings.HasPrefix(line, "P:"):
			pkg = strings.TrimPrefix(line, "P:")
		case strings.HasPrefix(line, "V:"):
			ver = strings.TrimPrefix(line, "V:")
		}
	}
	if pkg == "" || ver == "" {
		return ""
	}
	return pkg + "-" + ver + ".apk"
}

func splitAPKINDEXRecords(text string) []string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	parts := strings.Split(text, "\n\n")
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// filterAPKINDEXText drops records whose filename (P-V.apk) is in drop.
func filterAPKINDEXText(text []byte, drop map[string]struct{}) ([]byte, int) {
	recs := splitAPKINDEXRecords(string(text))
	var keep []string
	for _, rec := range recs {
		name := apkFilenameFromRecord(rec)
		if name != "" {
			if _, ok := drop[name]; ok {
				continue
			}
		}
		keep = append(keep, rec)
	}
	if len(keep) == 0 {
		return nil, 0
	}
	return []byte(strings.Join(keep, "\n\n") + "\n"), len(keep)
}

func removeNamesFromIndexArchive(tarGz []byte, names []string) (filteredText []byte, kept int, err error) {
	text, err := extractAPKINDEX(tarGz)
	if err != nil {
		return nil, 0, err
	}
	drop := make(map[string]struct{}, len(names))
	for _, n := range names {
		drop[n] = struct{}{}
	}
	out, kept := filterAPKINDEXText(text, drop)
	return out, kept, nil
}
