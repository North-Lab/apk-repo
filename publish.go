package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
)

func (s *Server) extractArchive(r io.Reader, contentType, defaultArch string) ([]string, error) {
	payload, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	if len(payload) == 0 {
		return nil, fmt.Errorf("invalid archive: empty body")
	}
	kind := detectArchive(payload, contentType)
	switch kind {
	case "zip":
		return s.extractZip(payload, defaultArch)
	case "tar", "targz":
		return s.extractTar(payload, kind == "targz", defaultArch)
	default:
		return nil, fmt.Errorf("invalid archive: expected tar, tar.gz, or zip")
	}
}

func detectArchive(b []byte, contentType string) string {
	ct := strings.ToLower(contentType)
	switch {
	case strings.Contains(ct, "gzip") || ct == "application/x-gzip":
		return "targz"
	case ct == "application/zip" || strings.Contains(ct, "application/x-zip") || ct == "application/x-zip-compressed":
		return "zip"
	case strings.Contains(ct, "tar"):
		return "tar"
	}
	if len(b) >= 4 && b[0] == 'P' && b[1] == 'K' && b[2] == 3 && b[3] == 4 {
		return "zip"
	}
	if len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b {
		return "targz"
	}
	if looksLikeTar(b) {
		return "tar"
	}
	return ""
}

func looksLikeTar(b []byte) bool {
	if len(b) < 512 {
		return false
	}
	// ustar magic at offset 257
	if string(b[257:262]) == "ustar" {
		return true
	}
	// GNU tar sometimes has spaces in the magic; still try to parse.
	return bytes.Contains(b[:512], []byte("ustar"))
}

func (s *Server) extractTar(payload []byte, gz bool, defaultArch string) ([]string, error) {
	var r io.Reader = bytes.NewReader(payload)
	if gz {
		zr, err := gzip.NewReader(bytes.NewReader(payload))
		if err != nil {
			return nil, fmt.Errorf("invalid archive: %w", err)
		}
		defer zr.Close()
		r = zr
	}
	tr := tar.NewReader(r)
	var uploaded []string
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("invalid archive: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		dest, ok, err := archiveDest(s.dataDir, hdr.Name, defaultArch)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		if hdr.Size > s.maxUpload {
			return nil, &http.MaxBytesError{Limit: s.maxUpload}
		}
		if _, err := s.writeFile(dest, io.LimitReader(tr, hdr.Size), isAPK(filepath.Base(dest))); err != nil {
			return nil, err
		}
		uploaded = append(uploaded, publicOSPath(s.dataDir, dest))
	}
	if len(uploaded) == 0 {
		return nil, fmt.Errorf("invalid archive: no allowed package files found")
	}
	return uploaded, nil
}

func (s *Server) extractZip(payload []byte, defaultArch string) ([]string, error) {
	zr, err := zip.NewReader(bytes.NewReader(payload), int64(len(payload)))
	if err != nil {
		return nil, fmt.Errorf("invalid archive: %w", err)
	}
	var uploaded []string
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		dest, ok, err := archiveDest(s.dataDir, f.Name, defaultArch)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		if int64(f.UncompressedSize64) > s.maxUpload {
			return nil, &http.MaxBytesError{Limit: s.maxUpload}
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		_, err = s.writeFile(dest, rc, isAPK(filepath.Base(dest)))
		rc.Close()
		if err != nil {
			return nil, err
		}
		uploaded = append(uploaded, publicOSPath(s.dataDir, dest))
	}
	if len(uploaded) == 0 {
		return nil, fmt.Errorf("invalid archive: no allowed package files found")
	}
	return uploaded, nil
}

func publicOSPath(dataDir, dest string) string {
	rel, err := filepath.Rel(dataDir, dest)
	if err != nil {
		return filepath.ToSlash(dest)
	}
	return "/" + filepath.ToSlash(rel)
}
