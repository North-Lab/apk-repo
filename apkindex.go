package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
)

// Lab-key signer member names accepted inside a CI-signed APKINDEX.tar.gz.
// Alpine used .SIGN.RSA.<pubkey>; current Wolfi/melange SDK (RSA256) writes
// .SIGN.RSA256.melange.rsa or .SIGN.RSA256.melange.rsa.pub for the same
// /secrets/melange.rsa key. Foreign keys are still rejected.
var allowedIndexSigners = []string{
	".SIGN.RSA.melange.rsa.pub",
	".SIGN.RSA256.melange.rsa.pub",
	".SIGN.RSA256.melange.rsa",
}

const indexSignName = ".SIGN.RSA.melange.rsa.pub"

var errNotIndex = errors.New("not a signed APKINDEX.tar.gz")

func allowedIndexSigner(name string) bool {
	for _, s := range allowedIndexSigners {
		if name == s {
			return true
		}
	}
	return false
}

type indexDropError struct {
	Dropped []string
}

func (e *indexDropError) Error() string {
	return "index would drop packages: " + strings.Join(e.Dropped, ", ")
}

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

func inspectIndexArchive(tarGz []byte) (packages []string, signers []string, err error) {
	gz, err := gzip.NewReader(bytes.NewReader(tarGz))
	if err != nil {
		return nil, nil, errNotIndex
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var indexText []byte
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, errNotIndex
		}
		base := path.Base(hdr.Name)
		switch {
		case base == "APKINDEX":
			indexText, err = io.ReadAll(tr)
			if err != nil {
				return nil, nil, err
			}
		case strings.HasPrefix(base, ".SIGN."):
			signers = append(signers, base)
			_, _ = io.Copy(io.Discard, tr)
		default:
			_, _ = io.Copy(io.Discard, tr)
		}
	}
	if indexText == nil {
		return nil, nil, errNotIndex
	}
	for _, rec := range splitAPKINDEXRecords(string(indexText)) {
		if name := apkFilenameFromRecord(rec); name != "" {
			packages = append(packages, name)
		}
	}
	sort.Strings(packages)
	return packages, signers, nil
}

func validateUploadedIndex(data []byte) ([]string, error) {
	pkgs, signers, err := inspectIndexArchive(data)
	if err != nil {
		return nil, err
	}
	if len(signers) == 0 {
		return pkgs, nil
	}
	for _, s := range signers {
		if allowedIndexSigner(s) {
			return pkgs, nil
		}
	}
	return nil, fmt.Errorf("%w: missing lab-key signer (%s)", errNotIndex, strings.Join(allowedIndexSigners, ", "))
}

func droppedPackageIDs(existing, uploaded []string) []string {
	have := make(map[string]struct{}, len(uploaded))
	for _, n := range uploaded {
		have[n] = struct{}{}
	}
	var drop []string
	for _, n := range existing {
		if _, ok := have[n]; !ok {
			drop = append(drop, n)
		}
	}
	sort.Strings(drop)
	return drop
}

func makeIndexArchive(packages []string, withSign bool) []byte {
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
	if withSign {
		sig := []byte("test-signature")
		_ = tw.WriteHeader(&tar.Header{Name: indexSignName, Mode: 0o644, Size: int64(len(sig))})
		_, _ = tw.Write(sig)
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func splitAPKIdentity(filename string) (pkg, ver string, ok bool) {
	filename = path.Base(filename)
	if !strings.HasSuffix(filename, ".apk") {
		return "", "", false
	}
	base := strings.TrimSuffix(filename, ".apk")
	i := strings.LastIndex(base, "-r")
	if i <= 0 {
		return "", "", false
	}
	epoch := base[i+1:]
	rest := base[:i]
	j := strings.LastIndex(rest, "-")
	if j <= 0 {
		return "", "", false
	}
	return rest[:j], rest[j+1:] + "-" + epoch, true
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
