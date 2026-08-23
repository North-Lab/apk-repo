package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// Indexer rebuilds APKINDEX.tar.gz. Merge/Remove are the incremental path
// (new apk + existing index, or filter a name out of the index). Rebuild is
// the full-tree fallback when merge cannot produce a signed index.
type Indexer interface {
	Rebuild(arch, archDir, signingKey, dest string) error
	Merge(arch, workDir, signingKey, dest, sourceIndex string, apks []string) error
	Remove(arch, workDir, signingKey, dest, sourceIndex string, names []string) error
}

// FakeIndexer writes a deterministic listing of apk basenames.
// Used by unit tests that cannot run a real melange binary.
type FakeIndexer struct{}

func (FakeIndexer) Rebuild(_, archDir, _, dest string) error {
	names, err := listAPKs(archDir)
	if err != nil {
		return err
	}
	return writeFakeIndex(dest, names)
}

func (FakeIndexer) Merge(_, _, _, dest, sourceIndex string, apks []string) error {
	seen := make(map[string]struct{})
	for _, n := range readFakeIndexNames(sourceIndex) {
		seen[n] = struct{}{}
	}
	for _, n := range apks {
		if isAPK(n) {
			seen[n] = struct{}{}
		}
	}
	return writeFakeIndex(dest, setKeys(seen))
}

func (FakeIndexer) Remove(_, _, _, dest, sourceIndex string, names []string) error {
	drop := make(map[string]struct{}, len(names))
	for _, n := range names {
		drop[n] = struct{}{}
	}
	var keep []string
	for _, n := range readFakeIndexNames(sourceIndex) {
		if _, ok := drop[n]; ok {
			continue
		}
		keep = append(keep, n)
	}
	return writeFakeIndex(dest, keep)
}

func writeFakeIndex(dest string, names []string) error {
	sort.Strings(names)
	if len(names) == 0 {
		_ = os.Remove(dest)
		return nil
	}
	var b strings.Builder
	b.WriteString("# fake APKINDEX\n")
	for _, name := range names {
		b.WriteString(name)
		b.WriteByte('\n')
	}
	return writeAtomic(dest, []byte(b.String()))
}

func readFakeIndexNames(path string) []string {
	if path == "" || !fileExists(path) {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	if !strings.HasPrefix(text, "# fake APKINDEX\n") {
		return nil
	}
	var names []string
	for _, line := range strings.Split(strings.TrimSpace(text), "\n")[1:] {
		line = strings.TrimSpace(line)
		if isAPK(line) {
			names = append(names, line)
		}
	}
	return names
}

func setKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// MelangeIndexer shells out to:
//
//	melange index -o APKINDEX.tar.gz -a <arch> --signing-key $SIGNING_KEY [--merge --source APKINDEX.tar.gz] new.apk
//	melange sign-index --signing-key $SIGNING_KEY --force APKINDEX.tar.gz
type MelangeIndexer struct {
	Bin string
}

func (m MelangeIndexer) bin() string {
	if m.Bin != "" {
		return m.Bin
	}
	return "melange"
}

func (m MelangeIndexer) Rebuild(arch, archDir, signingKey, dest string) error {
	names, err := listAPKs(archDir)
	if err != nil {
		return err
	}
	if len(names) == 0 {
		_ = os.Remove(dest)
		return nil
	}
	return m.runIndex(arch, archDir, signingKey, dest, "", names)
}

func (m MelangeIndexer) Merge(arch, workDir, signingKey, dest, sourceIndex string, apks []string) error {
	if len(apks) == 0 {
		return fmt.Errorf("merge requires at least one apk")
	}
	source := ""
	if sourceIndex != "" && fileExists(sourceIndex) {
		source = filepath.Base(sourceIndex)
	}
	return m.runIndex(arch, workDir, signingKey, dest, source, apks)
}

func (m MelangeIndexer) Remove(_, workDir, signingKey, dest, sourceIndex string, names []string) error {
	if sourceIndex == "" || !fileExists(sourceIndex) {
		_ = os.Remove(dest)
		return nil
	}
	raw, err := os.ReadFile(sourceIndex)
	if err != nil {
		return err
	}
	filtered, kept, err := removeNamesFromIndexArchive(raw, names)
	if err != nil {
		return err
	}
	if kept == 0 {
		_ = os.Remove(dest)
		return nil
	}
	if err := writeUnsignedAPKINDEX(dest, filtered); err != nil {
		return err
	}
	key, cleanup, err := normalizeSigningKey(signingKey)
	if err != nil {
		return err
	}
	defer cleanup()
	args := MelangeSignIndexArgs(key, filepath.Base(dest))
	cmd := exec.Command(m.bin(), args...)
	cmd.Dir = workDir
	out, err := cmd.CombinedOutput()
	if err != nil {
		_ = os.Remove(dest)
		return fmt.Errorf("melange sign-index: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m MelangeIndexer) runIndex(arch, workDir, signingKey, dest, sourceName string, apks []string) error {
	key, cleanup, err := normalizeSigningKey(signingKey)
	if err != nil {
		return err
	}
	defer cleanup()

	tmp := dest + ".tmp"
	_ = os.Remove(tmp)
	var args []string
	if sourceName != "" {
		args = MelangeIndexMergeArgs(arch, key, filepath.Base(tmp), sourceName, apks)
	} else {
		args = MelangeIndexArgs(arch, key, filepath.Base(tmp), apks)
	}
	cmd := exec.Command(m.bin(), args...)
	cmd.Dir = workDir
	out, err := cmd.CombinedOutput()
	if err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("melange index: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if err := os.Rename(filepath.Join(workDir, filepath.Base(tmp)), dest); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// MelangeIndexArgs is the first-publish argv (no existing index).
func MelangeIndexArgs(arch, signingKey, destName string, apks []string) []string {
	args := []string{"index", "-o", destName, "-a", arch, "--signing-key", signingKey}
	return append(args, apks...)
}

// MelangeIndexMergeArgs is the incremental PUT argv:
//
//	melange index -o APKINDEX.tar.gz -a <arch> --signing-key $KEY --merge --source APKINDEX.tar.gz new.apk
func MelangeIndexMergeArgs(arch, signingKey, destName, sourceName string, apks []string) []string {
	args := []string{"index", "-o", destName, "-a", arch, "--signing-key", signingKey, "--merge", "--source", sourceName}
	return append(args, apks...)
}

// MelangeSignIndexArgs re-signs a filtered APKINDEX.tar.gz after DELETE.
func MelangeSignIndexArgs(signingKey, indexName string) []string {
	return []string{"sign-index", "--signing-key", signingKey, "--force", indexName}
}

func listAPKs(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() || !isAPK(e.Name()) {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names, nil
}

func writeAtomic(dest string, body []byte) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".apkindex-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(body); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, dest); err != nil {
		os.Remove(tmpName)
		return err
	}
	return nil
}

func isUnsupportedIncremental(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unknown flag") ||
		strings.Contains(msg, "flag provided but not defined") ||
		strings.Contains(msg, "undefined flag") ||
		strings.Contains(msg, "unknown command")
}
