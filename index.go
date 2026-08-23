package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// Indexer rebuilds APKINDEX.tar.gz from every .apk in a local scratch directory.
type Indexer interface {
	Rebuild(arch, archDir, signingKey, dest string) error
}

// FakeIndexer writes a deterministic listing of every apk basename.
// Used by unit tests that cannot run a real melange binary.
type FakeIndexer struct{}

func (FakeIndexer) Rebuild(_, archDir, _, dest string) error {
	names, err := listAPKs(archDir)
	if err != nil {
		return err
	}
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

// MelangeIndexer shells out to the same command North-Lab/builds uses:
//
//	melange index -o APKINDEX.tar.gz -a <arch> --signing-key $SIGNING_KEY *.apk
type MelangeIndexer struct {
	Bin string
}

func (m MelangeIndexer) Rebuild(arch, archDir, signingKey, dest string) error {
	bin := m.Bin
	if bin == "" {
		bin = "melange"
	}
	key, cleanup, err := normalizeSigningKey(signingKey)
	if err != nil {
		return err
	}
	defer cleanup()

	names, err := listAPKs(archDir)
	if err != nil {
		return err
	}
	if len(names) == 0 {
		_ = os.Remove(dest)
		return nil
	}

	tmp := dest + ".tmp"
	_ = os.Remove(tmp)
	args := MelangeIndexArgs(arch, key, filepath.Base(tmp), names)
	cmd := exec.Command(bin, args...)
	cmd.Dir = archDir
	out, err := cmd.CombinedOutput()
	if err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("melange index: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if err := os.Rename(filepath.Join(archDir, filepath.Base(tmp)), dest); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// MelangeIndexArgs is the production argv (without the binary name).
func MelangeIndexArgs(arch, signingKey, destName string, apks []string) []string {
	args := []string{"index", "-o", destName, "-a", arch, "--signing-key", signingKey}
	return append(args, apks...)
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
