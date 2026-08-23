package main

import (
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	archRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)
	apkRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*\.apk$`)
)

func allowedArch(arch string) bool {
	if arch == "" || strings.Contains(arch, "/") || strings.Contains(arch, `\`) {
		return false
	}
	if arch == "." || arch == ".." || strings.Contains(arch, "..") {
		return false
	}
	return archRe.MatchString(arch)
}

func allowedFilename(name string) bool {
	if name == "" || strings.ContainsAny(name, `/\`) {
		return false
	}
	if name == "." || name == ".." || strings.Contains(name, "..") {
		return false
	}
	if name == "APKINDEX.tar.gz" {
		return true
	}
	// Signature lives inside APKINDEX.tar.gz; do not store sidecar .SIGN.* files.
	if strings.HasPrefix(name, ".SIGN.") {
		return false
	}
	return apkRe.MatchString(name)
}

func isAPK(name string) bool {
	return apkRe.MatchString(name)
}

func isSignSidecar(name string) bool {
	return strings.HasPrefix(path.Base(name), ".SIGN.")
}

// objectKey is the Store key os/<arch>/<name> (or error if unsafe).
func objectKey(arch, name string) (string, error) {
	if !allowedArch(arch) {
		return "", fmt.Errorf("invalid architecture %q", arch)
	}
	if !allowedFilename(name) {
		return "", fmt.Errorf("invalid filename %q", name)
	}
	return "os/" + arch + "/" + name, nil
}

func pubKeyKey() string {
	return "os/" + pubKeyName
}

// resolveOSPath maps arch + filename onto dataDir/os/<arch>/<name>.
func resolveOSPath(dataDir, arch, name string) (string, error) {
	if !allowedArch(arch) {
		return "", fmt.Errorf("invalid architecture %q", arch)
	}
	if !allowedFilename(name) {
		return "", fmt.Errorf("invalid filename %q", name)
	}
	root, err := filepath.Abs(filepath.Join(dataDir, "os"))
	if err != nil {
		return "", err
	}
	dest, err := filepath.Abs(filepath.Join(root, arch, name))
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(root, dest)
	if err != nil || strings.HasPrefix(rel, "..") {
		return "", fmt.Errorf("path traversal")
	}
	return dest, nil
}

// archiveDest parses a path inside an uploaded archive.
// Supported layouts:
//
//	packages/<arch>/<file>
//	<arch>/<file>
//	<file>                (requires defaultArch)
func archiveDest(dataDir, name, defaultArch string) (dest string, ok bool, err error) {
	name = strings.ReplaceAll(name, `\`, "/")
	name = strings.TrimPrefix(name, "./")
	if name == "" || strings.HasSuffix(name, "/") {
		return "", false, nil
	}
	base := path.Base(name)
	if base == ".DS_Store" || base == "APKINDEX.tar.gz" || strings.HasPrefix(name, "__MACOSX/") || isSignSidecar(base) {
		// Index is uploaded via PUT /os/<arch>/APKINDEX.tar.gz after merge+sign in CI.
		return "", false, nil
	}
	if strings.Contains(name, "..") {
		return "", false, fmt.Errorf("path traversal: %s", name)
	}
	parts := strings.Split(name, "/")
	switch {
	case len(parts) >= 3 && parts[0] == "packages" && allowedArch(parts[1]) && allowedFilename(parts[len(parts)-1]):
		if len(parts) != 3 {
			return "", false, fmt.Errorf("nested path not allowed: %s", name)
		}
		dest, err = objectKey(parts[1], parts[2])
		return dest, err == nil, err
	case len(parts) == 2 && allowedArch(parts[0]) && allowedFilename(parts[1]):
		dest, err = objectKey(parts[0], parts[1])
		return dest, err == nil, err
	case len(parts) == 1 && defaultArch != "" && allowedFilename(parts[0]):
		dest, err = objectKey(defaultArch, parts[0])
		return dest, err == nil, err
	default:
		if allowedFilename(base) {
			return "", false, fmt.Errorf("cannot place %q (pass ?arch= or include an arch directory)", name)
		}
		return "", false, nil
	}
}
