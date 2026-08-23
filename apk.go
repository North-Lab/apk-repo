package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

var errNotAPK = errors.New("not a plausible APK: expected APKv2 (concatenated gzip streams) containing .PKGINFO")

// plausibleAPK accepts Alpine/Wolfi APKv2: one or more concatenated gzip
// members, at least one of which is a tar that contains .PKGINFO.
// A .SIGN.RSA.* member is noted when present; we do not invent a crypto
// verifier (melange/apk verify the signature when indexing/installing).
func plausibleAPK(data []byte) error {
	if len(data) < 2 || data[0] != 0x1f || data[1] != 0x8b {
		return errNotAPK
	}
	rest := data
	streams := 0
	hasPKGINFO := false
	for len(rest) >= 2 {
		if rest[0] != 0x1f || rest[1] != 0x8b {
			break
		}
		br := bytes.NewReader(rest)
		zr, err := gzip.NewReader(br)
		if err != nil {
			if streams == 0 {
				return errNotAPK
			}
			break
		}
		zr.Multistream(false)
		payload, err := io.ReadAll(zr)
		closeErr := zr.Close()
		if err != nil {
			return fmt.Errorf("%w: gzip stream: %v", errNotAPK, err)
		}
		if closeErr != nil {
			return fmt.Errorf("%w: gzip close: %v", errNotAPK, closeErr)
		}
		streams++
		if tarHasPKGINFO(payload) {
			hasPKGINFO = true
		}
		consumed := len(rest) - br.Len()
		if consumed <= 0 {
			break
		}
		rest = rest[consumed:]
	}
	if streams == 0 || !hasPKGINFO {
		return errNotAPK
	}
	return nil
}

func tarHasPKGINFO(payload []byte) bool {
	tr := tar.NewReader(bytes.NewReader(payload))
	for {
		hdr, err := tr.Next()
		if err != nil {
			return false
		}
		name := path.Clean(strings.TrimPrefix(hdr.Name, "./"))
		if name == ".PKGINFO" || strings.HasSuffix(name, "/.PKGINFO") {
			return true
		}
	}
}

func epochHint(filename string) string {
	return fmt.Sprintf("increment package.epoch in the melange YAML and rebuild as a new filename ($name-$version-r$newEpoch.apk); this request used %s", filename)
}
