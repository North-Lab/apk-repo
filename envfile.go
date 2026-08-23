package main

import (
	"fmt"
	"os"
	"strings"
)

// lookupSetting resolves a logical setting FOO using Docker/K8s secret convention:
//  1. FOO env (non-empty)
//  2. FOO_FILE — file contents, trailing newline trimmed
//  3. FOO__FILE — same (alternate name)
//
// A selected *_FILE path that cannot be read is an error. An empty file is an
// empty value. File contents are never included in the error string.
func lookupSetting(name string) (string, error) {
	if v := os.Getenv(name); v != "" {
		return v, nil
	}
	if p := os.Getenv(name + "_FILE"); p != "" {
		return readSecretFile(name+"_FILE", p)
	}
	if p := os.Getenv(name + "__FILE"); p != "" {
		return readSecretFile(name+"__FILE", p)
	}
	return "", nil
}

// lookupSettingAny tries names in order and returns the first non-empty value.
func lookupSettingAny(names ...string) (string, error) {
	for _, name := range names {
		v, err := lookupSetting(name)
		if err != nil {
			return "", err
		}
		if v != "" {
			return v, nil
		}
	}
	return "", nil
}

func readSecretFile(source, path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("%s: cannot read %s: %w", source, path, err)
	}
	return trimSecret(string(data)), nil
}

func trimSecret(s string) string {
	return strings.TrimRight(s, "\r\n")
}
