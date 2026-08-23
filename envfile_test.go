package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeSecret(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLookupSettingFromEnv(t *testing.T) {
	t.Setenv("FOO", "from-env")
	t.Setenv("FOO_FILE", writeSecret(t, "foo", "from-file\n"))
	got, err := lookupSetting("FOO")
	if err != nil || got != "from-env" {
		t.Fatalf("got %q err %v", got, err)
	}
}

func TestLookupSettingFromFile(t *testing.T) {
	t.Setenv("FOO", "")
	t.Setenv("FOO__FILE", "")
	p := writeSecret(t, "foo", "file-value\n")
	t.Setenv("FOO_FILE", p)
	got, err := lookupSetting("FOO")
	if err != nil || got != "file-value" {
		t.Fatalf("FOO_FILE: got %q err %v", got, err)
	}

	t.Setenv("FOO_FILE", "")
	t.Setenv("FOO__FILE", writeSecret(t, "foo2", "dunder-value\r\n"))
	got, err = lookupSetting("FOO")
	if err != nil || got != "dunder-value" {
		t.Fatalf("FOO__FILE: got %q err %v", got, err)
	}
}

func TestLookupSettingEnvWinsOverFile(t *testing.T) {
	t.Setenv("FOO", "env-wins")
	t.Setenv("FOO_FILE", writeSecret(t, "foo", "file-loses\n"))
	t.Setenv("FOO__FILE", writeSecret(t, "foo2", "dunder-loses\n"))
	got, err := lookupSetting("FOO")
	if err != nil || got != "env-wins" {
		t.Fatalf("got %q err %v", got, err)
	}
}

func TestLookupSettingMissingFileErrors(t *testing.T) {
	t.Setenv("FOO", "")
	t.Setenv("FOO_FILE", filepath.Join(t.TempDir(), "missing"))
	t.Setenv("FOO__FILE", "")
	got, err := lookupSetting("FOO")
	if err == nil {
		t.Fatalf("expected error, got %q", got)
	}
	if !strings.Contains(err.Error(), "FOO_FILE") {
		t.Fatalf("error should name the source: %v", err)
	}
	if strings.Contains(err.Error(), "file-value") {
		t.Fatalf("error leaked file contents: %v", err)
	}
}

func TestLookupSettingEmptyFile(t *testing.T) {
	t.Setenv("FOO", "")
	t.Setenv("FOO_FILE", writeSecret(t, "empty", ""))
	t.Setenv("FOO__FILE", writeSecret(t, "other", "should-not-use"))
	got, err := lookupSetting("FOO")
	if err != nil {
		t.Fatal(err)
	}
	if got != "" {
		t.Fatalf("empty file should be empty value, got %q", got)
	}
}

func TestLookupSettingAnyPrefersOfficialName(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_ACCESS_ID", "alias-key")
	got, err := lookupSettingAny("AWS_ACCESS_KEY_ID", "AWS_ACCESS_ID")
	if err != nil || got != "alias-key" {
		t.Fatalf("got %q err %v", got, err)
	}
}
