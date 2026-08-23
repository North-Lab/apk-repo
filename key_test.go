package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func writePEM(t *testing.T, dir, name string, block *pem.Block) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestNormalizeSigningKeyPKCS1(t *testing.T) {
	dir := t.TempDir()
	key := testRSAKey(t)
	path := writePEM(t, dir, "melange.rsa", &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
	got, cleanup, err := normalizeSigningKey(path)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if got != path {
		t.Fatalf("PKCS#1 should be used as-is, got %s", got)
	}
}

func TestNormalizeSigningKeyPKCS8(t *testing.T) {
	dir := t.TempDir()
	key := testRSAKey(t)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path := writePEM(t, dir, "melange.rsa", &pem.Block{Type: "PRIVATE KEY", Bytes: der})
	got, cleanup, err := normalizeSigningKey(path)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if got == path {
		t.Fatal("PKCS#8 should be converted to a temp PKCS#1 file")
	}
	data, err := os.ReadFile(got)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "RSA PRIVATE KEY" {
		t.Fatalf("converted PEM type %q", block)
	}
	if _, err := x509.ParsePKCS1PrivateKey(block.Bytes); err != nil {
		t.Fatal(err)
	}
}

func TestNormalizeSigningKeyEncryptedRejected(t *testing.T) {
	dir := t.TempDir()
	path := writePEM(t, dir, "enc.rsa", &pem.Block{
		Type:    "ENCRYPTED PRIVATE KEY",
		Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"},
		Bytes:   []byte("nope"),
	})
	if _, _, err := normalizeSigningKey(path); err == nil {
		t.Fatal("expected encrypted key reject")
	} else if !strings.Contains(err.Error(), "encrypted") {
		t.Fatalf("error: %v", err)
	}

	pkcs1enc := writePEM(t, dir, "enc-pkcs1.rsa", &pem.Block{
		Type:    "RSA PRIVATE KEY",
		Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"},
		Bytes:   []byte("nope"),
	})
	if _, _, err := normalizeSigningKey(pkcs1enc); err == nil {
		t.Fatal("expected encrypted PKCS#1 reject")
	}
}
