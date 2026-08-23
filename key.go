package main

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
)

// normalizeSigningKey returns a PKCS#1 RSA PEM path for melange.
// PKCS#1 files are used as-is. PKCS#8 is converted to a temp PKCS#1 file
// the same way North-Lab/builds write-melange-key.sh does. Encrypted keys
// are rejected. The caller must invoke cleanup.
func normalizeSigningKey(path string) (string, func(), error) {
	nop := func() {}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", nop, fmt.Errorf("read SIGNING_KEY: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return "", nop, fmt.Errorf("SIGNING_KEY is not a PEM private key")
	}
	if block.Headers["Proc-Type"] == "4,ENCRYPTED" {
		return "", nop, fmt.Errorf("SIGNING_KEY is encrypted; store unencrypted PKCS#1 or PKCS#8 PEM")
	}
	switch block.Type {
	case "RSA PRIVATE KEY":
		if _, err := x509.ParsePKCS1PrivateKey(block.Bytes); err != nil {
			return "", nop, fmt.Errorf("SIGNING_KEY PKCS#1 parse: %w", err)
		}
		return path, nop, nil
	case "PRIVATE KEY":
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return "", nop, fmt.Errorf("SIGNING_KEY PKCS#8 parse: %w", err)
		}
		rsaKey, ok := key.(*rsa.PrivateKey)
		if !ok {
			return "", nop, fmt.Errorf("SIGNING_KEY PKCS#8 is not an RSA key")
		}
		tmp, err := os.CreateTemp("", "melange-pkcs1-*.rsa")
		if err != nil {
			return "", nop, err
		}
		tmpName := tmp.Name()
		cleanup := func() { os.Remove(tmpName) }
		pemBytes := pem.EncodeToMemory(&pem.Block{
			Type:  "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(rsaKey),
		})
		if _, err := tmp.Write(pemBytes); err != nil {
			tmp.Close()
			cleanup()
			return "", nop, err
		}
		if err := tmp.Chmod(0o600); err != nil {
			tmp.Close()
			cleanup()
			return "", nop, err
		}
		if err := tmp.Close(); err != nil {
			cleanup()
			return "", nop, err
		}
		return tmpName, cleanup, nil
	case "ENCRYPTED PRIVATE KEY":
		return "", nop, fmt.Errorf("SIGNING_KEY is encrypted; store unencrypted PKCS#1 or PKCS#8 PEM")
	default:
		return "", nop, fmt.Errorf("SIGNING_KEY PEM type %q is not RSA PKCS#1 or PKCS#8", block.Type)
	}
}
