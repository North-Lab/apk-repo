package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var caddyTestMu sync.Mutex

func TestCaddyServesGET(t *testing.T) {
	caddyTestMu.Lock()
	defer caddyTestMu.Unlock()

	s, _ := testServer(t)
	addr := freeLoopback(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "xdg-data"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg-config"))

	if err := startCaddy(s, caddyListenOpts{
		Listen:    addr,
		AutoHTTPS: false,
		DataDir:   s.dataDir,
	}); err != nil {
		t.Fatalf("start caddy: %v", err)
	}
	t.Cleanup(func() { _ = stopCaddy() })

	base := "http://" + addr
	waitReady(t, base+"/healthz")

	put := func(name, body string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPut, base+"/os/x86_64/"+name, bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+testToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("PUT %s: %d %s", name, resp.StatusCode, b)
		}
	}
	put("one-1.0-r0.apk", "one")
	put("two-1.0-r0.apk", "two")

	resp, err := http.Get(base + "/os/x86_64/APKINDEX.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	idx, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET APKINDEX: %d %s", resp.StatusCode, idx)
	}
	if !strings.Contains(string(idx), "one-1.0-r0.apk") || !strings.Contains(string(idx), "two-1.0-r0.apk") {
		t.Fatalf("index through Caddy missing both apks: %q", idx)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("index cache-control %q", resp.Header.Get("Cache-Control"))
	}

	resp, err = http.Get(base + "/os/x86_64/one-1.0-r0.apk")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "one" {
		t.Fatalf("GET apk: %d %q", resp.StatusCode, body)
	}
	if resp.Header.Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Fatalf("apk cache-control %q", resp.Header.Get("Cache-Control"))
	}

	resp, err = http.Get(base + "/os/melange.rsa.pub")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET pubkey through Caddy: %d", resp.StatusCode)
	}
}

func TestParseAutoHTTPS(t *testing.T) {
	if parseAutoHTTPS("", "") {
		t.Fatal("empty domain and AUTO_HTTPS must be HTTP-only")
	}
	if parseAutoHTTPS("", "on") {
		t.Fatal("AUTO_HTTPS=on without DOMAIN must stay off")
	}
	if !parseAutoHTTPS("apk.example.com", "") {
		t.Fatal("DOMAIN set should default AUTO_HTTPS on")
	}
	if parseAutoHTTPS("apk.example.com", "off") {
		t.Fatal("AUTO_HTTPS=off must win")
	}
	if caddyListenAddr("8080", "apk.example.com", true) != ":443" {
		t.Fatal("TLS listen should be :443")
	}
	if caddyListenAddr("8080", "", false) != ":8080" {
		t.Fatal("local listen should be :PORT")
	}
}

func freeLoopback(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

func waitReady(t *testing.T, url string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		resp, err := http.Get(url)
		if err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
			last = fmt.Errorf("status %d", resp.StatusCode)
		} else {
			last = err
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("caddy not ready: %v", last)
}
