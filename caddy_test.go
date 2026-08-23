package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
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

	put := func(name string, body []byte) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPut, base+"/os/x86_64/"+name, bytes.NewReader(body))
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
	put("one-1.0-r0.apk", dummyAPK("one", "1.0-r0"))
	put("two-1.0-r0.apk", dummyAPK("two", "1.0-r0"))
	put("APKINDEX.tar.gz", makeIndexArchive([]string{"one-1.0-r0.apk", "two-1.0-r0.apk"}, true))

	resp, err := http.Get(base + "/os/x86_64/APKINDEX.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	idx, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET APKINDEX: %d %s", resp.StatusCode, idx)
	}
	pkgs, _, err := inspectIndexArchive(idx)
	if err != nil {
		t.Fatalf("inspect Caddy index: %v", err)
	}
	if dropped := droppedPackageIDs(pkgs, []string{"one-1.0-r0.apk", "two-1.0-r0.apk"}); len(dropped) != 0 {
		t.Fatalf("index through Caddy missing packages: %v", pkgs)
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
	wantAPK := dummyAPK("one", "1.0-r0")
	if resp.StatusCode != http.StatusOK || !bytes.Equal(body, wantAPK) {
		t.Fatalf("GET apk: %d len=%d", resp.StatusCode, len(body))
	}
	if resp.Header.Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Fatalf("apk cache-control %q", resp.Header.Get("Cache-Control"))
	}

	rangeReq, err := http.NewRequest(http.MethodGet, base+"/os/x86_64/one-1.0-r0.apk", nil)
	if err != nil {
		t.Fatal(err)
	}
	rangeReq.Header.Set("Range", "bytes=0-0")
	resp, err = http.DefaultClient.Do(rangeReq)
	if err != nil {
		t.Fatal(err)
	}
	rangeBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusPartialContent {
		t.Fatalf("Caddy Range GET: %d (Range must not be stripped)", resp.StatusCode)
	}
	if len(rangeBody) != 1 || rangeBody[0] != wantAPK[0] {
		t.Fatalf("Caddy Range GET body %x", rangeBody)
	}
	if resp.Header.Get("Content-Range") == "" || resp.Header.Get("Accept-Ranges") != "bytes" {
		t.Fatalf("Caddy Range headers Content-Range=%q Accept-Ranges=%q", resp.Header.Get("Content-Range"), resp.Header.Get("Accept-Ranges"))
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

func TestCaddyConfigUsesCloudflareDNS(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CLOUDFLARE_API_TOKEN", "test-cloudflare-token")

	cfg, err := buildCaddyConfig(caddyListenOpts{
		Listen:          ":443",
		Domain:          "apk.example.com",
		AutoHTTPS:       true,
		DataDir:         dir,
		CloudflareToken: "test-cloudflare-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, ok := cfg.AppsRaw["tls"]
	if !ok {
		t.Fatal("HTTPS with token must include apps.tls")
	}
	body := string(raw)
	for _, want := range []string{
		`"name":"cloudflare"`,
		`{env.CLOUDFLARE_API_TOKEN}`,
		`"module":"acme"`,
		"apk.example.com",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("tls app missing %q:\n%s", want, body)
		}
	}

	httpOnly, err := buildCaddyConfig(caddyListenOpts{
		Listen:    ":8080",
		AutoHTTPS: false,
		DataDir:   dir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := httpOnly.AppsRaw["tls"]; ok {
		t.Fatal("HTTP-only local config must not add a tls app")
	}

	httpsNoToken, err := buildCaddyConfig(caddyListenOpts{
		Listen:    ":443",
		Domain:    "apk.example.com",
		AutoHTTPS: true,
		DataDir:   dir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := httpsNoToken.AppsRaw["tls"]; ok {
		t.Fatal("HTTPS without Cloudflare token should use Caddy default HTTP-01, not a custom tls app")
	}

	if _, ok := httpAppServers(t, httpOnly)["health"]; ok {
		t.Fatal("HTTP-only local config must not add a separate health server")
	}
}

func TestCaddyConfigAutoHTTPSKeepsHealthPort(t *testing.T) {
	dir := t.TempDir()

	cfg, err := buildCaddyConfig(caddyListenOpts{
		Listen:    ":443",
		Domain:    "apk.example.com",
		AutoHTTPS: true,
		DataDir:   dir,
	})
	if err != nil {
		t.Fatal(err)
	}
	servers := httpAppServers(t, cfg)

	repo, ok := servers["repo"].(map[string]any)
	if !ok {
		t.Fatal("AUTO_HTTPS config must include servers.repo")
	}
	if got := serverListen(repo); !slices.Contains(got, ":443") {
		t.Fatalf("AUTO_HTTPS repo listen should bind :443, got %v", got)
	}
	if !serverHasHost(repo, "apk.example.com") {
		t.Fatal("443 host matcher should stay DOMAIN")
	}
	if !serverHasHandler(repo, "apk_repo") {
		t.Fatal("443 server should still serve the full apk_repo app")
	}

	health, ok := servers["health"].(map[string]any)
	if !ok {
		t.Fatal("AUTO_HTTPS config must include a plaintext health server")
	}
	if got := serverListen(health); !slices.Contains(got, ":8080") {
		t.Fatalf("health listen should default to :8080, got %v", got)
	}
	if disable, _ := nestedMap(health, "automatic_https")["disable"].(bool); !disable {
		t.Fatal("health server must disable automatic_https")
	}
	if serverHasHost(health, "apk.example.com") || len(serverHosts(health)) != 0 {
		t.Fatal("health server must accept 127.0.0.1 without a host match")
	}
	if got := serverPaths(health); !slices.Equal(got, []string{"/healthz"}) {
		t.Fatalf("health routes should be /healthz only, got %v", got)
	}
	if serverHasHandler(health, "apk_repo") {
		t.Fatal("health server must not expose the full apk_repo handler")
	}
	if !serverHasHandler(health, "apk_repo_health") {
		t.Fatal("health /healthz route should use apk_repo_health")
	}

	portCfg, err := buildCaddyConfig(caddyListenOpts{
		Listen:       ":443",
		HealthListen: ":9090",
		Domain:       "apk.example.com",
		AutoHTTPS:    true,
		DataDir:      dir,
	})
	if err != nil {
		t.Fatal(err)
	}
	portHealth, ok := httpAppServers(t, portCfg)["health"].(map[string]any)
	if !ok {
		t.Fatal("explicit HealthListen must add a health server")
	}
	if got := serverListen(portHealth); !slices.Contains(got, ":9090") {
		t.Fatalf("health listen should use PORT, got %v", got)
	}
}

func TestCaddyHealthPortServesOnlyHealthz(t *testing.T) {
	caddyTestMu.Lock()
	defer caddyTestMu.Unlock()

	s, _ := testServer(t)
	repoAddr := freeLoopback(t)
	healthAddr := freeLoopback(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "xdg-data"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg-config"))

	if err := startCaddy(s, caddyListenOpts{
		Listen:       repoAddr,
		HealthListen: healthAddr,
		Domain:       "apk.example.com",
		AutoHTTPS:    false,
		DataDir:      s.dataDir,
	}); err != nil {
		t.Fatalf("start caddy: %v", err)
	}
	t.Cleanup(func() { _ = stopCaddy() })

	healthBase := "http://" + healthAddr
	waitReady(t, healthBase+"/healthz")

	resp, err := http.Get(healthBase + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"ok":true`) {
		t.Fatalf("GET /healthz on health port: %d %s", resp.StatusCode, body)
	}

	put, err := http.NewRequest(http.MethodPut, healthBase+"/os/x86_64/one-1.0-r0.apk", bytes.NewReader(dummyAPK("one", "1.0-r0")))
	if err != nil {
		t.Fatal(err)
	}
	put.Header.Set("Authorization", "Bearer "+testToken)
	resp, err = http.DefaultClient.Do(put)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode == http.StatusCreated || resp.StatusCode == http.StatusOK {
		t.Fatalf("PUT /os on health port must not publish, got %d", resp.StatusCode)
	}

	resp, err = http.Get(healthBase + "/os/melange.rsa.pub")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Fatal("GET /os on health port must not serve the repo")
	}

	repoReq, err := http.NewRequest(http.MethodGet, "http://"+repoAddr+"/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	repoReq.Host = "apk.example.com"
	resp, err = http.DefaultClient.Do(repoReq)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("repo server GET /healthz: %d", resp.StatusCode)
	}
}

func TestCloudflareTokenFromEnv(t *testing.T) {
	t.Setenv("CLOUDFLARE_API_TOKEN", "")
	t.Setenv("CF_API_TOKEN", "from-cf")
	if got := cloudflareTokenFromEnv(); got != "from-cf" {
		t.Fatalf("CF_API_TOKEN fallback: %q", got)
	}
	if os.Getenv("CLOUDFLARE_API_TOKEN") != "from-cf" {
		t.Fatal("CF_API_TOKEN should be copied to CLOUDFLARE_API_TOKEN for the JSON placeholder")
	}

	t.Setenv("CLOUDFLARE_API_TOKEN", "preferred")
	t.Setenv("CF_API_TOKEN", "ignored")
	if got := cloudflareTokenFromEnv(); got != "preferred" {
		t.Fatalf("CLOUDFLARE_API_TOKEN should win: %q", got)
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
	if healthListenAddr("8080") != ":8080" || healthListenAddr("9090") != ":9090" {
		t.Fatal("health listen should be :PORT")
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

func httpAppServers(t *testing.T, cfg *caddy.Config) map[string]any {
	t.Helper()
	raw, ok := cfg.AppsRaw["http"]
	if !ok {
		t.Fatal("missing http app")
	}
	var app map[string]any
	if err := json.Unmarshal(raw, &app); err != nil {
		t.Fatalf("http app json: %v", err)
	}
	servers, ok := app["servers"].(map[string]any)
	if !ok {
		t.Fatalf("http.servers: %T", app["servers"])
	}
	return servers
}

func serverListen(server map[string]any) []string {
	return asStrings(server["listen"])
}

func serverHosts(server map[string]any) []string {
	var hosts []string
	for _, match := range serverMatches(server) {
		hosts = append(hosts, asStrings(match["host"])...)
	}
	return hosts
}

func serverPaths(server map[string]any) []string {
	var paths []string
	for _, match := range serverMatches(server) {
		paths = append(paths, asStrings(match["path"])...)
	}
	return paths
}

func serverMatches(server map[string]any) []map[string]any {
	var out []map[string]any
	routes, _ := server["routes"].([]any)
	for _, r := range routes {
		rm, ok := r.(map[string]any)
		if !ok {
			continue
		}
		for _, m := range asAnySlice(rm["match"]) {
			if mm, ok := m.(map[string]any); ok {
				out = append(out, mm)
			}
		}
	}
	return out
}

func serverHasHost(server map[string]any, host string) bool {
	return slices.Contains(serverHosts(server), host)
}

func serverHasHandler(server map[string]any, name string) bool {
	routes, _ := server["routes"].([]any)
	for _, r := range routes {
		rm, ok := r.(map[string]any)
		if !ok {
			continue
		}
		for _, h := range asAnySlice(rm["handle"]) {
			hm, ok := h.(map[string]any)
			if !ok {
				continue
			}
			if hm["handler"] == name {
				return true
			}
		}
	}
	return false
}

func nestedMap(m map[string]any, key string) map[string]any {
	out, _ := m[key].(map[string]any)
	if out == nil {
		return map[string]any{}
	}
	return out
}

func asAnySlice(v any) []any {
	s, _ := v.([]any)
	return s
}

func asStrings(v any) []string {
	switch raw := v.(type) {
	case []any:
		out := make([]string, 0, len(raw))
		for _, item := range raw {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return raw
	default:
		return nil
	}
}
