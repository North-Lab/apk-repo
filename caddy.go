package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

func init() {
	caddy.RegisterModule(apkRepoHandler{})
}

// repoHandlerServer is the in-process apk-repo used by the Caddy module.
// Caddy constructs modules with New(), so the live Server is injected here
// before caddy.Run / caddy.Load.
var repoHandlerServer *Server

// apkRepoHandler is a small http.handlers module that serves the existing
// net/http mux (publish, reindex, listings, health) through in-process Caddy.
type apkRepoHandler struct{}

func (apkRepoHandler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.apk_repo",
		New: func() caddy.Module { return new(apkRepoHandler) },
	}
}

func (h *apkRepoHandler) ServeHTTP(w http.ResponseWriter, r *http.Request, _ caddyhttp.Handler) error {
	if repoHandlerServer == nil {
		return caddyhttp.Error(http.StatusServiceUnavailable, fmt.Errorf("apk-repo handler not ready"))
	}
	repoHandlerServer.Handler().ServeHTTP(w, r)
	return nil
}

var _ caddyhttp.MiddlewareHandler = (*apkRepoHandler)(nil)

type caddyListenOpts struct {
	Listen    string // e.g. :8080 or 127.0.0.1:0
	Domain    string
	AutoHTTPS bool
	DataDir   string
}

func parseAutoHTTPS(domain, raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "off", "false", "0", "disable", "disabled", "no":
		return false
	case "on", "true", "1", "enable", "enabled", "yes":
		return strings.TrimSpace(domain) != ""
	default:
		return strings.TrimSpace(domain) != ""
	}
}

func caddyListenAddr(port, domain string, autoHTTPS bool) string {
	if autoHTTPS && strings.TrimSpace(domain) != "" {
		return ":443"
	}
	if port == "" {
		port = "8080"
	}
	if strings.HasPrefix(port, ":") {
		return port
	}
	return ":" + port
}

func buildCaddyConfig(opts caddyListenOpts) (*caddy.Config, error) {
	listen := opts.Listen
	if listen == "" {
		listen = ":8080"
	}

	route := map[string]any{
		"handle": []map[string]any{
			{"handler": "apk_repo"},
		},
	}
	if opts.Domain != "" {
		route["match"] = []map[string]any{
			{"host": []string{opts.Domain}},
		}
	}

	server := map[string]any{
		"listen": []string{listen},
		"routes": []map[string]any{route},
		"automatic_https": map[string]any{
			"disable": !opts.AutoHTTPS,
		},
	}

	httpApp := map[string]any{
		"servers": map[string]any{
			"repo": server,
		},
	}
	httpJSON, err := json.Marshal(httpApp)
	if err != nil {
		return nil, err
	}

	storageRoot := filepath.Join(opts.DataDir, "caddy")
	if err := os.MkdirAll(storageRoot, 0o755); err != nil {
		return nil, err
	}
	storageJSON, err := json.Marshal(map[string]any{
		"module": "file_system",
		"root":   storageRoot,
	})
	if err != nil {
		return nil, err
	}

	return &caddy.Config{
		Admin:      &caddy.AdminConfig{Disabled: true},
		StorageRaw: storageJSON,
		AppsRaw: caddy.ModuleMap{
			"http": httpJSON,
		},
	}, nil
}

func startCaddy(s *Server, opts caddyListenOpts) error {
	cfg, err := buildCaddyConfig(opts)
	if err != nil {
		return err
	}
	repoHandlerServer = s
	return caddy.Run(cfg)
}

func isolateCaddyHome(dataDir string) {
	if os.Getenv("XDG_DATA_HOME") == "" {
		os.Setenv("XDG_DATA_HOME", filepath.Join(dataDir, "xdg-data"))
	}
	if os.Getenv("XDG_CONFIG_HOME") == "" {
		os.Setenv("XDG_CONFIG_HOME", filepath.Join(dataDir, "xdg-config"))
	}
}

func stopCaddy() error {
	err := caddy.Stop()
	repoHandlerServer = nil
	return err
}

func listenPort(raw string) string {
	if raw == "" {
		return "8080"
	}
	if _, err := strconv.Atoi(raw); err == nil {
		return raw
	}
	return strings.TrimPrefix(raw, ":")
}
