package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	_ "github.com/caddy-dns/cloudflare"
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

func init() {
	caddy.RegisterModule(apkRepoHandler{})
	caddy.RegisterModule(apkRepoHealthHandler{})
}

// repoHandlerServer is the in-process apk-repo used by the Caddy module.
// Caddy constructs modules with New(), so the live Server is injected here
// before caddy.Run / caddy.Load.
var repoHandlerServer *Server

// apkRepoHandler is a small http.handlers module that serves the existing
// net/http mux (GET/PUT/DELETE /os via Store, publish) through
// in-process Caddy. It does not file_server a local data dir.
type apkRepoHandler struct{}

func (apkRepoHandler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.apk_repo",
		New: func() caddy.Module { return new(apkRepoHandler) },
	}
}

// ServeHTTP forwards the request unchanged, including Range and If-Range.
// rules_apko/Bazel need those headers on GET /os/<arch>/*.apk so the handler
// can return 206 Partial Content. Do not strip or rewrite them.
func (h *apkRepoHandler) ServeHTTP(w http.ResponseWriter, r *http.Request, _ caddyhttp.Handler) error {
	if repoHandlerServer == nil {
		return caddyhttp.Error(http.StatusServiceUnavailable, fmt.Errorf("apk-repo handler not ready"))
	}
	repoHandlerServer.Handler().ServeHTTP(w, r)
	return nil
}

var _ caddyhttp.MiddlewareHandler = (*apkRepoHandler)(nil)

// apkRepoHealthHandler serves only GET /healthz. It is used on the plaintext
// PORT listener when AUTO_HTTPS binds the public repo to :443, so compose
// healthchecks (wget http://127.0.0.1:8080/healthz) work without exposing
// PUT /os or POST /publish on that port.
type apkRepoHealthHandler struct{}

func (apkRepoHealthHandler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.apk_repo_health",
		New: func() caddy.Module { return new(apkRepoHealthHandler) },
	}
}

func (h *apkRepoHealthHandler) ServeHTTP(w http.ResponseWriter, r *http.Request, _ caddyhttp.Handler) error {
	if repoHandlerServer == nil {
		return caddyhttp.Error(http.StatusServiceUnavailable, fmt.Errorf("apk-repo handler not ready"))
	}
	repoHandlerServer.handleHealth(w, r)
	return nil
}

var _ caddyhttp.MiddlewareHandler = (*apkRepoHealthHandler)(nil)

type caddyListenOpts struct {
	Listen          string // e.g. :8080, :443, or 127.0.0.1:0
	HealthListen    string // plaintext /healthz only; default :8080 when AutoHTTPS
	Domain          string
	AutoHTTPS       bool
	DataDir         string
	CloudflareToken string // DNS-01 via caddy-dns/cloudflare when AutoHTTPS is on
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
	return healthListenAddr(port)
}

// healthListenAddr is the plaintext PORT (default 8080). Used as the only
// listen when AUTO_HTTPS is off, and as the /healthz-only listen when on.
func healthListenAddr(port string) string {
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

	servers := map[string]any{
		"repo": server,
	}
	if healthListen := resolveHealthListen(opts, listen); healthListen != "" {
		servers["health"] = healthOnlyServer(healthListen)
	}

	httpApp := map[string]any{
		"servers": servers,
	}
	httpJSON, err := json.Marshal(httpApp)
	if err != nil {
		return nil, err
	}

	apps := caddy.ModuleMap{
		"http": httpJSON,
	}
	if opts.AutoHTTPS && opts.Domain != "" && opts.CloudflareToken != "" {
		tlsJSON, err := json.Marshal(cloudflareDNSTLSApp(opts.Domain))
		if err != nil {
			return nil, err
		}
		apps["tls"] = tlsJSON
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
		AppsRaw:    apps,
	}, nil
}

func resolveHealthListen(opts caddyListenOpts, repoListen string) string {
	health := opts.HealthListen
	if health == "" && opts.AutoHTTPS {
		health = ":8080"
	}
	if health == "" || health == repoListen {
		return ""
	}
	return health
}

// healthOnlyServer is a second HTTP server: plaintext :PORT, no host matcher
// (so wget http://127.0.0.1:8080/healthz works), automatic_https off, and
// a single /healthz route. Other paths 404; PUT/publish are not registered.
func healthOnlyServer(listen string) map[string]any {
	return map[string]any{
		"listen": []string{listen},
		"routes": []map[string]any{
			{
				"match": []map[string]any{
					{"path": []string{"/healthz"}},
				},
				"handle": []map[string]any{
					{"handler": "apk_repo_health"},
				},
			},
			{
				"handle": []map[string]any{
					{
						"handler":     "static_response",
						"status_code": 404,
					},
				},
			},
		},
		"automatic_https": map[string]any{
			"disable": true,
		},
	}
}

// cloudflareDNSTLSApp is the JSON equivalent of:
//
//	tls {
//	    dns cloudflare {env.CLOUDFLARE_API_TOKEN}
//	}
//
// HTTP-01 / TLS-ALPN are disabled so issuance works when :80 is not public
// (typical when the zone is proxied through Cloudflare).
func cloudflareDNSTLSApp(domain string) map[string]any {
	issuer := map[string]any{
		"module": "acme",
		"challenges": map[string]any{
			"http":     map[string]any{"disabled": true},
			"tls-alpn": map[string]any{"disabled": true},
			"dns": map[string]any{
				"provider": map[string]any{
					"name":      "cloudflare",
					"api_token": "{env.CLOUDFLARE_API_TOKEN}",
				},
				"resolvers": []string{"1.1.1.1"},
			},
		},
	}
	return map[string]any{
		"automation": map[string]any{
			"policies": []map[string]any{
				{
					"subjects": []string{domain},
					"issuers":  []map[string]any{issuer},
				},
			},
		},
	}
}

// cloudflareTokenFromEnv prefers CLOUDFLARE_API_TOKEN, then CF_API_TOKEN
// (the name the plugin README uses). The JSON issuer always references
// {env.CLOUDFLARE_API_TOKEN}, so a CF-only token is copied there.
func cloudflareTokenFromEnv() string {
	tok := strings.TrimSpace(os.Getenv("CLOUDFLARE_API_TOKEN"))
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv("CF_API_TOKEN"))
	}
	if tok != "" && os.Getenv("CLOUDFLARE_API_TOKEN") == "" {
		_ = os.Setenv("CLOUDFLARE_API_TOKEN", tok)
	}
	return tok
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
