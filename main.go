package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

func main() {
	log := slog.New(slog.NewTextHandler(os.Stdout, nil))
	slog.SetDefault(log)

	dataDir := getenv("DATA_DIR", "data")
	port := listenPort(getenv("PORT", "8080"))
	domain := os.Getenv("DOMAIN")
	autoHTTPS := parseAutoHTTPS(domain, os.Getenv("AUTO_HTTPS"))
	isolateCaddyHome(dataDir)

	st, storeKind, err := newStoreFromEnv(dataDir)
	if err != nil {
		log.Error("store setup failed", "err", err)
		os.Exit(1)
	}

	s, err := NewServer(Config{
		DataDir:    dataDir,
		Token:      os.Getenv("PUBLISH_TOKEN"),
		BundledKey: findBundledKey(),
		SigningKey: os.Getenv("SIGNING_KEY"),
		MelangeBin: getenv("MELANGE_BIN", "melange"),
		Store:      st,
		StoreKind:  storeKind,
		MaxUpload:  envInt64("MAX_UPLOAD_BYTES", defaultMaxUpload),
		Logger:     log,
	})
	if err != nil {
		log.Error("startup failed", "err", err)
		os.Exit(1)
	}

	listen := caddyListenAddr(port, domain, autoHTTPS)
	healthListen := ""
	if autoHTTPS {
		healthListen = healthListenAddr(port)
	}
	cfToken := cloudflareTokenFromEnv()
	if err := startCaddy(s, caddyListenOpts{
		Listen:          listen,
		HealthListen:    healthListen,
		Domain:          domain,
		AutoHTTPS:       autoHTTPS,
		DataDir:         dataDir,
		CloudflareToken: cfToken,
	}); err != nil {
		log.Error("caddy failed to start", "err", err)
		os.Exit(1)
	}

	log.Info("listening",
		"via", "caddy",
		"addr", listen,
		"health_addr", healthListen,
		"domain", domain,
		"auto_https", autoHTTPS,
		"dns01_cloudflare", autoHTTPS && domain != "" && cfToken != "",
		"store", storeKind,
		"data", dataDir,
	)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = shutdownCtx
	if err := stopCaddy(); err != nil {
		log.Error("caddy stop", "err", err)
	}
}

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envInt64(key string, fallback int64) int64 {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}
