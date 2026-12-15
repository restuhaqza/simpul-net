package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/restuhaqza/simpul-net/internal/api"
)

// runServe starts the HTTP API. Its config file owns the device settings,
// bearer-token hashes, webhook, and optional mTLS.
func runServe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), `usage: simpul serve [--config PATH] [--listen ADDR]

  --config PATH    serve configuration (default simpul-serve.yaml, $SIMPUL_SERVE_CONFIG)
  --listen ADDR    override the listen address from the config

SIGHUP reloads tokens, rate limits, and panel.cookie_secure without restarting.`)
	}
	configPath := fs.String("config", envOr("SIMPUL_SERVE_CONFIG", "simpul-serve.yaml"), "serve configuration")
	listen := fs.String("listen", "", "override the listen address")

	positional, err := parseArgs(fs, args, map[string]bool{"config": true, "listen": true})
	if err != nil {
		return 2
	}
	if len(positional) != 0 {
		fs.Usage()
		return 2
	}

	cfg, err := api.LoadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "simpul serve: %v\n", err)
		return 1
	}
	if *listen != "" {
		cfg.Listen = *listen
	}

	server, err := api.New(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "simpul serve: %v\n", err)
		return 1
	}
	defer server.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	go watchReload(ctx, hup, func() error { return server.ReloadConfig(*configPath) })

	if err := server.ListenAndServe(ctx); err != nil {
		fmt.Fprintf(stderr, "simpul serve: %v\n", err)
		return 1
	}
	return 0
}

// watchReload applies SIGHUP reloads until the serve context ends. ReloadConfig
// logs and keeps the previous runtime if the file is invalid, so this loop
// never stops the server for a bad file.
func watchReload(ctx context.Context, hup <-chan os.Signal, reload func() error) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-hup:
			_ = reload()
		}
	}
}
