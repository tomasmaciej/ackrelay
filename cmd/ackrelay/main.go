package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/tomasmaciej/ackrelay/internal/app"
	"github.com/tomasmaciej/ackrelay/internal/config"
)

func main() { os.Exit(run()) }
func run() int {
	flags := flag.NewFlagSet("ackrelay", flag.ContinueOnError)
	path := flags.String("config", os.Getenv("ACKRELAY_CONFIG"), "path to JSON configuration file")
	if err := flags.Parse(os.Args[1:]); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		flags.Usage()
		return 2
	}
	c, e := config.LoadFile(*path)
	if e != nil {
		slog.Error("invalid configuration", "error", e)
		return 1
	}
	levels := map[string]slog.Level{"debug": slog.LevelDebug, "info": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: levels[c.LogLevel]}))
	ctx, cancel := shutdownContext()
	defer cancel()
	opts := app.Options{
		Reload:     reloadSignals(ctx),
		LoadConfig: func() (config.Config, error) { return config.LoadFile(*path) },
	}
	if e = app.RunWithOptions(ctx, c, log, opts); e != nil {
		log.Error("gateway failed", "error", e)
		return 1
	}
	return 0
}

// Restore default signal handling before the application observes cancellation,
// so a second signal can interrupt a stuck graceful shutdown.
func shutdownContext() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	stop := func() { signal.Stop(signals); cancel() }
	go func() {
		select {
		case <-signals:
			stop()
		case <-ctx.Done():
		}
	}()
	return ctx, stop
}
