package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"

	"github.com/tomasmaciej/ackrelay/internal/app"
	"github.com/tomasmaciej/ackrelay/internal/config"
)

// Optional release metadata injected at build time via -ldflags.
var (
	version = ""
	commit  = ""
)

func main() { os.Exit(run()) }

func run() int {
	return runArgs(os.Args[1:], os.Stdout, os.Stderr)
}

func runArgs(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("ackrelay", flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("config", os.Getenv("ACKRELAY_CONFIG"), "path to JSON configuration file")
	showVersion := flags.Bool("version", false, "print build version and exit")
	checkConfig := flags.Bool("check-config", false, "validate configuration and TLS files and exit")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		flags.Usage()
		return 2
	}
	if *showVersion && *checkConfig {
		fmt.Fprintln(stderr, "-version and -check-config cannot be used together")
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, versionString())
		return 0
	}
	c, e := config.LoadFile(*path)
	if e != nil {
		slog.New(slog.NewJSONHandler(stderr, nil)).Error("invalid configuration", "error", e)
		return 1
	}
	if *checkConfig {
		if e := c.CheckRuntimeFiles(); e != nil {
			slog.New(slog.NewJSONHandler(stderr, nil)).Error("invalid configuration", "error", e)
			return 1
		}
		fmt.Fprintln(stdout, "configuration valid")
		return 0
	}
	levels := map[string]slog.Level{"debug": slog.LevelDebug, "info": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError}
	log := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: levels[c.LogLevel]}))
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

func versionString() string {
	info, _ := debug.ReadBuildInfo()
	return formatVersion(version, commit, runtime.Version(), info)
}

func formatVersion(ver, rev, goVer string, info *debug.BuildInfo) string {
	v := strings.TrimSpace(ver)
	r := strings.TrimSpace(rev)
	explicitCommit := r != ""
	dirty := false
	if info != nil {
		if v == "" && info.Main.Version != "" && info.Main.Version != "(devel)" {
			v = info.Main.Version
		}
		if info.GoVersion != "" {
			goVer = info.GoVersion
		}
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				if !explicitCommit {
					r = s.Value
				}
			case "vcs.modified":
				if !explicitCommit {
					dirty = s.Value == "true"
				}
			}
		}
	}
	if v == "" {
		v = "dev"
	}
	if len(r) > 12 {
		r = r[:12]
	}
	if r != "" {
		if dirty {
			r += "-dirty"
		}
		return fmt.Sprintf("ackrelay %s (%s, %s)", v, r, goVer)
	}
	return fmt.Sprintf("ackrelay %s (%s)", v, goVer)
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
