// Command detector is a Kubernetes node compliance drift detector. It watches the
// files named by a compliance policy (e.g. CIS Kubernetes node checks) and, whenever
// one of them changes, re-evaluates it against the policy and reports drift via
// structured logs, Prometheus metrics, a /status endpoint, and (optionally) a status
// file that Node Problem Detector turns into a NodeComplianceDrift NodeCondition.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/dorser/node-compliance-detector/internal/detector"
	"github.com/dorser/node-compliance-detector/internal/ig"
	"github.com/dorser/node-compliance-detector/internal/npd"
	"github.com/dorser/node-compliance-detector/internal/policy"
	"github.com/dorser/node-compliance-detector/internal/report"
	"github.com/dorser/node-compliance-detector/internal/watcher"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/spf13/cobra"
)

// version is overridable at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := newRootCommand().ExecuteContext(ctx); err != nil {
		os.Exit(1)
	}
}

type config struct {
	policyPath              string
	metricsAddr             string
	statusFile              string
	enrichActor             bool
	gadgetImage             string
	gadgetArchive           string
	allowGadgetRegistryPull bool
	logFormat               string
	nodeName                string
	debounce                time.Duration
	debounceMax             time.Duration
	rescanInterval          time.Duration
}

// newRootCommand builds the CLI. Flags are bound into a config; RunE wires up and runs
// the detector with the command's (signal-cancellable) context.
func newRootCommand() *cobra.Command {
	cfg := &config{}
	cmd := &cobra.Command{
		Use:   "detector",
		Short: "Kubernetes node compliance drift detector",
		Long: "detector watches the files named by a compliance policy (e.g. CIS\n" +
			"Kubernetes node checks) and reports drift in real time via structured logs,\n" +
			"Prometheus metrics, a /status endpoint, and an optional Node Problem Detector\n" +
			"status file. Changes are attributed to a process via an embedded Inspektor\n" +
			"Gadget fsnotify gadget.",
		Version:      version,
		SilenceUsage: true,
		Args:         cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg.nodeName = os.Getenv("NODE_NAME")
			return run(cmd.Context(), cfg)
		},
	}
	cmd.CompletionOptions.DisableDefaultCmd = true

	f := cmd.Flags()
	f.StringVar(&cfg.policyPath, "policy", "/etc/node-compliance/policy.yaml", "path to the compliance policy YAML")
	f.StringVar(&cfg.metricsAddr, "metrics-addr", ":9101", "address for the metrics/status/health HTTP server")
	f.StringVar(&cfg.statusFile, "status-file", "", "if set, write the node verdict to this file for Node Problem Detector to read")
	f.BoolVar(&cfg.enrichActor, "enrich-actor", true, "embed the Inspektor Gadget fsnotify gadget to attribute changes to a process")
	f.StringVar(&cfg.gadgetImage, "fsnotify-gadget-image", ig.DefaultGadgetImage, "OCI image of the fsnotify gadget to embed")
	f.StringVar(&cfg.gadgetArchive, "gadget-archive", ig.DefaultGadgetArchive, "path to a bundled gadget OCI tar; used instead of a registry pull when present")
	f.BoolVar(&cfg.allowGadgetRegistryPull, "allow-gadget-registry-pull", false, "if the bundled gadget archive is absent, pull the gadget from a registry (with signature verification) instead of disabling enrichment")
	f.StringVar(&cfg.logFormat, "log-format", "json", "log format: json or text")
	f.DurationVar(&cfg.debounce, "debounce", 200*time.Millisecond, "coalesce rapid changes to a target within this window")
	f.DurationVar(&cfg.debounceMax, "debounce-max", 2*time.Second, "force an emit within this long even under a continuous event stream")
	f.DurationVar(&cfg.rescanInterval, "rescan-interval", 5*time.Minute, "periodically re-evaluate all rules and reconcile watches as a backstop (0 disables)")
	return cmd
}

// run wires up the detector pipeline and blocks until ctx is cancelled.
func run(ctx context.Context, cfg *config) error {
	log := newLogger(cfg.logFormat)
	if cfg.nodeName != "" {
		log = log.With(slog.String("node", cfg.nodeName))
	}
	slog.SetDefault(log)

	pol, err := policy.Load(cfg.policyPath)
	if err != nil {
		return fmt.Errorf("load policy: %w", err)
	}
	log.Info("policy loaded", slog.String("path", cfg.policyPath), slog.Int("rules", len(pol.Rules)))

	reg := prometheus.NewRegistry()
	reporter := report.NewReporter(log, report.NewMetrics(reg))

	opts := detector.Options{Logger: log}
	if cfg.statusFile != "" {
		opts.StatusSink = npd.NewFileSink(cfg.statusFile)
		log.Info("publishing node status for NPD", slog.String("status_file", cfg.statusFile))
	}
	coord := detector.New(pol, nil, nil, reporter, opts)

	// The watcher establishes the inotify watches; it must exist before the gadget so
	// the gadget can be told the watcher's tracer-group and so its events (i_wd/name)
	// can be resolved to paths.
	w, err := watcher.New(coord.Targets(), cfg.debounce, cfg.debounceMax, log)
	if err != nil {
		return fmt.Errorf("start watcher: %w", err)
	}

	// Embed the Inspektor Gadget fsnotify gadget for actor attribution. It runs in the
	// background and degrades gracefully: if eBPF is unavailable the detector still
	// works via inotify, just without "who changed it".
	if cfg.enrichActor {
		enricher := ig.NewEnricher(cfg.gadgetImage, cfg.gadgetArchive, cfg.allowGadgetRegistryPull, w, log)
		coord.SetActorResolver(enricher)
		go func() {
			if err := enricher.Run(ctx); err != nil {
				log.Warn("actor enrichment unavailable; continuing without it", slog.Any("err", err))
			}
		}()
	}

	srv := report.NewServer(cfg.metricsAddr, reg, coord.Store())
	go func() {
		if err := srv.Start(ctx); err != nil {
			log.Error("metrics server stopped", slog.Any("err", err))
		}
	}()
	log.Info("serving metrics and status", slog.String("addr", cfg.metricsAddr))

	// Establish the starting compliance state before watching for changes.
	coord.Baseline()

	if err := coord.Serve(ctx, w, cfg.rescanInterval); err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	log.Info("detector stopped")
	return nil
}

func newLogger(format string) *slog.Logger {
	opts := &slog.HandlerOptions{Level: slog.LevelInfo}
	if format == "text" {
		return slog.New(slog.NewTextHandler(os.Stdout, opts))
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, opts))
}
