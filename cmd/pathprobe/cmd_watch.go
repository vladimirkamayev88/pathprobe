package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/vladimirkamayev88/pathprobe/internal/probe"
	"github.com/vladimirkamayev88/pathprobe/internal/report"
)

func cmdWatch(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	var (
		configPath = fs.String("config", "", "path to the watch configuration (JSON)")
		promFile   = fs.String("prom-textfile", "", "write Prometheus exposition here after every round, atomically")
		jsonOut    = fs.Bool("json", false, "emit one JSON object per report on stdout")
		once       = fs.Bool("once", false, "run a single round and exit")
		interval   = fs.Duration("interval", 0, "override the interval from the configuration")
	)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `pathprobe watch -- measure a set of paths on a schedule.

Built for a node_exporter textfile collector or a log pipeline: every round
writes a complete set of series, so a scrape sees either the previous round or
this one, never a partial one.

The process keeps running until it is signalled. Its exit code reports whether
it stopped cleanly, not what it found -- findings are in the metrics.

FLAGS
`)
		fs.PrintDefaults()
		fmt.Fprint(fs.Output(), `
CONFIGURATION
  {
    "interval": "5m",
    "defaults": {
      "token_file": "/etc/pathprobe/token",
      "checks": "tcp,tls,stability",
      "window": "30s"
    },
    "targets": [
      { "label": "msk-to-nl", "target": "nl-01.example.net:8471",
        "checks": "tcp,tls,mtu,throughput,stability",
        "tls_port": 8472, "control_sni": "example.com",
        "baseline": "/var/lib/pathprobe/msk-to-nl.json" },
      { "label": "msk-to-nl-tunnel", "target": "nl-01.example.net:8471",
        "via": "socks5://127.0.0.1:10808" }
    ]
  }

  Every field in "defaults" applies to a target that does not set it. A target
  with "baseline" set is compared against that file; write the file first with
  'pathprobe run --baseline PATH --save-baseline'.
`)
	}
	if err := fs.Parse(args); err != nil {
		return exitUsage, nil
	}
	if *configPath == "" {
		fs.Usage()
		return exitUsage, fmt.Errorf("--config is required")
	}

	cfg, err := loadWatchConfig(*configPath)
	if err != nil {
		return exitUsage, err
	}
	every := *interval
	if every == 0 {
		if every, err = parseDur(cfg.Interval, 5*time.Minute); err != nil {
			return exitUsage, fmt.Errorf("interval: %w", err)
		}
	}

	for {
		reports := make([]probe.Report, 0, len(cfg.Targets))
		roundStart := time.Now()

		for _, raw := range cfg.Targets {
			if ctx.Err() != nil {
				return 0, nil
			}
			t := cfg.Defaults.merge(raw)
			rep, err := measure(ctx, t)
			if err != nil {
				// One misconfigured target must not stop the round: the others
				// are still worth reporting, and the failure is visible as an
				// error-severity report rather than as a gap in the metrics.
				fmt.Fprintf(os.Stderr, "target %q: %v\n", t.Label, err)
				continue
			}
			reports = append(reports, rep)
			if *jsonOut {
				if err := report.WriteJSONLine(os.Stdout, rep); err != nil {
					return exitUsage, err
				}
			}
		}

		if *promFile != "" && len(reports) > 0 {
			if err := report.WriteTextfile(*promFile, reports); err != nil {
				fmt.Fprintf(os.Stderr, "write %s: %v\n", *promFile, err)
			}
		}
		if *once {
			return 0, nil
		}

		// Sleep the remainder of the interval, so a round that takes longer
		// than expected does not shift every later round later still.
		wait := every - time.Since(roundStart)
		if wait < time.Second {
			wait = time.Second
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return 0, nil
		case <-timer.C:
		}
	}
}

func measure(ctx context.Context, t targetConfig) (probe.Report, error) {
	pf, err := t.toFlags()
	if err != nil {
		return probe.Report{}, err
	}
	selected, err := probe.Select(pf.checks)
	if err != nil {
		return probe.Report{}, err
	}
	opts, err := pf.options()
	if err != nil {
		return probe.Report{}, err
	}
	rep := probe.Run(ctx, opts, selected, pf.label)

	if t.Baseline != "" {
		base, err := probe.LoadBaseline(t.Baseline)
		if err != nil {
			fmt.Fprintf(os.Stderr, "target %q: baseline %s: %v\n", t.Label, t.Baseline, err)
			return rep, nil
		}
		res := probe.CompareBaseline(base, rep)
		rep.Results = append(rep.Results, res)
		if res.Sev() > rep.Worst() {
			rep = reseverity(rep, res.Sev())
		}
	}
	return rep, nil
}
