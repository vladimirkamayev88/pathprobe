package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/vladimirkamayev88/pathprobe/internal/probe"
	"github.com/vladimirkamayev88/pathprobe/internal/report"
)

func cmdRun(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	var (
		pf           probeFlags
		format       = fs.String("format", "table", "output format: table, json or prom")
		noColor      = fs.Bool("no-color", false, "disable colour even on a terminal")
		verbose      = fs.Bool("v", false, "show evidence for passing checks too")
		baselinePath = fs.String("baseline", "", "compare this run against a recorded baseline")
		saveBaseline = fs.Bool("save-baseline", false, "write this run to --baseline instead of comparing")
		promFile     = fs.String("prom-textfile", "", "also write Prometheus exposition to this path, atomically")
		exitZero     = fs.Bool("exit-zero", false, "always exit 0; use when the exit code is not the alerting signal")
		failOn       = fs.String("fail-on", "degraded", "lowest severity that exits non-zero: ok, degraded, impaired, blocked, error")
	)
	pf.register(fs, true)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), `pathprobe run -- measure one target once.

USAGE
  pathprobe run --target HOST:PORT [flags]

CHECKS
%s
FLAGS
`, checksHelp())
		fs.PrintDefaults()
		fmt.Fprintf(fs.Output(), `
EXAMPLES
  # Full suite against an agent, with a control name to compare the others to.
  pathprobe run --target nl-01.example.net:8471 --token-file /etc/pathprobe/token \
      --tls-port 8472 --sni ya.ru,discord.com --control-sni example.com

  # No agent available: reachability and handshake treatment only.
  pathprobe run --target 198.51.100.10:443 --check tcp,tls --sni ya.ru,discord.com

  # Same path measured through a tunnel, to compare against the direct result.
  pathprobe run --target nl-01.example.net:8471 --token-file /etc/pathprobe/token \
      --check tcp,tls,throughput,stability --via socks5://127.0.0.1:10808
`)
	}
	if err := fs.Parse(args); err != nil {
		return exitUsage, nil
	}
	if pf.target == "" {
		fs.Usage()
		return exitUsage, fmt.Errorf("--target is required")
	}
	f, err := report.ParseFormat(*format)
	if err != nil {
		return exitUsage, err
	}
	selected, err := probe.Select(pf.checks)
	if err != nil {
		return exitUsage, err
	}
	// Parsed before anything is measured: a typo in the threshold should cost
	// a usage error, not a full observation window.
	threshold, err := probe.ParseSeverity(*failOn)
	if err != nil {
		return exitUsage, err
	}
	opts, err := pf.options()
	if err != nil {
		return exitUsage, err
	}

	rep := probe.Run(ctx, opts, selected, pf.label)

	// Baseline handling comes after the run and before rendering, so drift
	// appears in the table as one more check rather than as a separate report.
	if *baselinePath != "" && !*saveBaseline {
		base, err := probe.LoadBaseline(*baselinePath)
		if err != nil {
			return exitUsage, err
		}
		res := probe.CompareBaseline(base, rep)
		rep.Results = append(rep.Results, res)
		if res.Sev() > rep.Worst() {
			rep = reseverity(rep, res.Sev())
		}
	}

	if err := report.Write(os.Stdout, rep, report.Options{
		Format:  f,
		Color:   useColor(*noColor),
		Verbose: *verbose,
	}); err != nil {
		return exitUsage, err
	}

	if *promFile != "" {
		if err := report.WriteTextfile(*promFile, []probe.Report{rep}); err != nil {
			return exitUsage, err
		}
	}
	if *baselinePath != "" && *saveBaseline {
		if err := probe.SaveBaseline(*baselinePath, probe.FromReport(rep)); err != nil {
			return exitUsage, err
		}
		fmt.Fprintf(os.Stderr, "baseline written to %s\n", *baselinePath)
	}

	if *exitZero {
		return 0, nil
	}
	// The verdict was already printed. The threshold only decides whether the
	// exit status carries it as well, so a scheduler that treats non-zero as a
	// failed job can be told which verdicts deserve that and which are just
	// something to look at later.
	if rep.ExitCode < threshold.ExitCode() {
		return 0, nil
	}
	return rep.ExitCode, nil
}

// reseverity re-derives the aggregate after a result is appended post-run.
func reseverity(rep probe.Report, sev probe.Severity) probe.Report {
	rep.Verdict = sev.String()
	rep.ExitCode = sev.ExitCode()
	return rep
}

// useColor keeps escape sequences out of files and pipes, where they would end
// up in a log or a ticket as unreadable noise.
func useColor(disabled bool) bool {
	if disabled || os.Getenv("NO_COLOR") != "" {
		return false
	}
	info, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}
