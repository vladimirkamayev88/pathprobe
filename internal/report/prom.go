package report

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/vladimirkamayev88/pathprobe/internal/probe"
)

// metricHelp documents the series this tool exports. Anything emitted without
// an entry here still gets a HELP line, because a metric that lands in someone
// else's Prometheus with no description is a metric nobody will trust enough to
// alert on.
var metricHelp = map[string]string{
	"rtt_p50_ms":                  "Median round-trip time, milliseconds.",
	"rtt_p95_ms":                  "95th percentile round-trip time, milliseconds.",
	"rtt_min_ms":                  "Fastest observed round-trip time, milliseconds.",
	"rtt_max_ms":                  "Slowest observed round-trip time, milliseconds.",
	"jitter_ms":                   "Mean absolute difference between consecutive round-trip samples, milliseconds.",
	"loss_ratio":                  "Fraction of stability samples that failed.",
	"success_ratio":               "Fraction of connect attempts that succeeded.",
	"longest_failure_run":         "Longest streak of consecutive failed samples.",
	"drift_ms_over_window":        "Linear latency trend across the sampling window, milliseconds.",
	"path_mtu_bytes":              "Smallest of the two directional path MTUs, bytes.",
	"path_mtu_up_bytes":           "Largest packet the path carries toward the target, bytes.",
	"path_mtu_down_bytes":         "Largest packet the path carries back from the target, bytes.",
	"link_mtu_bytes":              "MTU of the local interface used to reach the target, bytes.",
	"tcp_mtu_probing":             "Value of net.ipv4.tcp_mtu_probing on the probe host.",
	"down_sustained_bps":          "Settled download rate, bits per second.",
	"up_sustained_bps":            "Settled upload rate, bits per second.",
	"down_peak_bps":               "Best one-second download rate observed, bits per second.",
	"up_peak_bps":                 "Best one-second upload rate observed, bits per second.",
	"down_burst_bytes":            "Bytes transferred at full rate before a cap engaged.",
	"rtt_inflation":               "Loaded p95 round-trip time divided by idle median; above 1 means queueing.",
	"names_tested":                "Number of TLS server names attempted.",
	"names_reached":               "Number of TLS server names whose handshake crossed the path.",
	"metrics_compared":            "Number of metrics compared against the baseline.",
	"metrics_drifted":             "Number of metrics outside baseline tolerance.",
	"attempts":                    "Number of connect attempts made.",
	"samples":                     "Number of samples taken during the window.",
	"handshake_p50_ms":            "Median TLS handshake duration, milliseconds.",
	"down_bytes":                  "Bytes downloaded during the measurement.",
	"up_bytes":                    "Bytes uploaded during the measurement.",
	"up_bytes_confirmed_by_agent": "Uploaded bytes the agent reports having received.",
	"down_sustained_over_peak":    "Settled download rate as a fraction of the peak observed in the same run.",
	"up_sustained_over_peak":      "Settled upload rate as a fraction of the peak observed in the same run.",
	"down_settled_variation":      "Coefficient of variation of the settled download rate; low values suggest an enforced cap.",
	"up_settled_variation":        "Coefficient of variation of the settled upload rate; low values suggest an enforced cap.",
}

// WriteProm renders reports as Prometheus exposition text.
//
// Two families are exported. pathprobe_check_severity carries the verdicts, so
// alerts can be written against a stable code rather than against a threshold
// someone has to re-derive. Everything else is the raw measurement, so the
// graph next to the alert shows what actually moved.
func WriteProm(w io.Writer, reports []probe.Report) error {
	var b strings.Builder

	b.WriteString("# HELP pathprobe_check_severity Check verdict: 0 ok, 1 degraded, 2 impaired, 3 blocked, 4 error.\n")
	b.WriteString("# TYPE pathprobe_check_severity gauge\n")
	for _, r := range reports {
		for _, res := range r.Results {
			fmt.Fprintf(&b, "pathprobe_check_severity{%s} %d\n",
				labels(r, res.Check, "code", res.Code), res.Sev())
		}
	}

	b.WriteString("# HELP pathprobe_run_severity Worst check verdict in the run, same scale as pathprobe_check_severity.\n")
	b.WriteString("# TYPE pathprobe_run_severity gauge\n")
	for _, r := range reports {
		fmt.Fprintf(&b, "pathprobe_run_severity{%s} %d\n", runLabels(r), r.Worst())
	}

	b.WriteString("# HELP pathprobe_run_duration_seconds Wall-clock time the run took.\n")
	b.WriteString("# TYPE pathprobe_run_duration_seconds gauge\n")
	for _, r := range reports {
		fmt.Fprintf(&b, "pathprobe_run_duration_seconds{%s} %g\n", runLabels(r), r.Duration)
	}

	b.WriteString("# HELP pathprobe_run_timestamp_seconds Unix time the run started.\n")
	b.WriteString("# TYPE pathprobe_run_timestamp_seconds gauge\n")
	for _, r := range reports {
		fmt.Fprintf(&b, "pathprobe_run_timestamp_seconds{%s} %d\n", runLabels(r), r.Started.Unix())
	}

	// Group by metric name so each family gets exactly one HELP/TYPE pair, as
	// the exposition format requires.
	type series struct {
		labels string
		value  float64
	}
	byMetric := map[string][]series{}
	for _, r := range reports {
		for _, res := range r.Results {
			for name, v := range res.Metrics {
				byMetric[name] = append(byMetric[name], series{labels(r, res.Check), v})
			}
		}
	}
	names := make([]string, 0, len(byMetric))
	for name := range byMetric {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		help, ok := metricHelp[name]
		if !ok {
			help = "Measurement emitted by a pathprobe check."
		}
		fmt.Fprintf(&b, "# HELP pathprobe_%s %s\n", name, help)
		fmt.Fprintf(&b, "# TYPE pathprobe_%s gauge\n", name)
		rows := byMetric[name]
		sort.Slice(rows, func(i, j int) bool { return rows[i].labels < rows[j].labels })
		for _, row := range rows {
			fmt.Fprintf(&b, "pathprobe_%s{%s} %g\n", name, row.labels, row.value)
		}
	}

	_, err := io.WriteString(w, b.String())
	return err
}

func runLabels(r probe.Report) string {
	pairs := []string{
		"target=" + quote(r.Target),
		"route=" + quote(r.Route),
		"probe=" + quote(r.Probe),
	}
	if r.Label != "" {
		pairs = append(pairs, "label="+quote(r.Label))
	}
	return strings.Join(pairs, ",")
}

func labels(r probe.Report, check string, extra ...string) string {
	pairs := []string{
		"target=" + quote(r.Target),
		"route=" + quote(r.Route),
		"probe=" + quote(r.Probe),
		"check=" + quote(check),
	}
	if r.Label != "" {
		pairs = append(pairs, "label="+quote(r.Label))
	}
	for i := 0; i+1 < len(extra); i += 2 {
		pairs = append(pairs, extra[i]+"="+quote(extra[i+1]))
	}
	return strings.Join(pairs, ",")
}

// quote escapes a label value per the exposition format: backslash, double
// quote and newline. Target names come from configuration, so this is
// correctness rather than defence, but a stray quote would corrupt every series
// in the file.
func quote(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	return `"` + r.Replace(s) + `"`
}
