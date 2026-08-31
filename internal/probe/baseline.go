package probe

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Baseline is a recorded run used as the reference for later ones.
//
// Absolute numbers say little about a path you have not seen before: 40ms to
// Amsterdam is excellent from Moscow and terrible from Rotterdam. Recording
// what a path normally does, and comparing against that, is what turns this
// tool from a spot check into something that can page someone.
type Baseline struct {
	Tool     string                        `json:"tool"`
	Version  string                        `json:"version"`
	Target   string                        `json:"target"`
	Route    string                        `json:"route"`
	Label    string                        `json:"label,omitempty"`
	Recorded time.Time                     `json:"recorded"`
	Metrics  map[string]map[string]float64 `json:"metrics"`
}

// direction says which way a metric may not move.
type direction int

const (
	lowerIsBetter direction = iota
	higherIsBetter
)

// watched lists the metrics worth comparing, with the tolerance each gets.
//
// Tolerances differ because the metrics differ: median latency on a stable path
// barely moves, so 30% is a lot; throughput on a shared uplink varies by the
// hour, so it needs a wide band before it means anything.
var watched = []struct {
	metric    string
	dir       direction
	tolerance float64
	label     string
}{
	{"rtt_p50_ms", lowerIsBetter, 0.30, "median latency"},
	{"rtt_p95_ms", lowerIsBetter, 0.50, "tail latency"},
	{"jitter_ms", lowerIsBetter, 1.00, "jitter"},
	{"loss_ratio", lowerIsBetter, 0.00, "loss"},
	{"success_ratio", higherIsBetter, 0.02, "connect success"},
	{"handshake_p50_ms", lowerIsBetter, 0.50, "handshake latency"},
	{"path_mtu_bytes", higherIsBetter, 0.01, "path MTU"},
	{"down_sustained_bps", higherIsBetter, 0.40, "download rate"},
	{"up_sustained_bps", higherIsBetter, 0.40, "upload rate"},
}

// FromReport captures the comparable metrics of a run.
func FromReport(r Report) Baseline {
	b := Baseline{
		Tool:     r.Tool,
		Version:  r.Version,
		Target:   r.Target,
		Route:    r.Route,
		Label:    r.Label,
		Recorded: r.Started,
		Metrics:  map[string]map[string]float64{},
	}
	for _, res := range r.Results {
		if len(res.Metrics) == 0 {
			continue
		}
		m := map[string]float64{}
		for k, v := range res.Metrics {
			m[k] = v
		}
		b.Metrics[res.Check] = m
	}
	return b
}

// SaveBaseline writes a baseline, creating parent directories as needed.
func SaveBaseline(path string, b Baseline) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	// Write and rename so a run interrupted mid-write cannot leave a truncated
	// baseline that silently changes what later runs compare against.
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// LoadBaseline reads a baseline from disk.
func LoadBaseline(path string) (Baseline, error) {
	var b Baseline
	raw, err := os.ReadFile(path)
	if err != nil {
		return b, err
	}
	if err := json.Unmarshal(raw, &b); err != nil {
		return b, fmt.Errorf("parse baseline %s: %w", path, err)
	}
	return b, nil
}

// CompareBaseline produces a result describing how far the run has moved.
func CompareBaseline(base Baseline, r Report) Result {
	b := newBuilder("baseline", r.Target, r.Route)
	b.evidence("baseline recorded %s against %s via %s",
		base.Recorded.Format(time.RFC3339), base.Target, base.Route)

	if base.Target != r.Target || base.Route != r.Route {
		b.evidence("baseline was taken against a different target or route; comparison would be meaningless")
		return b.finish(CodeProbeSkipped, "baseline does not match this run")
	}

	type drift struct {
		label  string
		metric string
		was    float64
		now    float64
		change float64
	}
	var drifts []drift
	var compared int

	for _, w := range watched {
		for check, metrics := range base.Metrics {
			was, ok := metrics[w.metric]
			if !ok {
				continue
			}
			now, ok := currentMetric(r, check, w.metric)
			if !ok {
				continue
			}
			compared++
			change := relativeChange(was, now)
			worse := (w.dir == lowerIsBetter && change > w.tolerance) ||
				(w.dir == higherIsBetter && -change > w.tolerance)
			if worse {
				drifts = append(drifts, drift{w.label, check + "." + w.metric, was, now, change})
			}
		}
	}

	b.metric("metrics_compared", float64(compared))
	b.metric("metrics_drifted", float64(len(drifts)))

	if compared == 0 {
		return b.finish(CodeProbeSkipped, "no metrics in common between the baseline and this run")
	}
	if len(drifts) == 0 {
		return b.finish(CodeBaselineOK, fmt.Sprintf("%d metrics within tolerance", compared))
	}

	sort.Slice(drifts, func(i, j int) bool { return math.Abs(drifts[i].change) > math.Abs(drifts[j].change) })
	for _, d := range drifts {
		b.evidence("%-18s %-32s %.3g -> %.3g (%+.0f%%)", d.label, d.metric, d.was, d.now, d.change*100)
	}
	worst := drifts[0]
	r2 := b.finish(CodeBaselineDrift, fmt.Sprintf("%d of %d metrics outside tolerance; worst: %s %+.0f%%",
		len(drifts), compared, worst.label, worst.change*100))
	return b.remedy(r2, "Re-record the baseline once the change is understood and accepted, so later runs compare against the path as it is now rather than as it was.")
}

func currentMetric(r Report, check, metric string) (float64, bool) {
	for _, res := range r.Results {
		if res.Check == check {
			v, ok := res.Metrics[metric]
			return v, ok
		}
	}
	return 0, false
}

// relativeChange reports movement as a fraction of the baseline. A baseline of
// zero has no meaningful relative change, so any movement away from it counts
// as total.
func relativeChange(was, now float64) float64 {
	if was == 0 {
		if now == 0 {
			return 0
		}
		return math.Inf(1) * sign(now)
	}
	return (now - was) / math.Abs(was)
}

func sign(v float64) float64 {
	if v < 0 {
		return -1
	}
	return 1
}
