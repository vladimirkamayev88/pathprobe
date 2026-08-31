package probe_test

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/vladimirkamayev88/pathprobe/internal/probe"
)

func reportWith(target string, metrics map[string]float64) probe.Report {
	return probe.Report{
		Tool:    "pathprobe",
		Target:  target,
		Route:   "direct",
		Started: time.Now(),
		Results: []probe.Result{{
			Check:   "stability",
			Target:  target,
			Route:   "direct",
			Code:    "PP-5001",
			Metrics: metrics,
		}},
	}
}

func TestBaselineRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "base.json")
	orig := probe.FromReport(reportWith("nl:8471", map[string]float64{"rtt_p50_ms": 40}))
	if err := probe.SaveBaseline(path, orig); err != nil {
		t.Fatal(err)
	}
	loaded, err := probe.LoadBaseline(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := loaded.Metrics["stability"]["rtt_p50_ms"]; got != 40 {
		t.Errorf("rtt_p50_ms = %v, want 40", got)
	}
}

func TestBaselineFlagsWorseLatency(t *testing.T) {
	base := probe.FromReport(reportWith("nl:8471", map[string]float64{"rtt_p50_ms": 40}))
	now := reportWith("nl:8471", map[string]float64{"rtt_p50_ms": 90})

	res := probe.CompareBaseline(base, now)
	if res.Code != "PP-6101" {
		t.Fatalf("code = %s (%s), want PP-6101", res.Code, res.Summary)
	}
	if res.Sev() != probe.SevDegraded {
		t.Errorf("severity = %v, want degraded", res.Sev())
	}
}

// Latency improving is not drift. A tool that alerts on a path getting better
// teaches people to ignore it.
func TestBaselineIgnoresImprovement(t *testing.T) {
	base := probe.FromReport(reportWith("nl:8471", map[string]float64{"rtt_p50_ms": 90}))
	now := reportWith("nl:8471", map[string]float64{"rtt_p50_ms": 40})

	if res := probe.CompareBaseline(base, now); res.Code != "PP-6001" {
		t.Fatalf("code = %s (%s), want PP-6001", res.Code, res.Summary)
	}
}

// Throughput falling is drift even though the number went down; direction is
// per metric, not global.
func TestBaselineUnderstandsMetricDirection(t *testing.T) {
	base := probe.FromReport(reportWith("nl:8471", map[string]float64{"down_sustained_bps": 100e6}))
	now := reportWith("nl:8471", map[string]float64{"down_sustained_bps": 10e6})

	res := probe.CompareBaseline(base, now)
	if res.Code != "PP-6101" {
		t.Fatalf("code = %s (%s), want PP-6101 for a throughput collapse", res.Code, res.Summary)
	}
}

// Comparing against a baseline taken elsewhere would produce confident
// nonsense, so it is refused rather than approximated.
func TestBaselineRefusesMismatchedTarget(t *testing.T) {
	base := probe.FromReport(reportWith("nl:8471", map[string]float64{"rtt_p50_ms": 40}))
	now := reportWith("fra:8471", map[string]float64{"rtt_p50_ms": 400})

	if res := probe.CompareBaseline(base, now); res.Code != "PP-0002" {
		t.Fatalf("code = %s, want PP-0002 skipped", res.Code)
	}
}

func TestSelectRejectsUnknownCheck(t *testing.T) {
	if _, err := probe.Select("tcp,dns"); err == nil {
		t.Fatal("unknown check should be rejected rather than silently dropped")
	}
	all, err := probe.Select("all")
	if err != nil || len(all) != len(probe.CheckNames()) {
		t.Fatalf("Select(all) = %d checks, err %v", len(all), err)
	}
	// Listing order must not change run order: reachability is established
	// before anything is concluded from a handshake.
	out, err := probe.Select("stability,tcp")
	if err != nil {
		t.Fatal(err)
	}
	if out[0].Name != "tcp" {
		t.Errorf("first check = %s, want tcp regardless of the order given", out[0].Name)
	}
}

func TestCodesAreUniqueAndDocumented(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range probe.Codes() {
		if seen[c.ID] {
			t.Errorf("duplicate code %s", c.ID)
		}
		seen[c.ID] = true
		if c.Title == "" || c.Meaning == "" {
			t.Errorf("code %s is missing a title or meaning", c.ID)
		}
	}
	if len(seen) < 20 {
		t.Errorf("only %d codes registered; the catalogue looks truncated", len(seen))
	}
}
