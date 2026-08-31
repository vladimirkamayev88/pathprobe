package probe

import (
	"testing"
	"time"
)

func mkSeries(vals ...int) *series {
	s := &series{}
	for _, v := range vals {
		s.add(time.Duration(v) * time.Millisecond)
	}
	return s
}

func TestQuantileUsesNearestRank(t *testing.T) {
	s := mkSeries(10, 20, 30, 40, 100)
	// Nearest-rank p95 over five samples is the fifth, an observed value.
	if got := s.quantile(0.95); got != 100*time.Millisecond {
		t.Errorf("p95 = %v, want 100ms", got)
	}
	if got := s.quantile(0.5); got != 30*time.Millisecond {
		t.Errorf("p50 = %v, want 30ms", got)
	}
	if got := s.quantile(0); got != 10*time.Millisecond {
		t.Errorf("p0 = %v, want 10ms", got)
	}
}

func TestQuantileEmptySeries(t *testing.T) {
	s := &series{}
	if got := s.quantile(0.5); got != 0 {
		t.Errorf("p50 of empty = %v, want 0", got)
	}
}

func TestSuccessRatioCountsFailures(t *testing.T) {
	s := mkSeries(1, 2, 3)
	s.addFail()
	if got := s.successRatio(); got != 0.75 {
		t.Errorf("ratio = %v, want 0.75", got)
	}
	if s.attempts() != 4 {
		t.Errorf("attempts = %d, want 4", s.attempts())
	}
}

func TestJitterIsConsecutiveDifference(t *testing.T) {
	// A stable but bimodal series has a large standard deviation and, here,
	// a large consecutive jitter too; a monotonic ramp has none.
	ramp := mkSeries(10, 20, 30, 40)
	if got := ramp.jitter(); got != 10*time.Millisecond {
		t.Errorf("ramp jitter = %v, want 10ms", got)
	}
	flat := mkSeries(50, 50, 50)
	if got := flat.jitter(); got != 0 {
		t.Errorf("flat jitter = %v, want 0", got)
	}
}

func TestTrendDetectsUpwardDrift(t *testing.T) {
	rising := mkSeries(10, 20, 30, 40, 50)
	if got := rising.trend(); got <= 0 {
		t.Errorf("trend = %v, want > 0", got)
	}
	flat := mkSeries(30, 30, 30, 30)
	if got := flat.trend(); got != 0 {
		t.Errorf("flat trend = %v, want 0", got)
	}
	if got := mkSeries(1, 2).trend(); got != 0 {
		t.Errorf("trend of 2 samples = %v, want 0 (too few)", got)
	}
}

func TestLongestRunSeparatesScatteredFromContiguous(t *testing.T) {
	scattered := []bool{true, false, true, false, true, false}
	if got := longestRun(scattered); got != 1 {
		t.Errorf("scattered = %d, want 1", got)
	}
	outage := []bool{true, false, false, false, true}
	if got := longestRun(outage); got != 3 {
		t.Errorf("outage = %d, want 3", got)
	}
	if got := longestRun([]bool{true, true}); got != 0 {
		t.Errorf("clean = %d, want 0", got)
	}
}

func TestSeverityExitCodesAreStable(t *testing.T) {
	want := map[Severity]int{SevOK: 0, SevDegraded: 1, SevImpaired: 2, SevBlocked: 3, SevError: 4}
	for sev, code := range want {
		if got := sev.ExitCode(); got != code {
			t.Errorf("%v exit code = %d, want %d", sev, got, code)
		}
	}
}
