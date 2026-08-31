package probe

import (
	"math"
	"sort"
	"time"
)

// series is an ordered set of timing samples plus the failures observed
// alongside them. Checks share it so that "p95" means the same thing
// everywhere in the output.
type series struct {
	samples []time.Duration
	fails   int
}

func (s *series) add(d time.Duration) { s.samples = append(s.samples, d) }
func (s *series) addFail()            { s.fails++ }
func (s *series) attempts() int       { return len(s.samples) + s.fails }

func (s *series) successRatio() float64 {
	if s.attempts() == 0 {
		return 0
	}
	return float64(len(s.samples)) / float64(s.attempts())
}

// quantile returns the q-th quantile using nearest-rank on a sorted copy.
//
// Nearest-rank rather than interpolation: with the small sample counts a probe
// run produces, an interpolated p95 reports a latency that was never actually
// observed, which is hard to defend when someone checks the raw samples.
func (s *series) quantile(q float64) time.Duration {
	if len(s.samples) == 0 {
		return 0
	}
	sorted := append([]time.Duration(nil), s.samples...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	rank := int(math.Ceil(q*float64(len(sorted)))) - 1
	if rank < 0 {
		rank = 0
	}
	if rank >= len(sorted) {
		rank = len(sorted) - 1
	}
	return sorted[rank]
}

func (s *series) min() time.Duration {
	if len(s.samples) == 0 {
		return 0
	}
	m := s.samples[0]
	for _, v := range s.samples[1:] {
		if v < m {
			m = v
		}
	}
	return m
}

func (s *series) max() time.Duration {
	var m time.Duration
	for _, v := range s.samples {
		if v > m {
			m = v
		}
	}
	return m
}

func (s *series) mean() time.Duration {
	if len(s.samples) == 0 {
		return 0
	}
	var total time.Duration
	for _, v := range s.samples {
		total += v
	}
	return total / time.Duration(len(s.samples))
}

// jitter is the mean absolute difference between consecutive samples, the
// RFC 3550 sense rather than a standard deviation. Consecutive-difference
// jitter reacts to a path that has started oscillating; a standard deviation
// around the mean does not distinguish that from a stable bimodal path.
func (s *series) jitter() time.Duration {
	if len(s.samples) < 2 {
		return 0
	}
	var total time.Duration
	for i := 1; i < len(s.samples); i++ {
		d := s.samples[i] - s.samples[i-1]
		if d < 0 {
			d = -d
		}
		total += d
	}
	return total / time.Duration(len(s.samples)-1)
}

// trend fits a least-squares slope over the sample index, in seconds of
// latency per sample. A positive slope on an otherwise healthy path is the
// earliest signal this tool can offer: the queue is filling but has not yet
// started dropping.
func (s *series) trend() float64 {
	n := float64(len(s.samples))
	if n < 3 {
		return 0
	}
	var sumX, sumY, sumXY, sumXX float64
	for i, v := range s.samples {
		x, y := float64(i), v.Seconds()
		sumX += x
		sumY += y
		sumXY += x * y
		sumXX += x * x
	}
	denom := n*sumXX - sumX*sumX
	if denom == 0 {
		return 0
	}
	return (n*sumXY - sumX*sumY) / denom
}

// longestRun returns the longest streak of consecutive failures recorded in
// order, which separates scattered loss from a path that briefly disappeared.
func longestRun(outcomes []bool) int {
	best, cur := 0, 0
	for _, ok := range outcomes {
		if ok {
			cur = 0
			continue
		}
		cur++
		if cur > best {
			best = cur
		}
	}
	return best
}

func ms(d time.Duration) float64 { return float64(d.Nanoseconds()) / 1e6 }
