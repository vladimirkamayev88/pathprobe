package probe

import (
	"context"
	"fmt"
	"math"
	"time"
)

// bucketWidth is the resolution of the rate time series. Wide enough that a
// single scheduling hiccup does not become a data point, narrow enough to show
// a token bucket draining.
const bucketWidth = 200 * time.Millisecond

// capThreshold is how far below its own peak a settled rate must fall before
// the drop is read as an imposed cap rather than as ordinary variation. A
// congested link does not first demonstrate the higher rate and then abandon
// it; a token bucket does exactly that.
//
// The same constant gates both the verdict and the evidence that explains it,
// so the report can never describe a burst allowance on a run it called clean.
const capThreshold = 0.6

// sample is one observation of cumulative bytes transferred.
type sample struct {
	at    time.Time
	bytes int64
}

// transfer is the measured shape of one direction.
type transfer struct {
	samples  []sample
	total    int64
	elapsed  time.Duration
	rounds   int
	agentSaw int64
}

// Throughput measures each direction and decides not just how fast the path is
// but how it is being limited.
//
// A slow path and a rate-limited path look identical if you only report a
// number, so three signals are read together:
//
//   - the rate over time, compared against its own peak. A path that runs fast
//     and then settles much lower has a cap, not a bottleneck;
//   - round-trip time under load against round-trip time idle, measured on a
//     second connection so it reflects the path rather than our own socket
//     buffer. Queueing inflates it, dropping does not. That is the difference
//     between a shaper and a policer, and it changes the remedy;
//   - how steady the settled rate is. Congestion is noisy; an enforced rate is
//     suspiciously smooth.
//
// None of this needs a baseline, which is the point: the comparison is against
// the path's own behaviour minutes earlier, so a first run on an unfamiliar
// host still says something.
func Throughput(ctx context.Context, o Options) Result {
	b := newBuilder("throughput", o.Target, o.route())

	if len(o.Token) == 0 {
		r := b.finish(CodeProbeSkipped, "no --token, so there is no agent to move bytes against")
		return b.remedy(r, "Start `pathprobe agent` on the far end and pass the same --token here.")
	}

	bulkCtx, cancel := context.WithTimeout(ctx, 2*o.window()+30*time.Second)
	defer cancel()

	bulk, err := openSession(bulkCtx, o.Dialer, o.Target, o.Token)
	if err != nil {
		return b.fail(err)
	}
	defer bulk.close()

	// Latency is sampled on its own connection. Sharing the bulk connection
	// would measure how long our own send buffer is, which is true but says
	// nothing about the path.
	latency, err := openSession(bulkCtx, o.Dialer, o.Target, o.Token)
	if err != nil {
		return b.fail(fmt.Errorf("second connection for latency sampling: %w", err))
	}
	defer latency.close()

	idle := samplePings(bulkCtx, latency, 8, 100*time.Millisecond)
	if len(idle.samples) == 0 {
		return b.fail(fmt.Errorf("agent did not answer any idle round-trip probe"))
	}
	b.metric("rtt_idle_p50_ms", ms(idle.quantile(0.5)))

	half := o.window() / 2
	down, downRTT, err := runDirection(bulkCtx, bulk, latency, half, true)
	if err != nil {
		return b.fail(fmt.Errorf("download: %w", err))
	}
	up, upRTT, err := runDirection(bulkCtx, bulk, latency, half, false)
	if err != nil {
		return b.fail(fmt.Errorf("upload: %w", err))
	}

	dStat := analyse(down)
	uStat := analyse(up)

	b.metric("down_peak_bps", dStat.peak)
	b.metric("down_sustained_bps", dStat.sustained)
	b.metric("down_bytes", float64(down.total))
	b.metric("up_peak_bps", uStat.peak)
	b.metric("up_sustained_bps", uStat.sustained)
	b.metric("up_bytes", float64(up.total))
	b.metric("up_bytes_confirmed_by_agent", float64(up.agentSaw))

	b.evidence("download %s sustained, peak %s, %s moved in %s",
		bitrate(dStat.sustained), bitrate(dStat.peak), bytesHuman(down.total), round1(down.elapsed))
	b.evidence("upload   %s sustained, peak %s, %s moved in %s (agent confirmed %s)",
		bitrate(uStat.sustained), bitrate(uStat.peak), bytesHuman(up.total), round1(up.elapsed), bytesHuman(up.agentSaw))

	loaded := mergeSeries(downRTT, upRTT)
	inflation := 1.0
	if len(loaded.samples) > 0 && idle.quantile(0.5) > 0 {
		b.metric("rtt_loaded_p50_ms", ms(loaded.quantile(0.5)))
		b.metric("rtt_loaded_p95_ms", ms(loaded.quantile(0.95)))
		inflation = float64(loaded.quantile(0.95)) / float64(idle.quantile(0.5))
		b.metric("rtt_inflation", inflation)
		b.evidence("round-trip time %.1fms idle, %.1fms p95 under load (x%.1f)",
			ms(idle.quantile(0.5)), ms(loaded.quantile(0.95)), inflation)
	}

	b.metric("down_sustained_over_peak", dStat.dropRatio)
	b.metric("up_sustained_over_peak", uStat.dropRatio)
	b.metric("down_settled_variation", dStat.variation)
	b.metric("up_settled_variation", uStat.variation)

	// The shape of the rate curve is only worth narrating when it points at a
	// cap. Describing a "burst allowance" on a path that simply varied would
	// invent a middlebox that is not there.
	for _, d := range []struct {
		name string
		st   stat
	}{{"download", dStat}, {"upload", uStat}} {
		if d.st.dropRatio >= capThreshold {
			continue
		}
		b.evidence("%s settled at %.0f%% of its own peak, variation %.2f%s",
			d.name, d.st.dropRatio*100, d.st.variation, steadyNote(d.st.variation))
		if d.st.burstBytes > 0 {
			if d.name == "download" {
				b.metric("down_burst_bytes", float64(d.st.burstBytes))
			} else {
				b.metric("up_burst_bytes", float64(d.st.burstBytes))
			}
			b.evidence("%s held full rate for the first %s before the cap engaged",
				d.name, bytesHuman(d.st.burstBytes))
		}
	}

	return b.classify(dStat, uStat, inflation)
}

// classify turns the measured shapes into a verdict.
//
// The direction to judge is the one with the strongest cap signature, not the
// one with the smaller number. On an asymmetric link the naturally slower
// direction would otherwise mask a cap on the faster one -- a policer that cut
// a 700 Mbit/s download to 400 went unreported because the 130 Mbit/s upload
// was numerically worse and perfectly healthy.
func (b *builder) classify(down, up stat, inflation float64) Result {
	const (
		// Below this the flow is established but carrying nothing useful.
		collapsedBps = 64 << 10
		// smoothCap is how steady a settled rate has to be before it looks
		// metered rather than congested.
		smoothCap = 0.25
		// Queueing shows up as latency. It corroborates shaping but cannot
		// refute policing: a policer drops the latency probe's packets too,
		// and the retransmit that follows is indistinguishable from delay at
		// this layer.
		queueThreshold = 2.0
	)

	capped, dir := down, "download"
	if up.dropRatio < down.dropRatio {
		capped, dir = up, "upload"
	}
	slowest, slowDir := down, "download"
	if up.sustained < down.sustained {
		slowest, slowDir = up, "upload"
	}

	switch {
	case slowest.sustained < collapsedBps && slowest.peak > 4*slowest.sustained:
		r := b.finishAt(CodeThroughputCollapsed, SevImpaired, fmt.Sprintf(
			"%s fell from %s to %s and stayed there", slowDir, bitrate(slowest.peak), bitrate(slowest.sustained)))
		return b.remedy(r, "A flow that establishes and then carries almost nothing is being throttled rather than blocked. Compare a second transport on the same path (a different port, or --via a tunnel) to see whether the treatment follows the traffic or the address.")

	case capped.dropRatio < capThreshold && capped.variation < smoothCap:
		b.evidence("rate variation %.2f and latency x%.1f under load: metered and queued", capped.variation, inflation)
		r := b.finish(CodeThroughputShaped, fmt.Sprintf(
			"%s capped at %s, %.0f%% of its own peak, at a steady metered rate",
			dir, bitrate(capped.sustained), capped.dropRatio*100))
		return b.remedy(r, "A rate this steady is being metered and queued rather than congested. Record it as a baseline and alert on the sustained rate; if the queue is on equipment you own, a fair-queueing discipline converts the latency back into loss where the sender can react to it.")

	case capped.dropRatio < capThreshold:
		note := "latency stayed flat, as dropping rather than queueing implies"
		if inflation >= queueThreshold {
			note = fmt.Sprintf("latency rose x%.1f, consistent with retransmission rather than queueing", inflation)
		}
		b.evidence("rate variation %.2f and %s", capped.variation, note)
		r := b.finish(CodeThroughputPoliced, fmt.Sprintf(
			"%s capped at %s, %.0f%% of its own peak, rate sawtoothing",
			dir, bitrate(capped.sustained), capped.dropRatio*100))
		return b.remedy(r, "An unsteady rate under a cap means the excess is being dropped, not queued. The application sees retransmissions rather than delay, so watch retransmit counters rather than latency graphs, and expect small flows to look perfectly healthy.")

	case down.sustained > 0 && up.sustained > 0 && ratio(down.sustained, up.sustained) > 4:
		return b.finish(CodeThroughputAsymmetric, fmt.Sprintf(
			"download %s against upload %s", bitrate(down.sustained), bitrate(up.sustained)))

	default:
		return b.finish(CodeThroughputOK, fmt.Sprintf(
			"download %s, upload %s, no rate-limiting signature",
			bitrate(down.sustained), bitrate(up.sustained)))
	}
}

// runDirection moves bytes for the given window in rounds, sampling latency on
// a second connection throughout.
//
// Rounds rather than one long transfer: each round completes, so the control
// protocol never has to be abandoned mid-command, and the agent's own byte
// count for uploads stays available. Round size tracks the observed rate so a
// fast path is not measured in one gulp and a slow one is not measured for an
// hour.
func runDirection(ctx context.Context, bulk, latency *session, window time.Duration, download bool) (transfer, series, error) {
	var (
		t        transfer
		rtt      series
		deadline = time.Now().Add(window)
		start    = time.Now()
	)

	pingDone := make(chan struct{})
	go func() {
		defer close(pingDone)
		for time.Now().Before(deadline) {
			d, err := latency.ping()
			if err != nil {
				return
			}
			rtt.add(d)
			if sleepCtx(ctx, 1, bucketWidth) != nil {
				return
			}
		}
	}()

	payload := make([]byte, 64<<10)
	roundBytes := int64(2 << 20)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		bulk.deadline(window + 30*time.Second)
		roundStart := time.Now()
		base := t.total
		var err error

		// Progress is recorded against the running total, and the total is
		// then taken from the last sample. A round that dies halfway is then
		// still accounted for exactly, with no double counting either way.
		record := func(n int64, at time.Time) {
			t.samples = append(t.samples, sample{at: at, bytes: base + n})
		}
		if download {
			_, err = bulk.download(roundBytes, 64<<10, false, record)
		} else {
			var recv int64
			recv, _, err = bulk.upload(roundBytes, payload, record)
			t.agentSaw += recv
		}
		if n := len(t.samples); n > 0 {
			t.total = t.samples[n-1].bytes
		}
		t.rounds++
		if err != nil {
			if t.total == 0 {
				return t, rtt, err
			}
			break
		}

		if elapsed := time.Since(roundStart); elapsed > 0 {
			rate := float64(t.total-base) / elapsed.Seconds()
			roundBytes = clampInt64(int64(rate*2), 1<<20, 64<<20)
		}
	}
	t.elapsed = time.Since(start)
	<-pingDone
	return t, rtt, nil
}

// stat is the derived shape of one direction.
type stat struct {
	peak       float64 // best one-second rate observed, bits/s
	sustained  float64 // rate over the final third of the window, bits/s
	dropRatio  float64 // sustained / peak
	variation  float64 // coefficient of variation of the settled buckets
	burstBytes int64   // bytes moved at full rate before the cap engaged
}

// analyse converts a cumulative byte series into rate statistics.
func analyse(t transfer) stat {
	var s stat
	rates, cum := bucketRates(t.samples)
	if len(rates) == 0 {
		if t.elapsed > 0 {
			s.sustained = float64(t.total) * 8 / t.elapsed.Seconds()
			s.peak = s.sustained
			s.dropRatio = 1
		}
		return s
	}

	// Peak is a one-second rolling mean rather than a single bucket, so one
	// lucky 200ms window cannot define the ceiling everything is judged
	// against.
	window := int(time.Second / bucketWidth)
	if window < 1 {
		window = 1
	}
	for i := 0; i+window <= len(rates); i++ {
		var sum float64
		for _, r := range rates[i : i+window] {
			sum += r
		}
		if mean := sum / float64(window); mean > s.peak {
			s.peak = mean
		}
	}
	if s.peak == 0 {
		for _, r := range rates {
			if r > s.peak {
				s.peak = r
			}
		}
	}

	settled := rates[len(rates)*2/3:]
	if len(settled) == 0 {
		settled = rates[len(rates)-1:]
	}
	var sum float64
	for _, r := range settled {
		sum += r
	}
	s.sustained = sum / float64(len(settled))

	if s.peak > 0 {
		s.dropRatio = s.sustained / s.peak
	} else {
		s.dropRatio = 1
	}
	s.variation = coefficientOfVariation(settled)

	// The burst allowance is the traffic that crossed before the rate first
	// fell below the settled level's neighbourhood and stayed there.
	if s.dropRatio < capThreshold {
		threshold := (s.peak + s.sustained) / 2
		for i, r := range rates {
			if r < threshold {
				s.burstBytes = cum[i]
				break
			}
		}
	}
	return s
}

// bucketRates converts cumulative samples into per-bucket bit rates, returning
// the rates and the cumulative bytes at the start of each bucket.
func bucketRates(samples []sample) ([]float64, []int64) {
	if len(samples) < 2 {
		return nil, nil
	}
	start := samples[0].at
	end := samples[len(samples)-1].at
	n := int(end.Sub(start) / bucketWidth)
	if n < 1 {
		return nil, nil
	}
	rates := make([]float64, 0, n)
	cum := make([]int64, 0, n)
	idx := 0
	prevBytes := samples[0].bytes
	for i := 0; i < n; i++ {
		edge := start.Add(time.Duration(i+1) * bucketWidth)
		for idx < len(samples) && samples[idx].at.Before(edge) {
			idx++
		}
		at := samples[len(samples)-1].bytes
		if idx < len(samples) {
			at = samples[idx].bytes
		}
		rates = append(rates, float64(at-prevBytes)*8/bucketWidth.Seconds())
		cum = append(cum, prevBytes)
		prevBytes = at
	}
	return rates, cum
}

func coefficientOfVariation(v []float64) float64 {
	if len(v) < 2 {
		return 0
	}
	var mean float64
	for _, x := range v {
		mean += x
	}
	mean /= float64(len(v))
	if mean == 0 {
		return 0
	}
	var variance float64
	for _, x := range v {
		variance += (x - mean) * (x - mean)
	}
	return math.Sqrt(variance/float64(len(v))) / mean
}

func samplePings(ctx context.Context, s *session, n int, gap time.Duration) series {
	var out series
	for i := 0; i < n; i++ {
		if sleepCtx(ctx, i, gap) != nil {
			break
		}
		d, err := s.ping()
		if err != nil {
			out.addFail()
			continue
		}
		out.add(d)
	}
	return out
}

func mergeSeries(a, b series) series {
	out := series{fails: a.fails + b.fails}
	out.samples = append(append([]time.Duration{}, a.samples...), b.samples...)
	return out
}

func ratio(a, b float64) float64 {
	if a < b {
		a, b = b, a
	}
	if b == 0 {
		return math.Inf(1)
	}
	return a / b
}

func clampInt64(v, lo, hi int64) int64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func steadyNote(cv float64) string {
	if cv < 0.15 {
		return " (steady enough to look enforced rather than congested)"
	}
	return ""
}

func bitrate(bps float64) string {
	switch {
	case bps >= 1e9:
		return fmt.Sprintf("%.2f Gbit/s", bps/1e9)
	case bps >= 1e6:
		return fmt.Sprintf("%.1f Mbit/s", bps/1e6)
	case bps >= 1e3:
		return fmt.Sprintf("%.0f kbit/s", bps/1e3)
	default:
		return fmt.Sprintf("%.0f bit/s", bps)
	}
}

func bytesHuman(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.2f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0f KiB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

func round1(d time.Duration) string { return fmt.Sprintf("%.1fs", d.Seconds()) }
