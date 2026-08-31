package probe

import (
	"context"
	"fmt"
	"time"
)

// Thresholds for the stability verdict. They are named and gathered here
// because a monitoring tool whose thresholds are scattered magic numbers is a
// tool nobody can tune with confidence.
const (
	// tailRatio is p95 over p50. A path with a healthy median and a long tail
	// is a path with a queue that is filling intermittently.
	tailRatio = 3.0
	// jitterRatio is mean consecutive variation over p50.
	jitterRatio = 0.5
	// driftFraction is how much of the median a linear upward trend must add
	// across the window before it is called drift rather than noise.
	driftFraction = 0.5
	// outageRun is how many consecutive failures stop being scattered loss and
	// start being an interruption.
	outageRun = 3
	// noiseFloorMs is the absolute movement below which latency variation is
	// not worth reporting whatever the ratios say.
	//
	// Without it the ratio tests turn every fast path into an alert: on a
	// metro link with a 0.3ms median, a 0.2ms wobble is a 60% drift and means
	// nothing. Requiring both a relative and an absolute change is what keeps
	// this check usable on short paths and sensitive on long ones.
	noiseFloorMs = 2.0
)

// Stability watches one path for a window and reports how it behaved, not just
// whether it worked at the end.
//
// This is the check that earns the tool its place in monitoring rather than in
// a troubleshooting session. A path that is about to fail usually announces
// itself: the median holds while the tail stretches, or latency climbs slowly
// across the window, or a handful of probes vanish in a row and come back.
// Each of those is reported separately, because they lead to different places.
func Stability(ctx context.Context, o Options) Result {
	b := newBuilder("stability", o.Target, o.route())

	window := o.window()
	interval := o.pacing()
	if interval < 200*time.Millisecond {
		interval = 200 * time.Millisecond
	}
	deadline := time.Now().Add(window)

	var (
		s        series
		outcomes []bool
		probeRTT func() (time.Duration, error)
		mode     string
	)

	if len(o.Token) > 0 {
		sess, err := openSession(ctx, o.Dialer, o.Target, o.Token)
		if err != nil {
			return b.fail(err)
		}
		defer sess.close()
		probeRTT = sess.ping
		mode = "agent round trip on one established connection"
	} else {
		// Without an agent the closest equivalent is a fresh handshake each
		// time. It measures more than the path -- accept backlog included --
		// so the mode is named in the output rather than glossed over.
		probeRTT = func() (time.Duration, error) {
			attemptCtx, cancel := context.WithTimeout(ctx, o.timeout())
			defer cancel()
			start := time.Now()
			conn, err := o.Dialer.DialContext(attemptCtx, "tcp", o.Target)
			if err != nil {
				return 0, err
			}
			conn.Close()
			return time.Since(start), nil
		}
		mode = "fresh TCP connect each sample (no --token, so no agent)"
	}
	b.evidence("sampling by %s every %s for %s", mode, interval, window)

	for i := 0; time.Now().Before(deadline); i++ {
		if err := sleepCtx(ctx, i, interval); err != nil {
			break
		}
		d, err := probeRTT()
		if err != nil {
			s.addFail()
			outcomes = append(outcomes, false)
			continue
		}
		s.add(d)
		outcomes = append(outcomes, true)
	}

	if s.attempts() < 3 {
		return b.fail(fmt.Errorf("only %d samples completed; window too short or run cancelled", s.attempts()))
	}

	loss := 1 - s.successRatio()
	run := longestRun(outcomes)
	b.metric("samples", float64(s.attempts()))
	b.metric("loss_ratio", loss)
	b.metric("longest_failure_run", float64(run))

	if len(s.samples) == 0 {
		r := b.finishAt(CodeStabilityOutage, SevBlocked,
			fmt.Sprintf("every one of %d samples failed", s.attempts()))
		return b.remedy(r, "Nothing responded for the whole window. Read the tcp and tls checks in this run before treating it as an intermittent fault.")
	}

	p50, p95 := s.quantile(0.5), s.quantile(0.95)
	jit := s.jitter()
	driftPerSample := s.trend()
	driftTotal := driftPerSample * float64(len(s.samples))

	b.metric("rtt_p50_ms", ms(p50))
	b.metric("rtt_p95_ms", ms(p95))
	b.metric("rtt_max_ms", ms(s.max()))
	b.metric("jitter_ms", ms(jit))
	b.metric("drift_ms_over_window", driftTotal*1000)

	b.evidence("rtt p50 %.1fms p95 %.1fms max %.1fms, jitter %.1fms over %d samples",
		ms(p50), ms(p95), ms(s.max()), ms(jit), len(s.samples))
	if loss > 0 {
		b.evidence("%.1f%% of samples failed, longest run of consecutive failures %d", loss*100, run)
	}
	if driftTotal != 0 {
		b.evidence("linear trend across the window: %+.1fms", driftTotal*1000)
	}

	tail := ratioOf(p95, p50)
	jitRel := ratioOf(jit, p50)
	spread := ms(p95) - ms(p50)
	drifted := p50 > 0 && driftTotal*1000 > driftFraction*ms(p50) && driftTotal*1000 > noiseFloorMs
	tailStretched := tail > tailRatio && spread > noiseFloorMs
	jittery := jitRel > jitterRatio && ms(jit) > noiseFloorMs

	switch {
	case run >= outageRun:
		r := b.finish(CodeStabilityOutage, fmt.Sprintf(
			"%d consecutive samples failed inside the window", run))
		return b.remedy(r, "The path went away and came back. Correlate the timestamp with routing changes or a peer flap; a rate limiter would have degraded rather than disappeared.")

	case loss > 0:
		sev := SevDegraded
		if loss > 0.2 {
			sev = SevImpaired
		}
		return b.finishAt(CodeStabilityLoss, sev, fmt.Sprintf(
			"%.1f%% of %d samples failed, scattered rather than consecutive", loss*100, s.attempts()))

	case tailStretched, jittery, drifted:
		reason := fmt.Sprintf("p95 is %.1fx the median (%+.1fms above it)", tail, spread)
		if drifted {
			reason = fmt.Sprintf("latency climbed %+.1fms across the window", driftTotal*1000)
		} else if jittery {
			reason = fmt.Sprintf("jitter is %.1fms, %.0f%% of the median", ms(jit), jitRel*100)
		}
		r := b.finish(CodeStabilityJitter, fmt.Sprintf("no loss, but %s", reason))
		return b.remedy(r, "Latency moving while loss stays at zero is a queue filling. It is the earliest warning this tool produces: record a baseline now so the next run can quantify the change.")

	default:
		return b.finish(CodeStabilityOK, fmt.Sprintf(
			"%d samples, no loss, p50 %.1fms p95 %.1fms", s.attempts(), ms(p50), ms(p95)))
	}
}

func ratioOf(a, b time.Duration) float64 {
	if b <= 0 {
		return 0
	}
	return float64(a) / float64(b)
}
