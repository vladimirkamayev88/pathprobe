package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"
)

// TCP samples connect behaviour to the target.
//
// The check exists mostly to qualify the ones after it. A TLS reset means
// something very different depending on whether plain TCP to the same port is
// healthy, so every later verdict is read against this one.
func TCP(ctx context.Context, o Options) Result {
	b := newBuilder("tcp", o.Target, o.route())

	var (
		s        series
		outcomes []bool
		counts   = map[string]int{}
		lastErr  error
	)
	for i := 0; i < o.samples(); i++ {
		if err := sleepCtx(ctx, i, o.pacing()); err != nil {
			break
		}
		attemptCtx, cancel := context.WithTimeout(ctx, o.timeout())
		start := time.Now()
		conn, err := o.Dialer.DialContext(attemptCtx, "tcp", o.Target)
		rtt := time.Since(start)
		cancel()

		if err == nil {
			conn.Close()
			s.add(rtt)
			outcomes = append(outcomes, true)
			continue
		}
		s.addFail()
		outcomes = append(outcomes, false)
		lastErr = err
		counts[classifyDial(err)]++
	}

	if s.attempts() == 0 {
		return b.fail(errors.New("no connect attempts completed before the run was cancelled"))
	}

	b.metric("attempts", float64(s.attempts()))
	b.metric("success_ratio", s.successRatio())
	if len(s.samples) > 0 {
		b.metric("rtt_p50_ms", ms(s.quantile(0.5)))
		b.metric("rtt_p95_ms", ms(s.quantile(0.95)))
		b.metric("rtt_min_ms", ms(s.min()))
		b.metric("rtt_max_ms", ms(s.max()))
		b.evidence("connect rtt p50 %.1fms p95 %.1fms over %d successes",
			ms(s.quantile(0.5)), ms(s.quantile(0.95)), len(s.samples))
	}
	if !o.Dialer.Direct() {
		b.evidence("times include the %s handshake, not just the path", o.route())
	}

	switch {
	case s.successRatio() == 1:
		return b.finish(CodeTCPOK, fmt.Sprintf("%d/%d connects, p50 %.1fms",
			len(s.samples), s.attempts(), ms(s.quantile(0.5))))

	case len(s.samples) == 0:
		kind, n := dominant(counts)
		b.evidence("%d/%d attempts failed as %s; last error: %v", n, s.attempts(), kind, lastErr)
		code := CodeTCPTimeout
		switch kind {
		case "refused":
			code = CodeTCPRefused
		case "unreachable":
			code = CodeTCPUnreachable
		}
		r := b.finish(code, fmt.Sprintf("0/%d connects (%s)", s.attempts(), kind))
		if code == CodeTCPRefused {
			return b.remedy(r, "A RST means the address is live and the port is not. Check the listener and any local REJECT rule before suspecting the path.")
		}
		return r

	default:
		kind, n := dominant(counts)
		b.evidence("%d/%d attempts failed, mostly as %s", n, s.attempts(), kind)
		sev := SevDegraded
		if s.successRatio() < 0.5 {
			sev = SevImpaired
		}
		return b.finishAt(CodeTCPFlaky, sev, fmt.Sprintf("%d/%d connects, %.0f%% success",
			len(s.samples), s.attempts(), s.successRatio()*100))
	}
}

// classifyDial reduces a dial error to one of the four outcomes worth telling
// apart. The distinction between refused and timed out is the whole point: one
// is a host declining a port, the other is packets disappearing.
func classifyDial(err error) string {
	var nerr net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "reset"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH),
		errors.Is(err, syscall.EHOSTDOWN), errors.Is(err, syscall.ENETDOWN):
		return "unreachable"
	case errors.As(err, &nerr) && nerr.Timeout():
		return "timeout"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	default:
		return "timeout"
	}
}

func dominant(counts map[string]int) (string, int) {
	best, bestN := "timeout", 0
	for k, n := range counts {
		if n > bestN {
			best, bestN = k, n
		}
	}
	return best, bestN
}

// sleepCtx paces samples, skipping the wait before the first one.
func sleepCtx(ctx context.Context, i int, d time.Duration) error {
	if i == 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
