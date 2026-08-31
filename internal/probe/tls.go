package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
)

// tlsOutcome is one handshake attempt.
type tlsOutcome struct {
	name string
	code Code
	rtt  time.Duration
	// observed is the server name the agent's reflector says it parsed, when
	// the target is a pathprobe agent. It is the only direct proof that this
	// exact ClientHello crossed the whole path.
	observed string
	detail   string
}

func (o tlsOutcome) reached() bool {
	return o.code.ID == CodeTLSOK.ID || o.code.ID == CodeTLSServerAlert.ID
}

// TLS sends handshakes that differ only in the server name they carry and
// reports whether the path treats them differently.
//
// Two details make the result trustworthy, and both were chosen because their
// absence produces confident wrong answers:
//
// Order. The control name is tested first and again last. Paths that react to
// a handshake often hold the decision for a while afterwards, so a control name
// tested only after a blocked one can fail for reasons that have nothing to do
// with the name. Testing it at both ends turns that into its own finding
// instead of contaminating the others.
//
// Retries. A name is only called blocked after a second attempt fails. One lost
// packet is not censorship, and a tool that says it is will be ignored.
func TLSCheck(ctx context.Context, o Options) Result {
	addr := o.Target
	if o.TLSPort > 0 {
		host, _, err := net.SplitHostPort(o.Target)
		if err != nil {
			return newBuilder("tls", o.Target, o.route()).fail(err)
		}
		addr = net.JoinHostPort(host, fmt.Sprint(o.TLSPort))
	}
	b := newBuilder("tls", addr, o.route())

	names := append([]string(nil), o.SNI...)
	control := o.ControlSNI
	if control != "" {
		names = append([]string{control}, names...)
	}
	if len(names) == 0 {
		names = []string{""}
	}

	var (
		outcomes     []tlsOutcome
		controlFirst *tlsOutcome
		rtts         series
	)
	for i, name := range names {
		if err := sleepCtx(ctx, i, o.pacing()); err != nil {
			break
		}
		out := tlsAttemptWithRetry(ctx, o, addr, name)
		outcomes = append(outcomes, out)
		if out.rtt > 0 {
			rtts.add(out.rtt)
		}
		if i == 0 && control != "" {
			c := out
			controlFirst = &c
		}
	}
	if len(outcomes) == 0 {
		return b.fail(errors.New("no handshake attempts completed before the run was cancelled"))
	}

	// Re-test the control name to see whether the earlier attempts left the
	// path in a different state than they found it.
	var controlLast *tlsOutcome
	if controlFirst != nil && len(outcomes) > 1 {
		if err := sleepCtx(ctx, 1, o.pacing()); err == nil {
			c := tlsAttemptWithRetry(ctx, o, addr, control)
			controlLast = &c
		}
	}

	var reached, failed []string
	for _, out := range outcomes {
		label := out.name
		if label == "" {
			label = "(no SNI)"
		}
		if out.reached() {
			reached = append(reached, label)
		} else {
			failed = append(failed, label)
		}
		line := fmt.Sprintf("%-24s %-28s %.1fms", label, out.code.Title, ms(out.rtt))
		if out.observed != "" {
			line += fmt.Sprintf("  server saw sni=%q", out.observed)
		}
		if out.detail != "" {
			line += "  " + out.detail
		}
		b.evidence("%s", line)
	}

	b.metric("names_tested", float64(len(outcomes)))
	b.metric("names_reached", float64(len(reached)))
	if len(rtts.samples) > 0 {
		b.metric("handshake_p50_ms", ms(rtts.quantile(0.5)))
	}

	if controlFirst != nil && controlLast != nil && controlFirst.reached() && !controlLast.reached() {
		b.evidence("control name %q completed at the start of the run and %s at the end",
			control, strings.ToLower(controlLast.code.Title))
		r := b.finish(CodeTLSStateful, fmt.Sprintf("control name %q stopped working mid-run", control))
		return b.remedy(r, "Re-run with --pacing raised well above the suspected hold-down, or with a fresh source port, before reading any per-name result from this run.")
	}

	switch {
	case len(failed) == 0:
		summary := fmt.Sprintf("%d/%d names completed", len(reached), len(outcomes))
		if anyAlert(outcomes) {
			return b.finish(CodeTLSServerAlert, summary+" (some ended in a server alert, which still proves the path is clean)")
		}
		return b.finish(CodeTLSOK, summary)

	case len(reached) == 0:
		code := dominantTLSFailure(outcomes)
		r := b.finish(code, fmt.Sprintf("0/%d names completed", len(outcomes)))
		return b.remedy(r, "Compare with the tcp check on the same port: TCP healthy plus every handshake failing narrows this to something reading the ClientHello rather than filtering the address.")

	default:
		r := b.finishAt(CodeTLSSelective, SevImpaired,
			fmt.Sprintf("%d/%d names completed; failing: %s",
				len(reached), len(outcomes), strings.Join(failed, ", ")))
		return b.remedy(r, "Identical packets to the same address succeeding or failing on the name inside them places the decision at a device that parses the handshake. Confirm by re-running with the failing and working names swapped in order.")
	}
}

func anyAlert(outcomes []tlsOutcome) bool {
	for _, o := range outcomes {
		if o.code.ID == CodeTLSServerAlert.ID {
			return true
		}
	}
	return false
}

func dominantTLSFailure(outcomes []tlsOutcome) Code {
	counts := map[string]int{}
	byID := map[string]Code{}
	for _, o := range outcomes {
		counts[o.code.ID]++
		byID[o.code.ID] = o.code
	}
	best, bestN := CodeTLSTimeout, 0
	for id, n := range counts {
		if n > bestN {
			best, bestN = byID[id], n
		}
	}
	return best
}

// tlsAttemptWithRetry retries a failure once so that a single lost packet does
// not get reported as a blocked name.
func tlsAttemptWithRetry(ctx context.Context, o Options, addr, name string) tlsOutcome {
	out := tlsAttempt(ctx, o, addr, name)
	if out.reached() {
		return out
	}
	if err := sleepCtx(ctx, 1, o.pacing()); err != nil {
		return out
	}
	second := tlsAttempt(ctx, o, addr, name)
	if second.reached() {
		second.detail = "(failed once, succeeded on retry)"
		return second
	}
	second.detail = "(failed twice)"
	return second
}

func tlsAttempt(ctx context.Context, o Options, addr, name string) tlsOutcome {
	out := tlsOutcome{name: name}
	attemptCtx, cancel := context.WithTimeout(ctx, o.timeout())
	defer cancel()

	conn, err := o.Dialer.DialContext(attemptCtx, "tcp", addr)
	if err != nil {
		// A failure before the ClientHello is a TCP finding, not a TLS one.
		switch classifyDial(err) {
		case "refused":
			out.code = CodeTCPRefused
		case "unreachable":
			out.code = CodeTCPUnreachable
		default:
			out.code = CodeTCPTimeout
		}
		out.detail = err.Error()
		return out
	}
	defer conn.Close()

	// Certificate validation is off by design: the question is whether the
	// handshake crosses the path, not whether the peer is who it claims. The
	// tool therefore never presents an identity conclusion from this socket.
	cfg := &tls.Config{
		ServerName:         name,
		InsecureSkipVerify: true, //nolint:gosec // reachability probe, see comment above
		MinVersion:         tls.VersionTLS12,
	}
	if name == "" {
		// Go refuses an empty ServerName with InsecureSkipVerify unset; with it
		// set, an empty name simply omits the SNI extension, which is what we
		// want as the "no name at all" reference.
		cfg.ServerName = ""
	}

	tc := tls.Client(conn, cfg)
	start := time.Now()
	err = tc.HandshakeContext(attemptCtx)
	out.rtt = time.Since(start)

	if err != nil {
		out.code = classifyHandshake(err)
		out.detail = trimErr(err)
		return out
	}

	out.code = CodeTLSOK
	// If the far end is our agent's reflector it names the SNI it parsed,
	// which upgrades "something answered" to "this ClientHello arrived intact".
	if o.TLSPort > 0 {
		_ = tc.SetReadDeadline(time.Now().Add(3 * time.Second))
		if line, err := bufio.NewReader(tc).ReadString('\n'); err == nil {
			if sni, ok := parseReflector(line); ok {
				out.observed = sni
			}
		}
	}
	return out
}

// classifyHandshake decides what a failed handshake says about the path.
//
// The order matters. A TLS alert means the server processed the ClientHello and
// answered, so the path is clean whatever the alert says -- treating that as a
// block was the single biggest source of false positives in the tool this one
// replaces. Only a transport-level failure after the ClientHello points at the
// path.
func classifyHandshake(err error) Code {
	var alert tls.AlertError
	if errors.As(err, &alert) {
		return CodeTLSServerAlert
	}
	var rhe tls.RecordHeaderError
	if errors.As(err, &rhe) {
		// The peer sent bytes that are not TLS. That is an answer, so the path
		// carried the handshake; the endpoint is simply not speaking TLS.
		return CodeTLSServerAlert
	}
	var cve *tls.CertificateVerificationError
	if errors.As(err, &cve) {
		return CodeTLSServerAlert
	}
	switch {
	case errors.Is(err, syscall.ECONNRESET):
		return CodeTLSReset
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		// A bare FIN immediately after the ClientHello: torn down rather than
		// answered, same class of finding as a reset.
		return CodeTLSReset
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return CodeTLSTimeout
	}
	var nerr net.Error
	if errors.As(err, &nerr) && nerr.Timeout() {
		return CodeTLSTimeout
	}
	// Anything left is unexplained; timing out is the conservative reading and
	// the raw error is kept in the evidence so it can be argued with.
	return CodeTLSTimeout
}

func parseReflector(line string) (string, bool) {
	if !strings.HasPrefix(line, "PPROBE/1 TLS ") {
		return "", false
	}
	for _, f := range strings.Fields(line) {
		if v, ok := strings.CutPrefix(f, "sni="); ok {
			return strings.Trim(v, `"`), true
		}
	}
	return "", false
}

func trimErr(err error) string {
	s := err.Error()
	if len(s) > 120 {
		s = s[:117] + "..."
	}
	return s
}
