package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/vladimirkamayev88/pathprobe/internal/dial"
	"github.com/vladimirkamayev88/pathprobe/internal/proto"
)

// ipv4Overhead is what a UDP payload costs on the wire: 20 bytes of IPv4
// header plus 8 of UDP. Sizes are measured as payload and reported as MTU, so
// the two are converted in exactly one place.
const ipv4Overhead = 28

// MTU finds the largest packet the path will carry in each direction and, more
// importantly, decides why it is limited.
//
// A path that carries less than the link MTU is unremarkable when ICMP says so:
// the kernel learns, the stack adapts, nothing breaks. The failure worth
// catching is the other one -- large packets discarded with no ICMP at all, so
// the kernel keeps believing the link MTU and keeps sending packets into a
// hole. Small requests work, the handshake works, and anything that fills a
// segment hangs until something times out.
//
// The two cases are told apart directly rather than inferred. The kernel's own
// notion of the path MTU is read before and after an oversized packet is forced
// onto the wire: if it drops, the ICMP arrived and discovery is working; if it
// does not move while the packets are demonstrably vanishing, the ICMP is being
// filtered and the path is a blackhole.
func MTU(ctx context.Context, o Options) Result {
	b := newBuilder("mtu", o.Target, o.route())

	if !o.Dialer.Direct() {
		r := b.finish(CodeProbeSkipped, "packet sizes are not observable through a SOCKS5 route")
		return b.remedy(r, "Run the mtu check without --via; measure the tunnel itself by pointing the probe at the tunnel endpoint.")
	}
	if len(o.Token) == 0 {
		r := b.finish(CodeProbeSkipped, "no --token, so no agent to size packets against")
		return b.remedy(r, "Start `pathprobe agent` on the far end and pass the same --token here.")
	}

	host, _, err := net.SplitHostPort(o.Target)
	if err != nil {
		return b.fail(fmt.Errorf("target %q: %w", o.Target, err))
	}

	p, err := newUDPProber(ctx, o, o.Target)
	if err != nil {
		return b.fail(err)
	}
	defer p.close()

	// A link MTU larger than the protocol ceiling is not an unreadable one.
	// Loopback reports 65536 and jumbo-frame paths report 9000; both are real
	// numbers that belong in the report, and only the sweep needs capping.
	linkMTU := p.linkMTU
	if linkMTU <= 0 {
		linkMTU = 1500
		b.evidence("local link MTU toward %s could not be read; assuming %d", host, linkMTU)
	} else {
		b.evidence("local link MTU %d on the interface toward %s", linkMTU, host)
	}
	ceiling := linkMTU - ipv4Overhead
	cappedByProtocol := false
	if ceiling > proto.MaxDatagram {
		ceiling = proto.MaxDatagram
		cappedByProtocol = true
	}
	b.metric("link_mtu_bytes", float64(linkMTU))

	// Upstream: ask for the smallest possible reply so only the request size
	// is under test.
	up, err := p.largestAccepted(ctx, ceiling, proto.UDPHeaderSize)
	if err != nil {
		return b.fail(fmt.Errorf("upstream sweep: %w", err))
	}
	if up == 0 {
		r := b.finish(CodeProbeError, "no datagram of any size reached the agent")
		r.Error = "the agent answered no probe; check that UDP reaches it and that --token matches"
		r.sev = SevError
		r.Severity = SevError.String()
		return r
	}
	upMTU := up + ipv4Overhead
	b.metric("path_mtu_up_bytes", float64(upMTU))

	// Downstream: replies are clamped to the request size, so the largest
	// testable reply is the largest request that gets through.
	down, err := p.largestReturned(ctx, up)
	if err != nil {
		return b.fail(fmt.Errorf("downstream sweep: %w", err))
	}
	downMTU := down + ipv4Overhead
	b.metric("path_mtu_down_bytes", float64(downMTU))
	b.evidence("largest datagram accepted: %d bytes up, %d bytes down (MTU %d / %d)",
		up, down, upMTU, downMTU)

	effective := upMTU
	if downMTU < effective {
		effective = downMTU
	}
	b.metric("path_mtu_bytes", float64(effective))

	// A sweep that never found a limit has nothing to explain. Running the
	// ICMP test here would ask why packets are being dropped when none were,
	// and the honest answer -- no ICMP arrived -- would read as a blackhole.
	if up >= ceiling && down >= ceiling {
		summary := fmt.Sprintf("path carries the full link MTU of %d in both directions", linkMTU)
		if cappedByProtocol {
			summary = fmt.Sprintf("path carries every size tested, up to %d bytes", effective)
			b.evidence("sweep was capped at the protocol ceiling of %d bytes, below the link MTU of %d",
				proto.MaxDatagram+ipv4Overhead, linkMTU)
		}
		return b.finish(CodeMTUOK, summary)
	}

	icmp, icmpDetail := p.icmpFeedback(ctx, ceiling)
	b.evidence("%s", icmpDetail)

	if probing, err := tcpMTUProbing(); err == nil {
		b.metric("tcp_mtu_probing", float64(probing))
		b.evidence("net.ipv4.tcp_mtu_probing = %d%s", probing, probingNote(probing))
	}

	switch {
	case upMTU != downMTU:
		r := b.finishAt(CodeMTUAsymmetric, SevImpaired,
			fmt.Sprintf("path MTU %d up / %d down", upMTU, downMTU))
		return b.remedy(r, fmt.Sprintf(
			"Size everything to the smaller direction: clamp MSS to %d (`iptables -t mangle -A FORWARD -p tcp --syn -j TCPMSS --set-mss %d`) or set the tunnel MTU to %d.",
			effective-40, effective-40, effective))

	case icmp == icmpWorking:
		return b.finish(CodeMTUClamped, fmt.Sprintf(
			"path MTU %d, below the link MTU of %d, and discovery is working", effective, linkMTU))

	case icmp == icmpMissing:
		r := b.finish(CodeMTUBlackhole, fmt.Sprintf(
			"packets above %d bytes vanish and no ICMP comes back; the kernel still believes %d",
			effective, linkMTU))
		return b.remedy(r, fmt.Sprintf(
			"Two independent fixes, both worth applying: clamp MSS so nothing oversized is generated "+
				"(`iptables -t mangle -A FORWARD -p tcp --syn -j TCPMSS --set-mss %d`, or --clamp-mss-to-pmtu on the tunnel), "+
				"and enable `net.ipv4.tcp_mtu_probing=1` so the stack recovers on its own when ICMP is filtered. "+
				"Allow ICMP type 3 code 4 through the firewalls you control -- something on this path is dropping it.",
			effective-40))

	default:
		return b.finishAt(CodeMTUClamped, SevDegraded, fmt.Sprintf(
			"path MTU %d, below the link MTU of %d; ICMP feedback was inconclusive", effective, linkMTU))
	}
}

type icmpVerdict int

const (
	icmpUnknown icmpVerdict = iota
	icmpWorking
	icmpMissing
)

// udpProber owns the sockets used for the size sweeps.
type udpProber struct {
	// probe carries DF and bypasses the kernel's PMTU cache, so an oversized
	// datagram is really transmitted instead of being refused locally.
	probe   *net.UDPConn
	token   []byte
	linkMTU int
	timeout time.Duration
	opts    Options
	addr    string
	seq     uint16
}

func newUDPProber(ctx context.Context, o Options, addr string) (*udpProber, error) {
	nd, err := dial.Options{
		Timeout:   o.timeout(),
		Interface: o.Interface,
		SourceIP:  o.SourceIP,
		PMTU:      dial.PMTUProbe,
	}.NetDialer()
	if err != nil {
		return nil, err
	}
	conn, err := nd.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, fmt.Errorf("open udp toward %s: %w", addr, err)
	}
	uc, ok := conn.(*net.UDPConn)
	if !ok {
		conn.Close()
		return nil, errors.New("expected a UDP connection")
	}
	return &udpProber{
		probe:   uc,
		token:   o.Token,
		linkMTU: interfaceMTUFor(uc.LocalAddr()),
		timeout: 700 * time.Millisecond,
		opts:    o,
		addr:    addr,
	}, nil
}

func (p *udpProber) close() { p.probe.Close() }

// exchange sends one probe of the given size and waits for the agent's reply.
// It returns the size the agent reported observing, or 0 on no answer.
func (p *udpProber) exchange(ctx context.Context, size, replySize int) (observed int, err error) {
	p.seq++
	pkt, err := proto.EncodeDatagram(p.token, proto.TypeRequest, p.seq, uint16(replySize), size)
	if err != nil {
		return 0, err
	}
	if _, err := p.probe.Write(pkt); err != nil {
		if dial.IsMsgSize(err) {
			// Our own kernel refused to emit it; that is a local limit, not a
			// property of the path, and must not be recorded as a drop.
			return 0, errLocalTooBig
		}
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			// A local firewall rejecting our own packets looks nothing like a
			// path that eats them, and saying so saves an hour of looking in
			// the wrong direction.
			return 0, fmt.Errorf("the local firewall refused to send a %d-byte probe "+
				"(check OUTPUT rules for udp/%s): %w", size, p.addr, err)
		}
		return 0, err
	}
	deadline := time.Now().Add(p.timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	if err := p.probe.SetReadDeadline(deadline); err != nil {
		return 0, err
	}
	buf := make([]byte, proto.MaxDatagram)
	for {
		n, err := p.probe.Read(buf)
		if err != nil {
			var nerr net.Error
			if errors.As(err, &nerr) && nerr.Timeout() {
				return 0, nil
			}
			return 0, err
		}
		d, derr := proto.DecodeDatagram(p.token, buf[:n])
		if derr != nil || d.Type != proto.TypeReply || d.Seq != p.seq {
			continue // stale or foreign; keep waiting until the deadline
		}
		return int(d.Size), nil
	}
}

var errLocalTooBig = errors.New("local interface refuses a datagram this large")

// accepted reports whether a datagram of this size reaches the agent, retrying
// so that ordinary loss is not mistaken for a size limit.
func (p *udpProber) accepted(ctx context.Context, size, replySize int) (bool, error) {
	for attempt := 0; attempt < 3; attempt++ {
		observed, err := p.exchange(ctx, size, replySize)
		if errors.Is(err, errLocalTooBig) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if observed > 0 {
			return true, nil
		}
		if err := sleepCtx(ctx, 1, 120*time.Millisecond); err != nil {
			return false, err
		}
	}
	return false, nil
}

// largestAccepted binary-searches the largest datagram that reaches the agent.
func (p *udpProber) largestAccepted(ctx context.Context, ceiling, replySize int) (int, error) {
	if ok, err := p.accepted(ctx, ceiling, replySize); err != nil {
		return 0, err
	} else if ok {
		return ceiling, nil
	}
	lo, hi := proto.UDPHeaderSize, ceiling
	if ok, err := p.accepted(ctx, lo, replySize); err != nil {
		return 0, err
	} else if !ok {
		return 0, nil
	}
	for hi-lo > 1 {
		mid := lo + (hi-lo)/2
		ok, err := p.accepted(ctx, mid, replySize)
		if err != nil {
			return 0, err
		}
		if ok {
			lo = mid
		} else {
			hi = mid
		}
	}
	return lo, nil
}

// largestReturned binary-searches the largest reply that makes it back. The
// request is sized to match, because the agent never answers with more bytes
// than it received.
func (p *udpProber) largestReturned(ctx context.Context, ceiling int) (int, error) {
	probe := func(size int) (bool, error) { return p.accepted(ctx, size, size) }
	if ok, err := probe(ceiling); err != nil {
		return 0, err
	} else if ok {
		return ceiling, nil
	}
	lo, hi := proto.UDPHeaderSize, ceiling
	for hi-lo > 1 {
		mid := lo + (hi-lo)/2
		ok, err := probe(mid)
		if err != nil {
			return 0, err
		}
		if ok {
			lo = mid
		} else {
			hi = mid
		}
	}
	return lo, nil
}

// icmpFeedback decides whether the path reports its MTU limit or hides it.
//
// A second socket is used, in the mode that honours the kernel's PMTU cache, so
// that the kernel's opinion can be read directly. If forcing an oversized
// packet onto the wire makes that opinion drop, an ICMP "fragmentation needed"
// came back. If it does not move, nothing told the kernel anything -- which is
// what makes the failure silent and permanent.
func (p *udpProber) icmpFeedback(ctx context.Context, ceiling int) (icmpVerdict, string) {
	nd, err := dial.Options{
		Timeout:   p.opts.timeout(),
		Interface: p.opts.Interface,
		SourceIP:  p.opts.SourceIP,
		PMTU:      dial.PMTUDo,
	}.NetDialer()
	if err != nil {
		return icmpUnknown, "ICMP feedback not tested: " + err.Error()
	}
	conn, err := nd.DialContext(ctx, "udp", p.addr)
	if err != nil {
		return icmpUnknown, "ICMP feedback not tested: " + err.Error()
	}
	defer conn.Close()
	uc, ok := conn.(*net.UDPConn)
	if !ok {
		return icmpUnknown, "ICMP feedback not tested: unexpected connection type"
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return icmpUnknown, "ICMP feedback not tested: " + err.Error()
	}
	network := "udp4"
	if la, ok := uc.LocalAddr().(*net.UDPAddr); ok && la.IP != nil && la.IP.To4() == nil {
		network = "udp6"
	}
	before, err := dial.KernelPathMTU(raw, network)
	if err != nil {
		return icmpUnknown, "ICMP feedback not tested: " + err.Error()
	}

	// Force oversized packets out on the probing socket, which ignores the
	// cache, then see whether the kernel's cached value moves.
	for i := 0; i < 3; i++ {
		if _, err := p.exchange(ctx, ceiling, proto.UDPHeaderSize); err != nil && !errors.Is(err, errLocalTooBig) {
			break
		}
	}
	if err := sleepCtx(ctx, 1, 500*time.Millisecond); err != nil {
		return icmpUnknown, "ICMP feedback not tested: run cancelled"
	}
	after, err := dial.KernelPathMTU(raw, network)
	if err != nil {
		return icmpUnknown, "ICMP feedback not tested: " + err.Error()
	}

	switch {
	case after < before:
		return icmpWorking, fmt.Sprintf(
			"kernel path MTU moved %d to %d after oversized packets: ICMP fragmentation-needed is arriving", before, after)
	case after > proto.UDPHeaderSize && after >= before:
		return icmpMissing, fmt.Sprintf(
			"kernel path MTU stayed at %d after oversized packets were transmitted: nothing on the path reported the limit", after)
	default:
		return icmpUnknown, fmt.Sprintf("kernel path MTU reported %d before and %d after; inconclusive", before, after)
	}
}

// interfaceMTUFor reports the MTU of the interface owning a local address.
func interfaceMTUFor(addr net.Addr) int {
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return 0
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return 0
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return 0
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
				return iface.MTU
			}
		}
	}
	return 0
}

// tcpMTUProbing reads the sysctl that decides whether TCP can recover from a
// blackhole by itself. With it at 0 a blackholed connection stalls until
// something gives up; at 1 the stack retries with smaller segments.
func tcpMTUProbing() (int, error) {
	raw, err := os.ReadFile("/proc/sys/net/ipv4/tcp_mtu_probing")
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(raw)))
}

func probingNote(v int) string {
	if v == 0 {
		return " (disabled: TCP will not recover on its own from a blackholed path)"
	}
	return " (enabled: TCP can shrink its segments when a path blackholes)"
}
