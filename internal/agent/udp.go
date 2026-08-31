package agent

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/vladimirkamayev88/pathprobe/internal/dial"
	"github.com/vladimirkamayev88/pathprobe/internal/proto"
)

// serveUDP answers path-MTU probes.
//
// Three rules keep this safe to run on a public address:
//
//   - unauthenticated or malformed datagrams get no reply at all, so the port
//     is not an oracle for scanners;
//   - a reply is never larger than the request that triggered it, so the agent
//     cannot be used to amplify traffic at a spoofed source;
//   - per-source token buckets bound what a token holder can extract.
func (a *Agent) serveUDP(ctx context.Context, pc net.PacketConn) error {
	// Replies carry DF and bypass the local PMTU cache, so the size the probe
	// asked for is the size that actually goes on the wire. Without this the
	// kernel would quietly fragment and the downstream measurement would be
	// meaningless.
	if uc, ok := pc.(*net.UDPConn); ok {
		if raw, err := uc.SyscallConn(); err == nil {
			network := "udp4"
			if la, ok := uc.LocalAddr().(*net.UDPAddr); ok && la.IP.To4() == nil && la.IP != nil {
				network = "udp6"
			}
			if err := dial.SetPMTUMode(raw, network, dial.PMTUProbe); err != nil {
				a.cfg.Logger.Printf("udp: cannot set DF on replies (%v); downstream MTU results will be unreliable", err)
			}
		}
	}

	buf := make([]byte, proto.MaxDatagram)
	for {
		if err := pc.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			return err
		}
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			var nerr net.Error
			if errors.As(err, &nerr) && nerr.Timeout() {
				select {
				case <-ctx.Done():
					return ctx.Err()
				default:
					continue
				}
			}
			return err
		}
		a.answer(pc, addr, buf[:n])
	}
}

func (a *Agent) answer(pc net.PacketConn, addr net.Addr, req []byte) {
	if !a.limits.allow(addr, len(req)) {
		return
	}
	d, err := proto.DecodeDatagram(a.cfg.Token, req)
	if err != nil || d.Type != proto.TypeRequest {
		// Silence is deliberate: an error reply would confirm to a scanner
		// that something is listening here.
		return
	}
	size := proto.ClampReply(d.Size, d.Length)
	// The reply reports the request size we observed, which is what lets the
	// probe tell "my packet never arrived" from "the answer never came back".
	reply, err := proto.EncodeDatagram(a.cfg.Token, proto.TypeReply, d.Seq, uint16(d.Length), size)
	if err != nil {
		return
	}
	_ = pc.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := pc.WriteTo(reply, addr); err != nil && !dial.IsMsgSize(err) {
		a.cfg.Logger.Printf("udp reply to %s: %v", addr, err)
	}
}
