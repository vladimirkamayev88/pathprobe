// Package dial builds the sockets the probes run on.
//
// Two things separate it from calling net.Dial directly. First, several checks
// need socket options that must be set before connect (DF bit, MSS, interface
// binding). Second, every TCP-based check can be routed through a SOCKS5 proxy,
// which is how the tool measures a path *through* a tunnel - an Xray/sing-box
// inbound, an `ssh -D`, anything that speaks SOCKS5 - and compares it against
// the same path measured directly.
package dial

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"syscall"
	"time"
)

// Options configure a socket before it is connected.
type Options struct {
	// Timeout bounds the connect attempt. Zero means 10s.
	Timeout time.Duration
	// Interface pins the socket to a named device (SO_BINDTODEVICE).
	Interface string
	// SourceIP pins the local address, for hosts with several uplinks.
	SourceIP string
	// PMTU selects Don't-Fragment handling.
	PMTU PMTUMode
	// MSS clamps the TCP maximum segment size when non-zero.
	MSS int
}

func (o Options) timeout() time.Duration {
	if o.Timeout <= 0 {
		return 10 * time.Second
	}
	return o.Timeout
}

func (o Options) localAddr(network string) (net.Addr, error) {
	if o.SourceIP == "" {
		return nil, nil
	}
	ip := net.ParseIP(o.SourceIP)
	if ip == nil {
		return nil, fmt.Errorf("dial: bad source IP %q", o.SourceIP)
	}
	switch {
	case len(network) >= 3 && network[:3] == "udp":
		return &net.UDPAddr{IP: ip}, nil
	default:
		return &net.TCPAddr{IP: ip}, nil
	}
}

// NetDialer builds a net.Dialer that applies the options to every socket it
// creates.
func (o Options) NetDialer() (*net.Dialer, error) {
	d := &net.Dialer{Timeout: o.timeout()}
	d.Control = func(network, _ string, c syscall.RawConn) error {
		if err := BindToDevice(c, o.Interface); err != nil {
			return fmt.Errorf("bind to %s: %w", o.Interface, err)
		}
		if err := SetPMTUMode(c, network, o.PMTU); err != nil {
			return fmt.Errorf("set pmtu mode: %w", err)
		}
		if o.MSS > 0 && len(network) >= 3 && network[:3] == "tcp" {
			if err := SetMaxSeg(c, o.MSS); err != nil {
				return fmt.Errorf("set mss %d: %w", o.MSS, err)
			}
		}
		return nil
	}
	return d, nil
}

// Dialer opens connections for a check.
type Dialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
	// Describe names the route for report output, e.g. "direct" or
	// "socks5://127.0.0.1:10808".
	Describe() string
	// Direct reports whether connections reach the target without a proxy in
	// between. Checks that measure path properties (MTU, raw throughput
	// shaping) are only meaningful on a direct socket.
	Direct() bool
}

// Direct returns a Dialer that connects straight to the target.
func NewDirect(o Options) (Dialer, error) {
	nd, err := o.NetDialer()
	if err != nil {
		return nil, err
	}
	la, err := o.localAddr("tcp")
	if err != nil {
		return nil, err
	}
	nd.LocalAddr = la
	return &directDialer{d: nd}, nil
}

type directDialer struct{ d *net.Dialer }

func (d *directDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return d.d.DialContext(ctx, network, addr)
}
func (d *directDialer) Describe() string { return "direct" }
func (d *directDialer) Direct() bool     { return true }

// ErrProxyUnsupported reports a --via scheme the tool does not implement.
var ErrProxyUnsupported = errors.New("dial: unsupported proxy scheme")

// NewVia returns a Dialer for a --via URL. An empty string yields a direct
// dialer. Only socks5:// and socks5h:// are supported; both resolve the target
// name at the proxy, which is the behaviour that matters when the point of the
// tunnel is to move DNS and TCP off the local path.
func NewVia(via string, o Options) (Dialer, error) {
	if via == "" {
		return NewDirect(o)
	}
	u, err := url.Parse(via)
	if err != nil {
		return nil, fmt.Errorf("dial: parse --via %q: %w", via, err)
	}
	switch u.Scheme {
	case "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("%w: %q (want socks5://host:port)", ErrProxyUnsupported, u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("dial: --via %q has no host:port", via)
	}
	base, err := NewDirect(o)
	if err != nil {
		return nil, err
	}
	s := &socksDialer{proxy: u.Host, base: base, timeout: o.timeout(), raw: via}
	if u.User != nil {
		s.user = u.User.Username()
		s.pass, _ = u.User.Password()
	}
	return s, nil
}
