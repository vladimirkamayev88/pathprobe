//go:build linux

// Socket-level controls that the MTU checks depend on. These are Linux
// specific by nature: the whole point is to reach behaviour the portable
// net package deliberately hides.
package dial

import (
	"errors"
	"strings"
	"syscall"
)

// PMTUMode selects how the kernel treats the IP Don't-Fragment bit and its
// path-MTU cache for a socket.
type PMTUMode int

const (
	// PMTUDefault leaves the system default in place.
	PMTUDefault PMTUMode = iota

	// PMTUDo sets DF and honours the kernel's cached path MTU. A datagram
	// larger than the cached MTU fails locally with EMSGSIZE and never
	// reaches the wire. This is the mode that reveals what the kernel has
	// *learned* about the path from ICMP.
	PMTUDo

	// PMTUProbe sets DF and bypasses the PMTU cache, so an oversized datagram
	// is actually transmitted. This is the mode that reveals what the path
	// *does* with a large packet, which is the measurement a blackhole hides
	// from the kernel.
	PMTUProbe
)

func isV6(network string) bool { return strings.HasSuffix(network, "6") }

// SetPMTUMode applies mode to a socket that has not yet been connected.
func SetPMTUMode(c syscall.RawConn, network string, mode PMTUMode) error {
	if mode == PMTUDefault {
		return nil
	}
	val := syscall.IP_PMTUDISC_DO
	if mode == PMTUProbe {
		val = syscall.IP_PMTUDISC_PROBE
	}
	level, opt := syscall.IPPROTO_IP, syscall.IP_MTU_DISCOVER
	if isV6(network) {
		level, opt = syscall.IPPROTO_IPV6, syscall.IPV6_MTU_DISCOVER
	}
	return control(c, func(fd uintptr) error {
		return syscall.SetsockoptInt(int(fd), level, opt, val)
	})
}

// KernelPathMTU reports the path MTU the kernel currently associates with a
// connected socket.
//
// Reading this before and after forcing an oversized packet onto the wire is
// what separates the two failure modes the tool cares about: if the value
// drops, an ICMP "fragmentation needed" came back and PMTU discovery is
// working; if it stays at the link MTU while the packets vanish, the ICMP is
// being filtered and the path is a blackhole.
func KernelPathMTU(c syscall.RawConn, network string) (int, error) {
	level, opt := syscall.IPPROTO_IP, syscall.IP_MTU
	if isV6(network) {
		level, opt = syscall.IPPROTO_IPV6, syscall.IPV6_MTU
	}
	var mtu int
	err := control(c, func(fd uintptr) error {
		v, err := syscall.GetsockoptInt(int(fd), level, opt)
		mtu = v
		return err
	})
	return mtu, err
}

// SetMaxSeg pins the TCP maximum segment size advertised for a socket.
//
// Confirming that a stalled transfer completes once MSS is clamped turns
// "large packets disappear" into a remediation an operator can apply.
func SetMaxSeg(c syscall.RawConn, mss int) error {
	if mss <= 0 {
		return nil
	}
	return control(c, func(fd uintptr) error {
		return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_MAXSEG, mss)
	})
}

// BindToDevice pins a socket to a named interface, so a probe can be aimed at
// one uplink on a multi-homed router.
func BindToDevice(c syscall.RawConn, iface string) error {
	if iface == "" {
		return nil
	}
	return control(c, func(fd uintptr) error {
		return syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface)
	})
}

func control(c syscall.RawConn, f func(fd uintptr) error) error {
	var inner error
	if err := c.Control(func(fd uintptr) { inner = f(fd) }); err != nil {
		return err
	}
	return inner
}

// IsMsgSize reports whether err is the kernel refusing to send an oversized
// datagram locally (EMSGSIZE), as opposed to anything happening on the path.
// The distinction matters: EMSGSIZE is our own kernel talking, not evidence
// about the path.
func IsMsgSize(err error) bool { return errors.Is(err, syscall.EMSGSIZE) }
