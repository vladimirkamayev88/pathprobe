package agent

import (
	"net"
	"sync"
	"time"
)

// Rate limits applied per source IP on the UDP responder. An MTU sweep is a
// few hundred small datagrams, so these ceilings are far above legitimate use
// while still bounding what a token holder can make the agent emit.
const (
	packetsPerSecond = 100
	packetBurst      = 300
	bytesPerSecond   = 4 << 20
	byteBurst        = 8 << 20

	// maxTrackedSources bounds the limiter's memory. Past this the oldest
	// entries are dropped, which at worst grants a fresh budget to a source
	// that has been quiet.
	maxTrackedSources = 4096
	sourceIdleTTL     = 5 * time.Minute
)

type bucket struct {
	packets float64
	bytes   float64
	last    time.Time
}

type limiter struct {
	mu  sync.Mutex
	src map[string]*bucket
}

func newLimiter() *limiter { return &limiter{src: make(map[string]*bucket)} }

// allow reports whether a datagram of n bytes from addr may be answered.
func (l *limiter) allow(addr net.Addr, n int) bool {
	key := sourceKey(addr)
	now := time.Now()

	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.src[key]
	if !ok {
		if len(l.src) >= maxTrackedSources {
			l.evictLocked(now)
		}
		b = &bucket{packets: packetBurst, bytes: byteBurst, last: now}
		l.src[key] = b
	}

	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.packets = min(packetBurst, b.packets+elapsed*packetsPerSecond)
		b.bytes = min(byteBurst, b.bytes+elapsed*bytesPerSecond)
		b.last = now
	}
	if b.packets < 1 || b.bytes < float64(n) {
		return false
	}
	b.packets--
	b.bytes -= float64(n)
	return true
}

func (l *limiter) evictLocked(now time.Time) {
	for k, b := range l.src {
		if now.Sub(b.last) > sourceIdleTTL {
			delete(l.src, k)
		}
	}
	// If everything is still fresh, drop an arbitrary slice so the map cannot
	// grow without bound under a spoofed-source flood.
	if len(l.src) >= maxTrackedSources {
		n := len(l.src) / 4
		for k := range l.src {
			if n == 0 {
				break
			}
			delete(l.src, k)
			n--
		}
	}
}

func sourceKey(addr net.Addr) string {
	if u, ok := addr.(*net.UDPAddr); ok {
		return u.IP.String()
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}
