package probe

import (
	"time"

	"github.com/vladimirkamayev88/pathprobe/internal/dial"
)

// Options describe one run against one target.
type Options struct {
	// Target is host:port. For agent-backed checks it is the agent's control
	// port; for tcp and tls it can be any endpoint.
	Target string
	// Dialer builds the sockets, direct or through --via.
	Dialer dial.Dialer
	// Token authenticates against the agent. Empty disables agent-backed
	// checks rather than failing them.
	Token []byte
	// Samples is how many observations a sampling check takes.
	Samples int
	// Timeout bounds a single operation.
	Timeout time.Duration
	// Window is how long the time-based checks observe for.
	Window time.Duration
	// SNI is the list of server names the tls check tries.
	SNI []string
	// ControlSNI is the name expected to be treated normally everywhere. It is
	// the reference the other names are compared against; without it a uniform
	// failure cannot be told from selective filtering.
	ControlSNI string
	// TLSPort is the agent's TLS reflector port, when one is running.
	TLSPort int
	// Interface and SourceIP pin the probe to one uplink on a multi-homed box.
	Interface string
	SourceIP  string
	// Pacing is the gap between successive samples. It keeps a probe run from
	// resembling a burst scan and spreads samples across time, which is what
	// makes the stability numbers mean anything.
	Pacing time.Duration
}

func (o Options) samples() int {
	if o.Samples <= 0 {
		return 10
	}
	return o.Samples
}

func (o Options) timeout() time.Duration {
	if o.Timeout <= 0 {
		return 5 * time.Second
	}
	return o.Timeout
}

func (o Options) window() time.Duration {
	if o.Window <= 0 {
		return 20 * time.Second
	}
	return o.Window
}

func (o Options) pacing() time.Duration {
	if o.Pacing <= 0 {
		return 150 * time.Millisecond
	}
	return o.Pacing
}

func (o Options) route() string {
	if o.Dialer == nil {
		return "direct"
	}
	return o.Dialer.Describe()
}
