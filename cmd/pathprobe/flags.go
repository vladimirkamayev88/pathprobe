package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/vladimirkamayev88/pathprobe/internal/dial"
	"github.com/vladimirkamayev88/pathprobe/internal/probe"
)

// tokenEnv is checked before any flag, so a scheduled job can hold the secret
// in its unit file rather than in a command line every user on the box can read
// out of /proc.
const tokenEnv = "PATHPROBE_TOKEN"

// probeFlags are the options shared by run and watch.
type probeFlags struct {
	target     string
	label      string
	checks     string
	token      string
	tokenFile  string
	via        string
	sni        string
	controlSNI string
	tlsPort    int
	samples    int
	timeout    time.Duration
	window     time.Duration
	pacing     time.Duration
	iface      string
	sourceIP   string
}

func (p *probeFlags) register(fs *flag.FlagSet, withTarget bool) {
	if withTarget {
		fs.StringVar(&p.target, "target", "", "host:port to measure (the agent's port, or any TCP/TLS endpoint)")
		fs.StringVar(&p.label, "label", "", "name for this path in the output and in metric labels")
	}
	fs.StringVar(&p.checks, "check", "all", "comma-separated checks to run, or 'all'")
	fs.StringVar(&p.token, "token", "", "shared secret for the agent (prefer --token-file or $"+tokenEnv+")")
	fs.StringVar(&p.tokenFile, "token-file", "", "file holding the shared secret")
	fs.StringVar(&p.via, "via", "", "route TCP checks through a proxy, e.g. socks5://127.0.0.1:10808")
	fs.StringVar(&p.sni, "sni", "", "comma-separated TLS server names to compare")
	fs.StringVar(&p.controlSNI, "control-sni", "", "server name expected to be treated normally; the reference the others are read against")
	fs.IntVar(&p.tlsPort, "tls-port", 0, "agent's TLS reflector port, if one is running")
	fs.IntVar(&p.samples, "samples", 10, "samples per sampling check")
	fs.DurationVar(&p.timeout, "timeout", 5*time.Second, "timeout for a single operation")
	fs.DurationVar(&p.window, "window", 20*time.Second, "observation window for the time-based checks")
	fs.DurationVar(&p.pacing, "pacing", 150*time.Millisecond, "gap between samples")
	fs.StringVar(&p.iface, "iface", "", "pin probes to a named interface")
	fs.StringVar(&p.sourceIP, "source-ip", "", "pin probes to a local source address")
}

// resolveToken reads the shared secret from the first source that has one:
// file, environment, then flag.
func (p *probeFlags) resolveToken() ([]byte, error) {
	if p.tokenFile != "" {
		raw, err := os.ReadFile(p.tokenFile)
		if err != nil {
			return nil, fmt.Errorf("read --token-file: %w", err)
		}
		return []byte(strings.TrimSpace(string(raw))), nil
	}
	if v := strings.TrimSpace(os.Getenv(tokenEnv)); v != "" {
		return []byte(v), nil
	}
	if p.token != "" {
		return []byte(strings.TrimSpace(p.token)), nil
	}
	return nil, nil
}

func (p *probeFlags) options() (probe.Options, error) {
	token, err := p.resolveToken()
	if err != nil {
		return probe.Options{}, err
	}
	d, err := dial.NewVia(p.via, dial.Options{
		Timeout:   p.timeout,
		Interface: p.iface,
		SourceIP:  p.sourceIP,
	})
	if err != nil {
		return probe.Options{}, err
	}
	return probe.Options{
		Target:     p.target,
		Dialer:     d,
		Token:      token,
		Samples:    p.samples,
		Timeout:    p.timeout,
		Window:     p.window,
		SNI:        splitList(p.sni),
		ControlSNI: p.controlSNI,
		TLSPort:    p.tlsPort,
		Interface:  p.iface,
		SourceIP:   p.sourceIP,
		Pacing:     p.pacing,
	}, nil
}

func splitList(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// checksHelp renders the catalogue for -h output so the flag description does
// not have to be kept in sync by hand.
func checksHelp() string {
	var b strings.Builder
	for _, pair := range probe.Describe() {
		fmt.Fprintf(&b, "    %-11s %s\n", pair[0], pair[1])
	}
	return b.String()
}
