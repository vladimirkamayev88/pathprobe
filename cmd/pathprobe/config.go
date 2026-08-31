package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// watchConfig describes a set of paths to measure on a schedule.
//
// JSON rather than YAML so the binary keeps no dependencies: a monitoring agent
// that drags in a parser is a monitoring agent with a supply chain.
type watchConfig struct {
	// Interval is how often the whole set is measured, e.g. "5m".
	Interval string `json:"interval"`
	// Defaults apply to every target that does not override them.
	Defaults targetConfig `json:"defaults"`
	// Targets is the set of paths to measure, in order.
	Targets []targetConfig `json:"targets"`
}

type targetConfig struct {
	Label      string `json:"label,omitempty"`
	Target     string `json:"target,omitempty"`
	Checks     string `json:"checks,omitempty"`
	TokenFile  string `json:"token_file,omitempty"`
	Via        string `json:"via,omitempty"`
	SNI        string `json:"sni,omitempty"`
	ControlSNI string `json:"control_sni,omitempty"`
	TLSPort    int    `json:"tls_port,omitempty"`
	Samples    int    `json:"samples,omitempty"`
	Timeout    string `json:"timeout,omitempty"`
	Window     string `json:"window,omitempty"`
	Pacing     string `json:"pacing,omitempty"`
	Interface  string `json:"iface,omitempty"`
	SourceIP   string `json:"source_ip,omitempty"`
	Baseline   string `json:"baseline,omitempty"`
}

func loadWatchConfig(path string) (watchConfig, error) {
	var c watchConfig
	raw, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	// Unknown fields are an error: a typo in a monitoring config that silently
	// disables a check is worse than a config that refuses to load.
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("parse %s: %w", path, err)
	}
	if len(c.Targets) == 0 {
		return c, fmt.Errorf("%s defines no targets", path)
	}
	for i, t := range c.Targets {
		if merged := c.Defaults.merge(t); merged.Target == "" {
			return c, fmt.Errorf("%s: target %d has no address", path, i+1)
		}
	}
	return c, nil
}

// merge overlays a target onto the defaults.
func (d targetConfig) merge(t targetConfig) targetConfig {
	out := d
	if t.Label != "" {
		out.Label = t.Label
	}
	if t.Target != "" {
		out.Target = t.Target
	}
	if t.Checks != "" {
		out.Checks = t.Checks
	}
	if t.TokenFile != "" {
		out.TokenFile = t.TokenFile
	}
	if t.Via != "" {
		out.Via = t.Via
	}
	if t.SNI != "" {
		out.SNI = t.SNI
	}
	if t.ControlSNI != "" {
		out.ControlSNI = t.ControlSNI
	}
	if t.TLSPort != 0 {
		out.TLSPort = t.TLSPort
	}
	if t.Samples != 0 {
		out.Samples = t.Samples
	}
	if t.Timeout != "" {
		out.Timeout = t.Timeout
	}
	if t.Window != "" {
		out.Window = t.Window
	}
	if t.Pacing != "" {
		out.Pacing = t.Pacing
	}
	if t.Interface != "" {
		out.Interface = t.Interface
	}
	if t.SourceIP != "" {
		out.SourceIP = t.SourceIP
	}
	if t.Baseline != "" {
		out.Baseline = t.Baseline
	}
	return out
}

// toFlags converts a config entry into the same struct the command line fills,
// so a configured run and a typed run cannot drift apart.
func (t targetConfig) toFlags() (probeFlags, error) {
	pf := probeFlags{
		target:     t.Target,
		label:      t.Label,
		checks:     orDefault(t.Checks, "all"),
		tokenFile:  t.TokenFile,
		via:        t.Via,
		sni:        t.SNI,
		controlSNI: t.ControlSNI,
		tlsPort:    t.TLSPort,
		samples:    t.Samples,
		iface:      t.Interface,
		sourceIP:   t.SourceIP,
	}
	var err error
	if pf.timeout, err = parseDur(t.Timeout, 5*time.Second); err != nil {
		return pf, fmt.Errorf("target %q timeout: %w", t.Label, err)
	}
	if pf.window, err = parseDur(t.Window, 20*time.Second); err != nil {
		return pf, fmt.Errorf("target %q window: %w", t.Label, err)
	}
	if pf.pacing, err = parseDur(t.Pacing, 150*time.Millisecond); err != nil {
		return pf, fmt.Errorf("target %q pacing: %w", t.Label, err)
	}
	if pf.samples == 0 {
		pf.samples = 10
	}
	return pf, nil
}

func parseDur(s string, def time.Duration) (time.Duration, error) {
	if s == "" {
		return def, nil
	}
	return time.ParseDuration(s)
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
