package probe

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/vladimirkamayev88/pathprobe/internal/version"
)

// Check is one named measurement.
type Check struct {
	Name string
	Desc string
	Run  func(context.Context, Options) Result
}

// checks is the ordered catalogue. Order is not cosmetic: reachability is
// established before anything is concluded from a handshake, and the cheap
// checks run before the ones that move megabytes, so a blocked path is
// reported in seconds rather than after a full throughput window.
var checks = []Check{
	{"tcp", "connect reachability and round-trip time", TCP},
	{"tls", "handshake treatment across server names", TLSCheck},
	{"mtu", "largest packet each direction carries, and whether the limit is reported", MTU},
	{"throughput", "sustained rate and the signature of any rate limiting", Throughput},
	{"stability", "loss, jitter and latency drift over a window", Stability},
}

// CheckNames returns the catalogue in run order.
func CheckNames() []string {
	out := make([]string, len(checks))
	for i, c := range checks {
		out[i] = c.Name
	}
	return out
}

// Describe returns name/description pairs for help output.
func Describe() [][2]string {
	out := make([][2]string, len(checks))
	for i, c := range checks {
		out[i] = [2]string{c.Name, c.Desc}
	}
	return out
}

// Report is the outcome of one run against one target.
type Report struct {
	Tool     string    `json:"tool"`
	Version  string    `json:"version"`
	Probe    string    `json:"probe_host"`
	Target   string    `json:"target"`
	Label    string    `json:"label,omitempty"`
	Route    string    `json:"route"`
	Started  time.Time `json:"started"`
	Duration float64   `json:"duration_seconds"`
	Results  []Result  `json:"results"`
	Verdict  string    `json:"verdict"`
	ExitCode int       `json:"exit_code"`

	worst Severity
}

// Worst returns the aggregate severity.
func (r Report) Worst() Severity { return r.worst }

// Select resolves a comma-separated check list, rejecting unknown names rather
// than silently running a subset -- a monitoring job that quietly measures less
// than it was asked to is worse than one that fails loudly.
func Select(spec string) ([]Check, error) {
	if spec == "" || spec == "all" {
		return checks, nil
	}
	byName := map[string]Check{}
	for _, c := range checks {
		byName[c.Name] = c
	}
	var out []Check
	var unknown []string
	seen := map[string]bool{}
	for _, name := range strings.Split(spec, ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		c, ok := byName[name]
		if !ok {
			unknown = append(unknown, name)
			continue
		}
		if !seen[name] {
			seen[name] = true
			out = append(out, c)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, fmt.Errorf("unknown check(s) %s; available: %s",
			strings.Join(unknown, ", "), strings.Join(CheckNames(), ", "))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no checks selected")
	}
	// Preserve catalogue order regardless of how the user listed them.
	ordered := make([]Check, 0, len(out))
	for _, c := range checks {
		if seen[c.Name] {
			ordered = append(ordered, c)
		}
	}
	return ordered, nil
}

// Run executes the selected checks in order and aggregates a verdict.
//
// The aggregate is the worst individual severity, with SevError ranking above
// every path verdict. A check that failed to execute leaves a gap in what the
// run knows, and a monitoring system should be told that it does not know
// rather than be handed a reassuring number.
func Run(ctx context.Context, o Options, selected []Check, label string) Report {
	host, _ := os.Hostname()
	rep := Report{
		Tool:    "pathprobe",
		Version: version.Version,
		Probe:   host,
		Target:  o.Target,
		Label:   label,
		Route:   o.route(),
		Started: time.Now(),
	}
	for _, c := range selected {
		if ctx.Err() != nil {
			break
		}
		res := c.Run(ctx, o)
		if res.sev > rep.worst {
			rep.worst = res.sev
		}
		rep.Results = append(rep.Results, res)
	}
	rep.Duration = time.Since(rep.Started).Seconds()
	rep.Verdict = rep.worst.String()
	rep.ExitCode = rep.worst.ExitCode()
	return rep
}
