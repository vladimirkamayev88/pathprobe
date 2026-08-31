// Package probe implements the individual path checks and the runner that
// sequences them.
//
// Every check produces a Result carrying a stable machine code, a severity, the
// metrics it measured and the evidence behind its conclusion. Nothing in the
// output is a bare adjective: a verdict that says a path is degraded is
// accompanied by the numbers that made it say so, because the tool is meant to
// be believed at 3am by someone who did not run it.
package probe

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Severity is the ordered judgement a check reaches.
type Severity int

const (
	// SevOK means the check ran and found nothing outside expectations.
	SevOK Severity = iota
	// SevDegraded means the path works but measurably worse than it should:
	// the case this tool exists to catch before anyone opens a ticket.
	SevDegraded
	// SevImpaired means part of the traffic profile fails while the rest
	// works -- large packets dropped, one SNI reset, one direction stalled.
	SevImpaired
	// SevBlocked means the tested transport is unusable.
	SevBlocked
	// SevError means the check could not run. It is deliberately the highest
	// value and deliberately not a statement about the path: a probe that
	// failed to execute must never be reported as a healthy path.
	SevError
)

// ExitCode maps a severity onto a process exit status. The mapping is part of
// the tool's contract with monitoring and CI and must stay stable.
func (s Severity) ExitCode() int {
	switch s {
	case SevOK:
		return 0
	case SevDegraded:
		return 1
	case SevImpaired:
		return 2
	case SevBlocked:
		return 3
	default:
		return 4
	}
}

func (s Severity) String() string {
	switch s {
	case SevOK:
		return "ok"
	case SevDegraded:
		return "degraded"
	case SevImpaired:
		return "impaired"
	case SevBlocked:
		return "blocked"
	default:
		return "error"
	}
}

// ParseSeverity reads a severity by the same name String prints. Callers use it
// to let an operator name the threshold at which a run should fail, so the
// choice is written the way the verdict reads rather than as a bare number
// nobody can check against the table in the README.
func ParseSeverity(s string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "ok":
		return SevOK, nil
	case "degraded":
		return SevDegraded, nil
	case "impaired":
		return SevImpaired, nil
	case "blocked":
		return SevBlocked, nil
	case "error":
		return SevError, nil
	default:
		return SevOK, fmt.Errorf("unknown severity %q: want ok, degraded, impaired, blocked or error", s)
	}
}

// Code is a stable identifier for one finding.
type Code struct {
	ID      string
	Default Severity
	Title   string
	Meaning string
}

var registry = map[string]Code{}

func register(id string, sev Severity, title, meaning string) Code {
	c := Code{ID: id, Default: sev, Title: title, Meaning: meaning}
	if _, dup := registry[id]; dup {
		panic("probe: duplicate code " + id)
	}
	registry[id] = c
	return c
}

// Codes returns every registered code, ordered by ID. It backs both the
// `pathprobe codes` command and the generated reference documentation, so the
// docs cannot drift from the implementation.
func Codes() []Code {
	out := make([]Code, 0, len(registry))
	for _, c := range registry {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Result is one check's outcome.
type Result struct {
	Check    string             `json:"check"`
	Target   string             `json:"target"`
	Route    string             `json:"route"`
	Code     string             `json:"code"`
	Title    string             `json:"title"`
	Severity string             `json:"severity"`
	Summary  string             `json:"summary"`
	Metrics  map[string]float64 `json:"metrics,omitempty"`
	Evidence []string           `json:"evidence,omitempty"`
	Remedy   string             `json:"remedy,omitempty"`
	Error    string             `json:"error,omitempty"`
	Started  time.Time          `json:"started"`
	Duration float64            `json:"duration_seconds"`

	sev Severity
}

// Sev returns the parsed severity, which the renderers and the exit-code
// aggregation use rather than re-parsing the string form.
func (r Result) Sev() Severity { return r.sev }

// builder accumulates a result while a check runs.
type builder struct {
	check   string
	target  string
	route   string
	started time.Time
	metrics map[string]float64
	ev      []string
}

func newBuilder(check, target, route string) *builder {
	return &builder{
		check:   check,
		target:  target,
		route:   route,
		started: time.Now(),
		metrics: map[string]float64{},
	}
}

func (b *builder) metric(name string, v float64) { b.metrics[name] = v }

func (b *builder) evidence(format string, args ...any) {
	b.ev = append(b.ev, fmt.Sprintf(format, args...))
}

// finish stamps a code onto the accumulated measurements.
func (b *builder) finish(c Code, summary string) Result {
	return b.finishAt(c, c.Default, summary)
}

// finishAt is used where one code covers outcomes of different weight, for
// example an MTU shortfall that is merely informational on one path and
// service-affecting on another.
func (b *builder) finishAt(c Code, sev Severity, summary string) Result {
	return Result{
		Check:    b.check,
		Target:   b.target,
		Route:    b.route,
		Code:     c.ID,
		Title:    c.Title,
		Severity: sev.String(),
		Summary:  summary,
		Metrics:  b.metrics,
		Evidence: b.ev,
		Started:  b.started,
		Duration: time.Since(b.started).Seconds(),
		sev:      sev,
	}
}

func (b *builder) remedy(r Result, remedy string) Result {
	r.Remedy = remedy
	return r
}

// fail reports that the check could not run. This is never a statement about
// the path.
func (b *builder) fail(err error) Result {
	r := b.finishAt(CodeProbeError, SevError, "check could not run")
	r.Error = err.Error()
	return r
}
