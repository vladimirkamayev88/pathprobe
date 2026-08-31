package report

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/vladimirkamayev88/pathprobe/internal/probe"
)

const (
	ansiReset  = "\033[0m"
	ansiDim    = "\033[2m"
	ansiBold   = "\033[1m"
	ansiGreen  = "\033[32m"
	ansiYellow = "\033[33m"
	ansiOrange = "\033[38;5;208m"
	ansiRed    = "\033[31m"
	ansiPurple = "\033[35m"
)

type painter struct{ on bool }

func (p painter) wrap(code, s string) string {
	if !p.on {
		return s
	}
	return code + s + ansiReset
}

func (p painter) severity(sev string) string {
	switch sev {
	case "ok":
		return p.wrap(ansiGreen, sev)
	case "degraded":
		return p.wrap(ansiYellow, sev)
	case "impaired":
		return p.wrap(ansiOrange, sev)
	case "blocked":
		return p.wrap(ansiRed, sev)
	default:
		return p.wrap(ansiPurple, sev)
	}
}

// WriteTable renders the human-facing view: a summary table, then the reasoning
// behind anything that is not fine.
//
// Findings carry their evidence because the person reading this at 3am did not
// run the probe and has no reason to take its word for anything. A verdict of
// "impaired" is an opinion; the packet sizes that produced it are not.
func WriteTable(w io.Writer, r probe.Report, o Options) error {
	p := painter{on: o.Color}

	fmt.Fprintf(w, "%s  target %s  route %s  from %s  %s\n",
		p.wrap(ansiBold, "pathprobe"),
		p.wrap(ansiBold, r.Target),
		r.Route,
		orUnknown(r.Probe),
		r.Started.Format(time.RFC3339))
	if r.Label != "" {
		fmt.Fprintf(w, "%s\n", p.wrap(ansiDim, "label: "+r.Label))
	}
	fmt.Fprintln(w)

	rows := make([][]string, 0, len(r.Results))
	for _, res := range r.Results {
		rows = append(rows, []string{res.Check, res.Severity, res.Code, res.Summary})
	}
	widths := columnWidths([]string{"CHECK", "VERDICT", "CODE", "SUMMARY"}, rows, []int{0, 0, 0, 110})

	fmt.Fprintln(w, p.wrap(ansiDim, pad("CHECK", widths[0])+"  "+pad("VERDICT", widths[1])+"  "+
		pad("CODE", widths[2])+"  SUMMARY"))
	for _, res := range r.Results {
		fmt.Fprintf(w, "%s  %s  %s  %s\n",
			pad(res.Check, widths[0]),
			padColored(p.severity(res.Severity), res.Severity, widths[1]),
			pad(res.Code, widths[2]),
			truncate(res.Summary, 110))
	}

	fmt.Fprintln(w)
	fmt.Fprintf(w, "%s %s (exit %d)\n",
		p.wrap(ansiBold, "VERDICT"),
		p.severity(r.Verdict),
		r.ExitCode)
	fmt.Fprintf(w, "%s\n", p.wrap(ansiDim, fmt.Sprintf("completed in %.1fs", r.Duration)))

	for _, res := range r.Results {
		show := o.Verbose || res.Sev() != probe.SevOK
		if !show || (len(res.Evidence) == 0 && res.Remedy == "" && res.Error == "") {
			continue
		}
		fmt.Fprintln(w)
		fmt.Fprintf(w, "%s  %s  %s\n",
			p.wrap(ansiBold, strings.ToUpper(res.Check)),
			p.severity(res.Severity),
			p.wrap(ansiDim, res.Code+" "+res.Title))
		if res.Error != "" {
			fmt.Fprintf(w, "  error: %s\n", res.Error)
		}
		for _, e := range res.Evidence {
			fmt.Fprintf(w, "  %s\n", e)
		}
		if res.Remedy != "" {
			fmt.Fprintf(w, "  %s %s\n", p.wrap(ansiBold, "next:"), wrapText(res.Remedy, 92, "        "))
		}
	}
	return nil
}

func columnWidths(headers []string, rows [][]string, caps []int) []int {
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = len(h)
	}
	for _, row := range rows {
		for i, cell := range row {
			if i < len(widths) && len(cell) > widths[i] {
				widths[i] = len(cell)
			}
		}
	}
	for i := range widths {
		if i < len(caps) && caps[i] > 0 && widths[i] > caps[i] {
			widths[i] = caps[i]
		}
	}
	return widths
}

func pad(s string, w int) string {
	if len(s) >= w {
		return s
	}
	return s + strings.Repeat(" ", w-len(s))
}

// padColored pads based on the uncoloured text, so escape sequences do not
// count toward column width.
func padColored(colored, plain string, w int) string {
	if len(plain) >= w {
		return colored
	}
	return colored + strings.Repeat(" ", w-len(plain))
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}

func wrapText(s string, width int, indent string) string {
	words := strings.Fields(s)
	if len(words) == 0 {
		return ""
	}
	var b strings.Builder
	lineLen := 0
	for i, word := range words {
		if lineLen > 0 && lineLen+1+len(word) > width {
			b.WriteString("\n" + indent)
			lineLen = 0
		} else if i > 0 {
			b.WriteString(" ")
			lineLen++
		}
		b.WriteString(word)
		lineLen += len(word)
	}
	return b.String()
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}
