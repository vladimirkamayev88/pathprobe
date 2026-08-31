// Package report renders a probe report for the three audiences that read one:
// a person at a terminal, a monitoring system, and whatever consumes JSON.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/vladimirkamayev88/pathprobe/internal/probe"
)

// Format selects a renderer.
type Format string

const (
	FormatTable Format = "table"
	FormatJSON  Format = "json"
	FormatProm  Format = "prom"
)

// Formats lists the supported values for help text and validation.
func Formats() []string { return []string{"table", "json", "prom"} }

// ParseFormat validates a --format value.
func ParseFormat(s string) (Format, error) {
	switch Format(s) {
	case FormatTable, FormatJSON, FormatProm:
		return Format(s), nil
	default:
		return "", fmt.Errorf("unknown format %q; want one of %v", s, Formats())
	}
}

// Options control rendering.
type Options struct {
	Format  Format
	Color   bool
	Verbose bool
}

// Write renders one report.
func Write(w io.Writer, r probe.Report, o Options) error {
	switch o.Format {
	case FormatJSON:
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	case FormatProm:
		return WriteProm(w, []probe.Report{r})
	default:
		return WriteTable(w, r, o)
	}
}

// WriteTextfile writes Prometheus exposition to path via a temporary file and
// a rename.
//
// The rename is the point: node_exporter's textfile collector reads whatever it
// finds, and a half-written file becomes a scrape full of missing series and a
// pile of spurious alerts. Renaming into place means a scrape sees either the
// previous run or this one, never a partial one.
func WriteTextfile(path string, reports []probe.Report) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if err := WriteProm(f, reports); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
