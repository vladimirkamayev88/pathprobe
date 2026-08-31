package report_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vladimirkamayev88/pathprobe/internal/probe"
	"github.com/vladimirkamayev88/pathprobe/internal/report"
)

func sampleReport() probe.Report {
	rep := probe.Report{
		Tool:    "pathprobe",
		Version: "test",
		Probe:   "msk-lb-01",
		Target:  "nl-01.example.net:8471",
		Label:   `msk"nl`,
		Route:   "direct",
		Started: time.Unix(1700000000, 0).UTC(),
	}
	rep.Results = []probe.Result{{
		Check:    "tcp",
		Target:   rep.Target,
		Route:    "direct",
		Code:     "PP-1001",
		Title:    "TCP reachable",
		Severity: "ok",
		Summary:  "10/10 connects",
		Metrics:  map[string]float64{"rtt_p50_ms": 42.5, "success_ratio": 1},
	}}
	rep.Verdict = "ok"
	return rep
}

// Every metric family needs exactly one HELP and one TYPE line; more than one
// makes Prometheus reject the whole scrape.
func TestPromEmitsOneHeaderPerFamily(t *testing.T) {
	a := sampleReport()
	b := sampleReport()
	b.Target = "fra-01.example.net:8471"

	var buf bytes.Buffer
	if err := report.WriteProm(&buf, []probe.Report{a, b}); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, line := range strings.Split(buf.String(), "\n") {
		if strings.HasPrefix(line, "# HELP ") || strings.HasPrefix(line, "# TYPE ") {
			fields := strings.Fields(line)
			counts[fields[1]+" "+fields[2]]++
		}
	}
	for key, n := range counts {
		if n != 1 {
			t.Errorf("%q appears %d times, want 1", key, n)
		}
	}
	if counts["HELP pathprobe_rtt_p50_ms"] != 1 {
		t.Errorf("rtt_p50_ms family missing its HELP line")
	}
}

// A label value containing a quote would otherwise terminate the label set and
// corrupt every series in the file.
func TestPromEscapesLabelValues(t *testing.T) {
	var buf bytes.Buffer
	if err := report.WriteProm(&buf, []probe.Report{sampleReport()}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `label="msk\"nl"`) {
		t.Errorf("quote in a label was not escaped:\n%s", buf.String())
	}
}

func TestPromCarriesSeverityAndMetrics(t *testing.T) {
	var buf bytes.Buffer
	if err := report.WriteProm(&buf, []probe.Report{sampleReport()}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		`pathprobe_check_severity{`,
		`check="tcp"`,
		`code="PP-1001"`,
		`pathprobe_rtt_p50_ms{`,
		` 42.5`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

// The textfile collector reads whatever it finds, so a partial write becomes a
// scrape full of missing series. The file must appear complete or not at all.
func TestWriteTextfileIsAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "pathprobe.prom")

	if err := report.WriteTextfile(path, []probe.Report{sampleReport()}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "pathprobe_check_severity") {
		t.Error("written file is missing its content")
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("temporary file %s was left behind", e.Name())
		}
	}
}

func TestParseFormatRejectsUnknown(t *testing.T) {
	if _, err := report.ParseFormat("yaml"); err == nil {
		t.Error("unknown format should be rejected")
	}
	for _, f := range report.Formats() {
		if _, err := report.ParseFormat(f); err != nil {
			t.Errorf("advertised format %q rejected: %v", f, err)
		}
	}
}

func TestTableRendersWithoutColorCodes(t *testing.T) {
	var buf bytes.Buffer
	err := report.Write(&buf, sampleReport(), report.Options{Format: report.FormatTable, Color: false})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "\033[") {
		t.Error("colour disabled but escape sequences were emitted")
	}
	if !strings.Contains(buf.String(), "PP-1001") {
		t.Error("table is missing the finding code")
	}
}
