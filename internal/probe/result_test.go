package probe

import "testing"

func TestParseSeverityRoundTrip(t *testing.T) {
	for _, sev := range []Severity{SevOK, SevDegraded, SevImpaired, SevBlocked, SevError} {
		got, err := ParseSeverity(sev.String())
		if err != nil {
			t.Fatalf("ParseSeverity(%q): %v", sev.String(), err)
		}
		if got != sev {
			t.Fatalf("ParseSeverity(%q) = %v, want %v", sev.String(), got, sev)
		}
	}
}

func TestParseSeverityIsForgivingAboutCase(t *testing.T) {
	got, err := ParseSeverity("  Impaired ")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != SevImpaired {
		t.Fatalf("got %v, want %v", got, SevImpaired)
	}
}

func TestParseSeverityRejectsUnknown(t *testing.T) {
	// A misspelled threshold must not silently become "ok", which would turn
	// every verdict into a successful exit.
	if _, err := ParseSeverity("degrade"); err == nil {
		t.Fatal("want an error for an unknown severity name")
	}
}
