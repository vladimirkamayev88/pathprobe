package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "watch.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestConfigAppliesDefaults(t *testing.T) {
	path := writeConfig(t, `{
      "interval": "5m",
      "defaults": {"token_file": "/etc/pathprobe/token", "checks": "tcp,tls", "window": "30s"},
      "targets": [
        {"label": "a", "target": "a.example:8471"},
        {"label": "b", "target": "b.example:8471", "checks": "tcp", "window": "10s"}
      ]
    }`)
	cfg, err := loadWatchConfig(path)
	if err != nil {
		t.Fatal(err)
	}

	a := cfg.Defaults.merge(cfg.Targets[0])
	if a.Checks != "tcp,tls" || a.TokenFile != "/etc/pathprobe/token" || a.Window != "30s" {
		t.Errorf("defaults not applied: %+v", a)
	}
	b := cfg.Defaults.merge(cfg.Targets[1])
	if b.Checks != "tcp" || b.Window != "10s" {
		t.Errorf("override not applied: %+v", b)
	}
	if b.TokenFile != "/etc/pathprobe/token" {
		t.Errorf("override dropped an inherited default: %+v", b)
	}
}

// A typo that silently disables a check is worse than a config that refuses to
// load, so unknown fields are rejected.
func TestConfigRejectsUnknownFields(t *testing.T) {
	path := writeConfig(t, `{"targets": [{"target": "a:1", "chekcs": "tcp"}]}`)
	if _, err := loadWatchConfig(path); err == nil {
		t.Fatal("a misspelled field should fail the load")
	}
}

func TestConfigRequiresAnAddress(t *testing.T) {
	path := writeConfig(t, `{"targets": [{"label": "nameless"}]}`)
	if _, err := loadWatchConfig(path); err == nil {
		t.Fatal("a target without an address should fail the load")
	}
}

func TestConfigConvertsDurations(t *testing.T) {
	tc := targetConfig{Target: "a:1", Window: "45s", Timeout: "2s", Pacing: "1s"}
	pf, err := tc.toFlags()
	if err != nil {
		t.Fatal(err)
	}
	if pf.window != 45*time.Second || pf.timeout != 2*time.Second || pf.pacing != time.Second {
		t.Errorf("durations = %v/%v/%v", pf.window, pf.timeout, pf.pacing)
	}
	if pf.samples != 10 {
		t.Errorf("samples = %d, want the default of 10", pf.samples)
	}

	bad := targetConfig{Target: "a:1", Window: "45 seconds"}
	if _, err := bad.toFlags(); err == nil {
		t.Error("an unparseable duration should fail rather than fall back to a default")
	}
}

// The token must be readable from a file and from the environment, because a
// scheduled job should not carry a secret on a command line every user on the
// box can read out of /proc.
func TestTokenResolutionPrefersFileThenEnv(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token")
	if err := os.WriteFile(path, []byte("  from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	pf := probeFlags{tokenFile: path, token: "from-flag"}
	t.Setenv(tokenEnv, "from-env")
	got, err := pf.resolveToken()
	if err != nil || string(got) != "from-file" {
		t.Fatalf("token = %q err %v, want from-file", got, err)
	}

	pf = probeFlags{token: "from-flag"}
	got, _ = pf.resolveToken()
	if string(got) != "from-env" {
		t.Errorf("token = %q, want from-env", got)
	}

	t.Setenv(tokenEnv, "")
	got, _ = pf.resolveToken()
	if string(got) != "from-flag" {
		t.Errorf("token = %q, want from-flag", got)
	}

	pf = probeFlags{}
	if got, _ := pf.resolveToken(); len(got) != 0 {
		t.Errorf("token = %q, want empty when nothing is configured", got)
	}
}
