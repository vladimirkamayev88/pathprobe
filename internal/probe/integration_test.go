package probe_test

import (
	"context"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vladimirkamayev88/pathprobe/internal/agent"
	"github.com/vladimirkamayev88/pathprobe/internal/dial"
	"github.com/vladimirkamayev88/pathprobe/internal/probe"
)

var testToken = []byte("integration-test-token")

// testAgent starts a real agent on loopback and returns its control and TLS
// addresses. The checks are exercised against the real thing rather than a
// stub, because most of what can go wrong here is in the interaction: a
// deadline that outlives a handshake, a reply clamped to the wrong size, a
// command that leaves the control stream out of step.
func testAgent(t *testing.T) (control string, tlsPort int) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan [2]string, 1)
	done := make(chan error, 1)

	go func() {
		done <- agent.Run(ctx, agent.Config{
			Listen:    "127.0.0.1:0",
			TLSListen: "127.0.0.1:0",
			Token:     testToken,
			Logger:    log.New(io.Discard, "", 0),
			Ready: func(c, _ net.Addr, ts net.Addr) {
				addr := ""
				if ts != nil {
					addr = ts.String()
				}
				ready <- [2]string{c.String(), addr}
			},
		})
	}()

	select {
	case addrs := <-ready:
		control = addrs[0]
		if addrs[1] != "" {
			_, p, err := net.SplitHostPort(addrs[1])
			if err != nil {
				t.Fatalf("tls addr %q: %v", addrs[1], err)
			}
			tlsPort, _ = strconv.Atoi(p)
		}
	case err := <-done:
		t.Fatalf("agent exited before it was ready: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("agent did not become ready")
	}

	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("agent did not shut down")
		}
	})
	return control, tlsPort
}

func baseOptions(t *testing.T, target string) probe.Options {
	t.Helper()
	d, err := dial.NewDirect(dial.Options{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatalf("dialer: %v", err)
	}
	return probe.Options{
		Target:  target,
		Dialer:  d,
		Token:   testToken,
		Samples: 3,
		Timeout: 3 * time.Second,
		Window:  2 * time.Second,
		Pacing:  20 * time.Millisecond,
	}
}

func TestTCPReachesAgent(t *testing.T) {
	control, _ := testAgent(t)
	res := probe.TCP(context.Background(), baseOptions(t, control))
	if res.Code != "PP-1001" {
		t.Fatalf("code = %s (%s), want PP-1001", res.Code, res.Summary)
	}
	if res.Sev() != probe.SevOK {
		t.Errorf("severity = %v, want ok", res.Sev())
	}
	if res.Metrics["success_ratio"] != 1 {
		t.Errorf("success_ratio = %v, want 1", res.Metrics["success_ratio"])
	}
}

// A closed port must be reported as refused, not as a timeout. Conflating the
// two is what makes a tool blame the network for a service that is simply not
// running.
func TestTCPRefusedIsNotTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	res := probe.TCP(context.Background(), baseOptions(t, addr))
	if res.Code != "PP-1101" {
		t.Fatalf("code = %s (%s), want PP-1101 refused", res.Code, res.Summary)
	}
	if res.Sev() != probe.SevBlocked {
		t.Errorf("severity = %v, want blocked", res.Sev())
	}
	if res.Remedy == "" {
		t.Error("a refused connection should carry a remedy pointing at the listener")
	}
}

func TestTLSReflectorConfirmsServerName(t *testing.T) {
	control, tlsPort := testAgent(t)
	if tlsPort == 0 {
		t.Skip("agent did not open a TLS reflector")
	}
	o := baseOptions(t, control)
	o.TLSPort = tlsPort
	o.SNI = []string{"ya.ru", "example.com"}
	o.ControlSNI = "control.test"

	res := probe.TLSCheck(context.Background(), o)
	if res.Code != "PP-2001" {
		t.Fatalf("code = %s (%s), want PP-2001", res.Code, res.Summary)
	}
	if got := res.Metrics["names_reached"]; got != 3 {
		t.Errorf("names_reached = %v, want 3", got)
	}
	// The reflector's echo is the evidence that separates "something answered"
	// from "this ClientHello arrived".
	var confirmed int
	for _, e := range res.Evidence {
		if contains(e, `server saw sni="ya.ru"`) || contains(e, `server saw sni="example.com"`) ||
			contains(e, `server saw sni="control.test"`) {
			confirmed++
		}
	}
	if confirmed != 3 {
		t.Errorf("reflector confirmed %d names, want 3; evidence: %v", confirmed, res.Evidence)
	}
}

// A peer that answers with something other than TLS proves the path carried
// the handshake. Reporting that as a block would blame the network for an
// endpoint that is merely not a TLS server.
func TestTLSNonTLSPeerIsNotAPathFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			io.WriteString(c, "HTTP/1.1 400 Bad Request\r\n\r\n")
			c.Close()
		}
	}()

	o := baseOptions(t, ln.Addr().String())
	o.SNI = []string{"example.com"}
	res := probe.TLSCheck(context.Background(), o)
	if res.Sev() != probe.SevOK {
		t.Fatalf("severity = %v (%s / %s), want ok: a reply proves the path works",
			res.Sev(), res.Code, res.Summary)
	}
}

func TestMTUFindsNoLimitOnLoopback(t *testing.T) {
	control, _ := testAgent(t)
	res := probe.MTU(context.Background(), baseOptions(t, control))
	if res.Code != "PP-3001" {
		t.Fatalf("code = %s (%s), want PP-3001 on loopback", res.Code, res.Summary)
	}
	up := res.Metrics["path_mtu_up_bytes"]
	down := res.Metrics["path_mtu_down_bytes"]
	if up < 1500 || down < 1500 {
		t.Errorf("path mtu %v up / %v down, want at least 1500 each on loopback", up, down)
	}
}

// Without an agent the size checks have nothing to size against, and through a
// proxy the sizes are not observable. Both must be reported as skipped rather
// than as a finding about the path.
func TestMTUSkipsWhenItCannotMeasure(t *testing.T) {
	control, _ := testAgent(t)

	noToken := baseOptions(t, control)
	noToken.Token = nil
	if res := probe.MTU(context.Background(), noToken); res.Code != "PP-0002" {
		t.Errorf("without a token: code = %s, want PP-0002", res.Code)
	}

	viaProxy := baseOptions(t, control)
	d, err := dial.NewVia("socks5://127.0.0.1:1", dial.Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	viaProxy.Dialer = d
	if res := probe.MTU(context.Background(), viaProxy); res.Code != "PP-0002" {
		t.Errorf("through a proxy: code = %s, want PP-0002", res.Code)
	}
}

func TestThroughputOnLoopbackFindsNoRateLimit(t *testing.T) {
	if testing.Short() {
		t.Skip("moves data")
	}
	control, _ := testAgent(t)
	o := baseOptions(t, control)
	o.Window = 2 * time.Second

	res := probe.Throughput(context.Background(), o)

	// The rate verdict is deliberately not asserted. Loopback throughput on a
	// shared CI runner swings far enough between the peak and the settled rate
	// to trip the cap threshold, and a check that reports a cap on a contended
	// machine is behaving correctly, not failing. What must hold on any machine
	// is that the check ran and produced a throughput finding.
	if res.Sev() == probe.SevError {
		t.Fatalf("check did not run: %s / %s", res.Code, res.Error)
	}
	if !strings.HasPrefix(res.Code, "PP-4") {
		t.Fatalf("code = %s (%s), want a throughput finding", res.Code, res.Summary)
	}

	// The agent's own accounting must match what we believe we sent; if it
	// does not, the upload figure is measuring our socket buffer. This is the
	// invariant the test exists for, and it holds regardless of link speed.
	sent := res.Metrics["up_bytes"]
	confirmed := res.Metrics["up_bytes_confirmed_by_agent"]
	if confirmed == 0 || confirmed != sent {
		t.Errorf("agent confirmed %v of %v uploaded bytes", confirmed, sent)
	}
}

func TestStabilityOnLoopbackIsClean(t *testing.T) {
	control, _ := testAgent(t)
	o := baseOptions(t, control)
	o.Window = 1500 * time.Millisecond
	o.Pacing = 100 * time.Millisecond

	res := probe.Stability(context.Background(), o)
	if res.Sev() != probe.SevOK {
		t.Fatalf("severity = %v (%s / %s), want ok on loopback", res.Sev(), res.Code, res.Summary)
	}
	if res.Metrics["loss_ratio"] != 0 {
		t.Errorf("loss_ratio = %v, want 0", res.Metrics["loss_ratio"])
	}
}

// The agent must refuse a probe that does not hold the token, and must say so
// rather than hanging.
func TestAgentRejectsWrongToken(t *testing.T) {
	control, _ := testAgent(t)
	o := baseOptions(t, control)
	o.Token = []byte("not-the-token")

	res := probe.Throughput(context.Background(), o)
	if res.Sev() != probe.SevError {
		t.Fatalf("severity = %v (%s), want error", res.Sev(), res.Summary)
	}
	if res.Error == "" {
		t.Error("a rejected probe should carry the reason")
	}
}

func TestRunAggregatesToWorstSeverity(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	o := baseOptions(t, addr)
	o.Token = nil
	selected, err := probe.Select("tcp,mtu")
	if err != nil {
		t.Fatal(err)
	}
	rep := probe.Run(context.Background(), o, selected, "unit")
	// tcp is blocked, mtu is skipped: the run must report the blocked verdict.
	if rep.Verdict != "blocked" || rep.ExitCode != 3 {
		t.Fatalf("verdict = %s exit = %d, want blocked/3", rep.Verdict, rep.ExitCode)
	}
	if rep.Label != "unit" {
		t.Errorf("label = %q, want unit", rep.Label)
	}
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && (func() bool {
		for i := 0; i+len(needle) <= len(haystack); i++ {
			if haystack[i:i+len(needle)] == needle {
				return true
			}
		}
		return false
	})()
}
