// Package agent implements the far-end responder.
//
// The agent exists so that measuring a path costs one binary and one systemd
// unit instead of a web server, a certificate and a DNS record. It also does
// something a borrowed public endpoint cannot: it reports what it actually
// received. Knowing that the server saw a 1420-byte datagram, or saw a
// ClientHello carrying a particular SNI, is what separates "blocked on the way
// out" from "the reply never came back" -- a distinction no amount of probing
// from one side can make.
package agent

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/vladimirkamayev88/pathprobe/internal/proto"
	"github.com/vladimirkamayev88/pathprobe/internal/version"
)

// Config configures a running agent.
type Config struct {
	// Listen is the host:port for the TCP control channel and the UDP
	// MTU responder.
	Listen string
	// TLSListen optionally serves an ephemeral self-signed TLS endpoint used
	// by the tls check. Empty disables it.
	TLSListen string
	// Token authenticates probes. Required.
	Token []byte
	// MaxConns bounds concurrent control connections.
	MaxConns int
	// Logger receives operational messages. Required.
	Logger *log.Logger
	// Ready, when set, is called once every listener is bound, with the
	// addresses actually in use. Listening on :0 is then usable rather than
	// racy, which is what lets the integration tests run the real agent
	// against the real probe instead of a mock of either.
	Ready func(control, udp, tlsAddr net.Addr)
}

const (
	controlIdleTimeout = 2 * time.Minute
	transferTimeout    = 10 * time.Minute
	defaultMaxConns    = 64
)

// Run serves until ctx is cancelled. It returns the first fatal listener error.
func Run(ctx context.Context, cfg Config) error {
	if len(cfg.Token) == 0 {
		return errors.New("agent: token is required")
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = defaultMaxConns
	}
	if cfg.Logger == nil {
		return errors.New("agent: logger is required")
	}

	var lc net.ListenConfig
	tcpLn, err := lc.Listen(ctx, "tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("agent: listen tcp %s: %w", cfg.Listen, err)
	}
	// The control channel and the MTU responder are documented as sharing one
	// port number, and probes rely on that. With an explicit port they do; with
	// port 0 the kernel would hand out two different ones and the UDP side
	// would silently answer nothing, so the TCP port is carried across.
	udpAddr := cfg.Listen
	if host, port, splitErr := net.SplitHostPort(cfg.Listen); splitErr == nil && port == "0" {
		if _, actual, aerr := net.SplitHostPort(tcpLn.Addr().String()); aerr == nil {
			udpAddr = net.JoinHostPort(host, actual)
		}
	}
	udpLn, err := lc.ListenPacket(ctx, "udp", udpAddr)
	if err != nil {
		tcpLn.Close()
		return fmt.Errorf("agent: listen udp %s: %w", udpAddr, err)
	}

	a := &Agent{cfg: cfg, sem: make(chan struct{}, cfg.MaxConns), limits: newLimiter()}
	a.filler = make([]byte, 64<<10)
	if _, err := rand.Read(a.filler); err != nil {
		tcpLn.Close()
		udpLn.Close()
		return fmt.Errorf("agent: seed payload: %w", err)
	}

	cfg.Logger.Printf("%s listening on tcp/udp %s", version.String(), tcpLn.Addr())

	errc := make(chan error, 3)
	var wg sync.WaitGroup

	wg.Add(2)
	go func() { defer wg.Done(); errc <- a.serveControl(ctx, tcpLn) }()
	go func() { defer wg.Done(); errc <- a.serveUDP(ctx, udpLn) }()

	var tlsLn net.Listener
	if cfg.TLSListen != "" {
		tlsCfg, err := ephemeralTLSConfig()
		if err != nil {
			tcpLn.Close()
			udpLn.Close()
			return fmt.Errorf("agent: build TLS endpoint: %w", err)
		}
		tlsLn, err = tls.Listen("tcp", cfg.TLSListen, tlsCfg)
		if err != nil {
			tcpLn.Close()
			udpLn.Close()
			return fmt.Errorf("agent: listen tls %s: %w", cfg.TLSListen, err)
		}
		cfg.Logger.Printf("TLS reflector listening on %s (ephemeral self-signed certificate)", tlsLn.Addr())
		wg.Add(1)
		go func() { defer wg.Done(); errc <- a.serveTLS(ctx, tlsLn) }()
	}

	if cfg.Ready != nil {
		var tlsAddr net.Addr
		if tlsLn != nil {
			tlsAddr = tlsLn.Addr()
		}
		cfg.Ready(tcpLn.Addr(), udpLn.LocalAddr(), tlsAddr)
	}

	<-ctx.Done()
	tcpLn.Close()
	udpLn.Close()
	if tlsLn != nil {
		tlsLn.Close()
	}
	wg.Wait()
	close(errc)
	for err := range errc {
		if err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, context.Canceled) {
			return err
		}
	}
	return nil
}

// Agent holds the state shared by the listeners.
type Agent struct {
	cfg    Config
	sem    chan struct{}
	limits *limiter
	// filler is incompressible payload reused for every SOURCE/BURST/ECHO, so
	// throughput numbers are not distorted by a middlebox compressing zeros.
	filler []byte
}

func (a *Agent) serveControl(ctx context.Context, ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		select {
		case a.sem <- struct{}{}:
		default:
			// Refuse rather than queue: a probe that cannot be served now
			// should see a clean close, not a stall it would misread as loss.
			conn.Close()
			continue
		}
		go func() {
			defer func() { <-a.sem; conn.Close() }()
			if err := a.handleControl(ctx, conn); err != nil && !isBenign(err) {
				a.cfg.Logger.Printf("control %s: %v", conn.RemoteAddr(), err)
			}
		}()
	}
}

func (a *Agent) handleControl(ctx context.Context, conn net.Conn) error {
	_ = conn.SetDeadline(time.Now().Add(controlIdleTimeout))

	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("nonce: %w", err)
	}
	w := bufio.NewWriter(conn)
	fmt.Fprintf(w, "%s %s %s\n", proto.Version, proto.RespChallenge, hex.EncodeToString(nonce))
	if err := w.Flush(); err != nil {
		return err
	}

	r := bufio.NewReaderSize(conn, 512)
	line, err := readLine(r)
	if err != nil {
		return err
	}
	fields := strings.Fields(line)
	if len(fields) != 2 || fields[0] != proto.CmdAuth ||
		!authOK(a.cfg.Token, nonce, fields[1]) {
		fmt.Fprintf(w, "%s auth\n", proto.RespErr)
		_ = w.Flush()
		return fmt.Errorf("authentication failed for %s", conn.RemoteAddr())
	}

	mtu := localMTU(conn.LocalAddr())
	fmt.Fprintf(w, "%s version=%s caps=sink,source,echo,burst,ping mtu=%d\n",
		proto.RespOK, version.Version, mtu)
	if err := w.Flush(); err != nil {
		return err
	}

	for {
		_ = conn.SetDeadline(time.Now().Add(controlIdleTimeout))
		line, err := readLine(r)
		if err != nil {
			return err
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case proto.CmdPing:
			fmt.Fprintf(w, "%s %d\n", proto.RespPong, time.Now().UnixNano())
			if err := w.Flush(); err != nil {
				return err
			}
		case proto.CmdBye:
			fmt.Fprintf(w, "%s\n", proto.CmdBye)
			return w.Flush()
		case proto.CmdSink:
			if err := a.doSink(conn, r, w, fields); err != nil {
				return err
			}
		case proto.CmdSource, proto.CmdBurst:
			if err := a.doSource(conn, w, fields); err != nil {
				return err
			}
		case proto.CmdEcho:
			if err := a.doEcho(conn, r, w, fields); err != nil {
				return err
			}
		default:
			fmt.Fprintf(w, "%s unknown command %q\n", proto.RespErr, fields[0])
			if err := w.Flush(); err != nil {
				return err
			}
		}
	}
}

// doSink reads n bytes from the probe and reports how many arrived and how
// long they took. The probe uses this for upstream throughput.
func (a *Agent) doSink(conn net.Conn, r *bufio.Reader, w *bufio.Writer, fields []string) error {
	n, err := transferSize(fields, 1)
	if err != nil {
		return replyErr(w, err)
	}
	fmt.Fprintf(w, "%s\n", proto.RespGo)
	if err := w.Flush(); err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(transferTimeout))
	start := time.Now()
	got, copyErr := io.CopyN(io.Discard, r, n)
	elapsed := time.Since(start)
	// Report what arrived even on a short read: a truncated upload is a
	// measurement, not an error to swallow.
	fmt.Fprintf(w, "%s %d %d\n", proto.RespRecv, got, elapsed.Microseconds())
	if err := w.Flush(); err != nil {
		return err
	}
	if copyErr != nil && !errors.Is(copyErr, io.EOF) {
		return fmt.Errorf("sink after %d bytes: %w", got, copyErr)
	}
	return nil
}

// doSource writes n bytes to the probe. SOURCE paces nothing and writes in
// chunk-sized pieces; BURST ignores the chunk and pushes everything at once,
// which is what forces a run of full-MSS segments onto the path.
func (a *Agent) doSource(conn net.Conn, w *bufio.Writer, fields []string) error {
	n, err := transferSize(fields, 1)
	if err != nil {
		return replyErr(w, err)
	}
	chunk := len(a.filler)
	if fields[0] == proto.CmdBurst {
		chunk = int(n)
	} else if len(fields) > 2 {
		c, err := strconv.Atoi(fields[2])
		if err != nil || c <= 0 {
			return replyErr(w, fmt.Errorf("bad chunk size %q", fields[2]))
		}
		chunk = c
	}
	fmt.Fprintf(w, "%s\n", proto.RespGo)
	if err := w.Flush(); err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(transferTimeout))
	return a.writeN(conn, n, chunk)
}

func (a *Agent) writeN(conn net.Conn, n int64, chunk int) error {
	if chunk > len(a.filler) {
		// Assemble a larger buffer once rather than per write, but never
		// beyond the transfer itself.
		buf := make([]byte, chunk)
		for off := 0; off < chunk; off += len(a.filler) {
			copy(buf[off:], a.filler)
		}
		return writeAll(conn, buf, n)
	}
	return writeAll(conn, a.filler[:chunk], n)
}

func writeAll(conn net.Conn, buf []byte, n int64) error {
	for n > 0 {
		b := buf
		if int64(len(b)) > n {
			b = b[:n]
		}
		written, err := conn.Write(b)
		if err != nil {
			return err
		}
		n -= int64(written)
	}
	return nil
}

// doEcho mirrors n bytes back. Round-tripping the same payload exercises both
// directions of the path within one flow.
func (a *Agent) doEcho(conn net.Conn, r *bufio.Reader, w *bufio.Writer, fields []string) error {
	n, err := transferSize(fields, 1)
	if err != nil {
		return replyErr(w, err)
	}
	fmt.Fprintf(w, "%s\n", proto.RespGo)
	if err := w.Flush(); err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(transferTimeout))
	_, err = io.CopyN(conn, r, n)
	return err
}

func transferSize(fields []string, idx int) (int64, error) {
	if len(fields) <= idx {
		return 0, fmt.Errorf("%s needs a byte count", fields[0])
	}
	n, err := strconv.ParseInt(fields[idx], 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("bad byte count %q", fields[idx])
	}
	if n > proto.MaxTransfer {
		return 0, fmt.Errorf("byte count %d exceeds limit %d", n, proto.MaxTransfer)
	}
	return n, nil
}

func replyErr(w *bufio.Writer, err error) error {
	fmt.Fprintf(w, "%s %s\n", proto.RespErr, err.Error())
	return w.Flush()
}

func readLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func authOK(token, nonce []byte, got string) bool {
	raw, err := hex.DecodeString(got)
	if err != nil {
		return false
	}
	want := proto.Challenge(token, nonce)
	if len(raw) != len(want) {
		return false
	}
	var diff byte
	for i := range want {
		diff |= want[i] ^ raw[i]
	}
	return diff == 0
}

// isBenign filters the ways a probe normally goes away. A throughput run stops
// when its window expires, not when the transfer completes, so a probe walking
// off mid-stream is routine and must not fill the agent's log.
func isBenign(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, context.Canceled) || errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNRESET)
}

// localMTU reports the MTU of the interface holding a local address, or 0 when
// it cannot be determined. It is advisory: the probe compares it against what
// the path actually accepts.
func localMTU(addr net.Addr) int {
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return 0
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsUnspecified() {
		return 0
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return 0
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
				return iface.MTU
			}
		}
	}
	return 0
}

func ephemeralTLSConfig() (*tls.Config, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "pathprobe-agent"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS12,
	}, nil
}

// serveTLS answers a completed handshake with one line naming the SNI the
// server observed.
//
// This is the point of the reflector. A handshake that completes only proves
// something answered; a server echoing back the SNI it parsed proves that this
// specific ClientHello crossed the whole path intact. When a probe sees a reset
// for one SNI and this line for another, the filtering is located, not guessed.
func (a *Agent) serveTLS(ctx context.Context, ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
			tc, ok := conn.(*tls.Conn)
			if !ok {
				return
			}
			if err := tc.HandshakeContext(ctx); err != nil {
				return
			}
			st := tc.ConnectionState()
			fmt.Fprintf(conn, "%s TLS sni=%q version=0x%04x cipher=0x%04x\n",
				proto.Version, st.ServerName, st.Version, st.CipherSuite)
		}()
	}
}
