package dial_test

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/vladimirkamayev88/pathprobe/internal/dial"
)

// socksServer is a minimal RFC 1928 CONNECT proxy, enough to prove the client
// speaks the protocol correctly against something that is not itself.
type socksServer struct {
	ln       net.Listener
	requireA bool   // demand username/password
	user     string //
	pass     string //
	failWith byte   // non-zero: reply this code instead of connecting
	lastHost string // target the last client asked for
}

func newSocksServer(t *testing.T, s *socksServer) *socksServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.ln = ln
	go s.serve()
	t.Cleanup(func() { ln.Close() })
	return s
}

func (s *socksServer) addr() string { return s.ln.Addr().String() }

func (s *socksServer) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

func (s *socksServer) handle(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	var head [2]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if s.requireA {
		if _, err := c.Write([]byte{0x05, 0x02}); err != nil {
			return
		}
		var ver [1]byte
		if _, err := io.ReadFull(c, ver[:]); err != nil {
			return
		}
		user, err := readPascal(c)
		if err != nil {
			return
		}
		pass, err := readPascal(c)
		if err != nil {
			return
		}
		if user != s.user || pass != s.pass {
			c.Write([]byte{0x01, 0x01})
			return
		}
		if _, err := c.Write([]byte{0x01, 0x00}); err != nil {
			return
		}
	} else {
		if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		b := make([]byte, 4)
		io.ReadFull(c, b)
		host = net.IP(b).String()
	case 0x03:
		var l [1]byte
		io.ReadFull(c, l[:])
		b := make([]byte, l[0])
		io.ReadFull(c, b)
		host = string(b)
	case 0x04:
		b := make([]byte, 16)
		io.ReadFull(c, b)
		host = net.IP(b).String()
	}
	var pb [2]byte
	io.ReadFull(c, pb[:])
	target := net.JoinHostPort(host, itoa(int(binary.BigEndian.Uint16(pb[:]))))
	s.lastHost = target

	if s.failWith != 0 {
		c.Write(append([]byte{0x05, s.failWith, 0x00, 0x01}, 0, 0, 0, 0, 0, 0))
		return
	}
	up, err := net.DialTimeout("tcp", target, 3*time.Second)
	if err != nil {
		c.Write(append([]byte{0x05, 0x04, 0x00, 0x01}, 0, 0, 0, 0, 0, 0))
		return
	}
	defer up.Close()
	if _, err := c.Write(append([]byte{0x05, 0x00, 0x00, 0x01}, 0, 0, 0, 0, 0, 0)); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	go io.Copy(up, c)
	io.Copy(c, up)
}

func readPascal(r io.Reader) (string, error) {
	var l [1]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return "", err
	}
	b := make([]byte, l[0])
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	return string(b), nil
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var buf [8]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

// echoServer is the thing on the far side of the proxy.
func echoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return ln.Addr().String()
}

func TestSocks5CarriesData(t *testing.T) {
	proxy := newSocksServer(t, &socksServer{})
	echo := echoServer(t)

	d, err := dial.NewVia("socks5://"+proxy.addr(), dial.Options{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if d.Direct() {
		t.Error("a proxied dialer must not report itself as direct; the size checks rely on that")
	}
	conn, err := d.DialContext(context.Background(), "tcp", echo)
	if err != nil {
		t.Fatalf("dial through proxy: %v", err)
	}
	defer conn.Close()

	// The bound-address drain has to be exact: one byte off and the payload
	// starts mid-frame.
	if _, err := conn.Write([]byte("pathprobe")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 9)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read back: %v", err)
	}
	if string(buf) != "pathprobe" {
		t.Errorf("echoed %q, want %q", buf, "pathprobe")
	}
}

// Names must be handed to the proxy unresolved. Resolving locally would move
// DNS off the tunnel and quietly measure a different path than the one asked
// for.
func TestSocks5SendsHostnameToProxy(t *testing.T) {
	proxy := newSocksServer(t, &socksServer{failWith: 0x04})
	d, err := dial.NewVia("socks5://"+proxy.addr(), dial.Options{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.DialContext(context.Background(), "tcp", "nl-01.example.net:8471")
	if err == nil {
		t.Fatal("expected the proxy's failure reply to surface")
	}
	if proxy.lastHost != "nl-01.example.net:8471" {
		t.Errorf("proxy saw %q, want the unresolved name", proxy.lastHost)
	}
}

// A proxy reply code must be surfaced as such, so a tunnel that refuses is not
// reported as a path that dropped packets.
func TestSocks5ReplyCodeIsTyped(t *testing.T) {
	proxy := newSocksServer(t, &socksServer{failWith: 0x05})
	d, _ := dial.NewVia("socks5://"+proxy.addr(), dial.Options{Timeout: 3 * time.Second})
	_, err := d.DialContext(context.Background(), "tcp", "127.0.0.1:1")
	if err == nil {
		t.Fatal("want an error")
	}
	var pe *dial.ProxyError
	if !asProxyError(err, &pe) {
		t.Fatalf("error %v is not a *dial.ProxyError", err)
	}
	if pe.Code != 0x05 {
		t.Errorf("code = 0x%02x, want 0x05", pe.Code)
	}
	if !strings.Contains(err.Error(), "connection refused") {
		t.Errorf("error %q should name the reply code", err)
	}
}

func TestSocks5Authenticates(t *testing.T) {
	proxy := newSocksServer(t, &socksServer{requireA: true, user: "probe", pass: "s3cret"})
	echo := echoServer(t)

	good, _ := dial.NewVia("socks5://probe:s3cret@"+proxy.addr(), dial.Options{Timeout: 3 * time.Second})
	conn, err := good.DialContext(context.Background(), "tcp", echo)
	if err != nil {
		t.Fatalf("with credentials: %v", err)
	}
	conn.Close()

	bad, _ := dial.NewVia("socks5://probe:wrong@"+proxy.addr(), dial.Options{Timeout: 3 * time.Second})
	if _, err := bad.DialContext(context.Background(), "tcp", echo); err == nil {
		t.Error("wrong credentials should fail")
	}
}

func TestViaRejectsUnsupportedSchemes(t *testing.T) {
	for _, via := range []string{"http://127.0.0.1:8080", "socks4://127.0.0.1:1080", "127.0.0.1:1080"} {
		if _, err := dial.NewVia(via, dial.Options{}); err == nil {
			t.Errorf("--via %q was accepted; unsupported routes must fail loudly", via)
		}
	}
}

func TestViaEmptyIsDirect(t *testing.T) {
	d, err := dial.NewVia("", dial.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !d.Direct() || d.Describe() != "direct" {
		t.Errorf("empty --via should yield a direct dialer, got %q", d.Describe())
	}
}

// UDP cannot be proxied by this client, and must say so rather than quietly
// bypassing the tunnel it was told to use.
func TestSocks5RefusesUDP(t *testing.T) {
	proxy := newSocksServer(t, &socksServer{})
	d, _ := dial.NewVia("socks5://"+proxy.addr(), dial.Options{Timeout: time.Second})
	if _, err := d.DialContext(context.Background(), "udp", "127.0.0.1:9"); err == nil {
		t.Fatal("want an error for a UDP dial through SOCKS5")
	}
}

func asProxyError(err error, target **dial.ProxyError) bool {
	for err != nil {
		if pe, ok := err.(*dial.ProxyError); ok {
			*target = pe
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}
