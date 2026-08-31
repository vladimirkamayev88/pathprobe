package dial

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

// socksDialer speaks the subset of RFC 1928 that a probe needs: CONNECT, with
// optional username/password auth from RFC 1929.
//
// It is implemented here rather than pulled from a library so that the binary
// keeps its "standard library only" property, which is a claim an auditor can
// check in one command.
type socksDialer struct {
	proxy      string
	base       Dialer
	timeout    time.Duration
	raw        string
	user, pass string
}

func (s *socksDialer) Describe() string { return s.raw }
func (s *socksDialer) Direct() bool     { return false }

// ProxyError is a SOCKS5 reply code the proxy returned instead of a connection.
// Keeping it typed lets a check say "the tunnel refused" instead of blaming
// the path beyond it.
type ProxyError struct {
	Code uint8
	Addr string
}

func (e *ProxyError) Error() string {
	return fmt.Sprintf("socks5: proxy replied %s (0x%02x) for %s", socksReply(e.Code), e.Code, e.Addr)
}

func socksReply(code uint8) string {
	switch code {
	case 0:
		return "succeeded"
	case 1:
		return "general failure"
	case 2:
		return "connection not allowed"
	case 3:
		return "network unreachable"
	case 4:
		return "host unreachable"
	case 5:
		return "connection refused"
	case 6:
		return "TTL expired"
	case 7:
		return "command not supported"
	case 8:
		return "address type not supported"
	default:
		return "unknown"
	}
}

func (s *socksDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("socks5: %s is not proxyable; run this check without --via", network)
	}
	conn, err := s.base.DialContext(ctx, "tcp", s.proxy)
	if err != nil {
		return nil, fmt.Errorf("socks5: reach proxy %s: %w", s.proxy, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(s.timeout))
	}
	if err := s.handshake(conn, addr); err != nil {
		conn.Close()
		return nil, err
	}
	// Hand the caller a connection with no deadline of our making; each check
	// sets its own.
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func (s *socksDialer) handshake(conn net.Conn, addr string) error {
	methods := []byte{0x00}
	if s.user != "" {
		methods = []byte{0x00, 0x02}
	}
	greet := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(greet); err != nil {
		return fmt.Errorf("socks5: greet: %w", err)
	}
	var sel [2]byte
	if _, err := io.ReadFull(conn, sel[:]); err != nil {
		return fmt.Errorf("socks5: method reply: %w", err)
	}
	if sel[0] != 0x05 {
		return fmt.Errorf("socks5: proxy answered version 0x%02x, not SOCKS5", sel[0])
	}
	switch sel[1] {
	case 0x00: // no auth
	case 0x02:
		if err := s.authenticate(conn); err != nil {
			return err
		}
	case 0xff:
		return fmt.Errorf("socks5: proxy rejected all offered auth methods")
	default:
		return fmt.Errorf("socks5: proxy chose unsupported auth method 0x%02x", sel[1])
	}

	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("socks5: target %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("socks5: target %q has bad port", addr)
	}

	req := []byte{0x05, 0x01, 0x00}
	switch ip := net.ParseIP(host); {
	case ip == nil:
		if len(host) > 255 {
			return fmt.Errorf("socks5: hostname too long")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	case ip.To4() != nil:
		req = append(req, 0x01)
		req = append(req, ip.To4()...)
	default:
		req = append(req, 0x04)
		req = append(req, ip.To16()...)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(port))
	req = append(req, p[:]...)

	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5: connect request: %w", err)
	}
	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return fmt.Errorf("socks5: connect reply: %w", err)
	}
	if head[1] != 0x00 {
		return &ProxyError{Code: head[1], Addr: addr}
	}
	// Drain the bound address so the stream starts at the tunnelled payload.
	switch head[3] {
	case 0x01:
		_, err = io.CopyN(io.Discard, conn, 4+2)
	case 0x04:
		_, err = io.CopyN(io.Discard, conn, 16+2)
	case 0x03:
		var l [1]byte
		if _, err = io.ReadFull(conn, l[:]); err == nil {
			_, err = io.CopyN(io.Discard, conn, int64(l[0])+2)
		}
	default:
		return fmt.Errorf("socks5: reply has unknown address type 0x%02x", head[3])
	}
	if err != nil {
		return fmt.Errorf("socks5: drain bound address: %w", err)
	}
	return nil
}

func (s *socksDialer) authenticate(conn net.Conn) error {
	if len(s.user) > 255 || len(s.pass) > 255 {
		return fmt.Errorf("socks5: credentials exceed 255 bytes")
	}
	msg := []byte{0x01, byte(len(s.user))}
	msg = append(msg, s.user...)
	msg = append(msg, byte(len(s.pass)))
	msg = append(msg, s.pass...)
	if _, err := conn.Write(msg); err != nil {
		return fmt.Errorf("socks5: auth: %w", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fmt.Errorf("socks5: auth reply: %w", err)
	}
	if resp[1] != 0x00 {
		return fmt.Errorf("socks5: proxy rejected credentials")
	}
	return nil
}
