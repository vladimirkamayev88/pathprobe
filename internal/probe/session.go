package probe

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/vladimirkamayev88/pathprobe/internal/dial"
	"github.com/vladimirkamayev88/pathprobe/internal/proto"
)

// session is an authenticated control connection to an agent.
type session struct {
	conn net.Conn
	r    *bufio.Reader
	w    *bufio.Writer
	// AgentMTU is the link MTU the agent reported for its own interface, or 0
	// when it could not determine one. Advisory only.
	AgentMTU int
}

// openSession dials the agent and completes the challenge handshake.
func openSession(ctx context.Context, d dial.Dialer, addr string, token []byte) (*session, error) {
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("connect agent: %w", err)
	}
	s := &session{conn: conn, r: bufio.NewReader(conn), w: bufio.NewWriter(conn)}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	}
	if err := s.handshake(token); err != nil {
		conn.Close()
		return nil, err
	}
	// Clear the handshake deadline: sessions outlive it, and every operation
	// below sets its own. A stale absolute deadline would surface later as a
	// timeout the caller would read as path loss.
	_ = conn.SetDeadline(time.Time{})
	return s, nil
}

func (s *session) handshake(token []byte) error {
	line, err := s.readLine()
	if err != nil {
		return fmt.Errorf("agent banner: %w", err)
	}
	fields := strings.Fields(line)
	if len(fields) != 3 || fields[0] != proto.Version || fields[1] != proto.RespChallenge {
		return fmt.Errorf("agent banner %q is not %s; is a pathprobe agent listening there?", line, proto.Version)
	}
	nonce, err := hex.DecodeString(fields[2])
	if err != nil {
		return fmt.Errorf("agent nonce %q: %w", fields[2], err)
	}
	if err := s.send("%s %s", proto.CmdAuth, hex.EncodeToString(proto.Challenge(token, nonce))); err != nil {
		return err
	}
	line, err = s.readLine()
	if err != nil {
		return fmt.Errorf("agent auth reply: %w", err)
	}
	fields = strings.Fields(line)
	if len(fields) == 0 || fields[0] != proto.RespOK {
		return fmt.Errorf("agent rejected the probe: %s (check --token on both sides)", line)
	}
	for _, f := range fields[1:] {
		if v, ok := strings.CutPrefix(f, "mtu="); ok {
			s.AgentMTU, _ = strconv.Atoi(v)
		}
	}
	return nil
}

func (s *session) send(format string, args ...any) error {
	if _, err := fmt.Fprintf(s.w, format+"\n", args...); err != nil {
		return err
	}
	return s.w.Flush()
}

func (s *session) readLine() (string, error) {
	line, err := s.r.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// expectGo consumes the agent's go-ahead for a transfer command.
func (s *session) expectGo() error {
	line, err := s.readLine()
	if err != nil {
		return err
	}
	if line != proto.RespGo {
		return fmt.Errorf("agent refused: %s", line)
	}
	return nil
}

func (s *session) deadline(d time.Duration) { _ = s.conn.SetDeadline(time.Now().Add(d)) }

// ping measures one control-channel round trip. It shares the connection with
// whatever else is in flight, which is exactly what makes it useful: sampled
// during a transfer it reports round-trip time under load.
func (s *session) ping() (time.Duration, error) {
	s.deadline(10 * time.Second)
	start := time.Now()
	if err := s.send(proto.CmdPing); err != nil {
		return 0, err
	}
	line, err := s.readLine()
	if err != nil {
		return 0, err
	}
	if !strings.HasPrefix(line, proto.RespPong) {
		return 0, fmt.Errorf("expected %s, got %q", proto.RespPong, line)
	}
	return time.Since(start), nil
}

// download asks the agent for n bytes and reports arrival over time.
//
// burst selects a single unpaced write on the agent side, which is what puts a
// run of full-size segments on the path in one go.
func (s *session) download(n int64, chunk int, burst bool, onProgress func(read int64, at time.Time)) (int64, error) {
	cmd := proto.CmdSource
	if burst {
		cmd = proto.CmdBurst
	}
	if err := s.send("%s %d %d", cmd, n, chunk); err != nil {
		return 0, err
	}
	if err := s.expectGo(); err != nil {
		return 0, err
	}
	buf := make([]byte, 64<<10)
	var total int64
	for total < n {
		want := int64(len(buf))
		if remaining := n - total; remaining < want {
			want = remaining
		}
		got, err := s.r.Read(buf[:want])
		if got > 0 {
			total += int64(got)
			if onProgress != nil {
				onProgress(total, time.Now())
			}
		}
		if err != nil {
			if err == io.EOF {
				return total, io.ErrUnexpectedEOF
			}
			return total, err
		}
	}
	return total, nil
}

// upload streams n bytes to the agent and returns the agent's account of what
// arrived. Trusting the far end's byte count rather than the local write count
// is deliberate: a local write only proves the data reached the kernel.
func (s *session) upload(n int64, payload []byte, onProgress func(written int64, at time.Time)) (recv int64, agentMicros int64, err error) {
	if err := s.send("%s %d", proto.CmdSink, n); err != nil {
		return 0, 0, err
	}
	if err := s.expectGo(); err != nil {
		return 0, 0, err
	}
	var sent int64
	for sent < n {
		b := payload
		if remaining := n - sent; int64(len(b)) > remaining {
			b = b[:remaining]
		}
		written, werr := s.conn.Write(b)
		sent += int64(written)
		if onProgress != nil {
			onProgress(sent, time.Now())
		}
		if werr != nil {
			return 0, 0, werr
		}
	}
	line, err := s.readLine()
	if err != nil {
		return 0, 0, err
	}
	fields := strings.Fields(line)
	if len(fields) != 3 || fields[0] != proto.RespRecv {
		return 0, 0, fmt.Errorf("expected %s, got %q", proto.RespRecv, line)
	}
	recv, _ = strconv.ParseInt(fields[1], 10, 64)
	agentMicros, _ = strconv.ParseInt(fields[2], 10, 64)
	return recv, agentMicros, nil
}

func (s *session) close() {
	_ = s.send(proto.CmdBye)
	_ = s.conn.Close()
}
