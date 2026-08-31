// Package proto defines the control protocol spoken between the pathprobe
// probe (client) and the pathprobe agent (server).
//
// Two transports are used, both on the same port number:
//
//   - TCP carries a line-oriented, human-readable control channel. An operator
//     debugging a path can replay any exchange with netcat, which matters when
//     the thing under test is the network itself.
//   - UDP carries fixed-layout datagrams used for path-MTU probing, where the
//     size of the packet on the wire is the measurement.
//
// # Authentication
//
// Every exchange is authenticated with HMAC-SHA256 over a shared token. The
// token itself never crosses the wire: TCP uses a server-issued nonce
// challenge, UDP uses a timestamped MAC with a bounded acceptance window.
//
// # Amplification safety
//
// A UDP responder that returns more bytes than it receives is a reflection
// weapon. The agent therefore clamps every response to the size of the request
// that triggered it, and the MAC covers the datagram length so the clamp cannot
// be negotiated away by an off-path attacker.
package proto

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// Version is the protocol banner. It changes only on wire-incompatible edits.
const Version = "PPROBE/1"

// DefaultPort is the agent's default TCP and UDP port. It sits outside the
// range of common services so an agent is unlikely to collide with a real one.
const DefaultPort = 8471

// Control-channel commands.
const (
	CmdAuth   = "AUTH"
	CmdSink   = "SINK"   // client uploads N bytes, agent reports what it got
	CmdSource = "SOURCE" // agent sends N bytes in chunks of the given size
	CmdEcho   = "ECHO"   // client sends N bytes, agent mirrors them back
	CmdBurst  = "BURST"  // agent sends N bytes in a single write syscall
	CmdPing   = "PING"   // round-trip marker for RTT sampling
	CmdBye    = "BYE"
)

// Control-channel responses.
const (
	RespChallenge = "CHALLENGE"
	RespOK        = "OK"
	RespErr       = "ERR"
	RespGo        = "GO"
	RespRecv      = "RECV"
	RespPong      = "PONG"
)

// MaxTransfer caps any single SINK/SOURCE/ECHO/BURST request. Without a cap an
// unauthenticated peer could pin an agent's uplink; with authentication it
// still bounds the damage of a misconfigured probe.
const MaxTransfer = 512 << 20 // 512 MiB

// UDP datagram constants.
const (
	udpMagic    = "PPRB"
	udpVersion  = 1
	TypeRequest = 1
	TypeReply   = 2

	// UDPHeaderSize is the fixed prefix of every datagram. It is also the
	// smallest datagram the protocol can express.
	UDPHeaderSize = 26

	// MaxDatagram bounds a probe datagram. Jumbo frames top out at 9000 bytes
	// and we want room to prove a path refuses them.
	MaxDatagram = 9200

	// ClockSkew is how far a datagram's timestamp may drift before the agent
	// rejects it as a replay.
	ClockSkew = 60 * time.Second
)

var (
	// ErrShort reports a datagram too small to hold a header.
	ErrShort = errors.New("proto: datagram shorter than header")
	// ErrMagic reports a datagram that is not ours; agents drop these silently.
	ErrMagic = errors.New("proto: bad magic")
	// ErrAuth reports a MAC mismatch or an expired timestamp.
	ErrAuth = errors.New("proto: authentication failed")
)

// Datagram is the decoded form of a UDP probe packet.
type Datagram struct {
	Type uint8
	Seq  uint16
	// Size means "requested reply size" in a request and "observed request
	// size" in a reply. Both are datagram sizes as seen on the wire.
	Size uint16
	When time.Time
	// Length is the total datagram size, recovered from the wire rather than
	// from any field inside it.
	Length int
}

// mac computes the truncated HMAC that authenticates a datagram. Binding the
// total length into the MAC is what makes the amplification clamp enforceable:
// an attacker cannot inflate a captured request by appending padding.
func mac(token []byte, header []byte, total int) []byte {
	h := hmac.New(sha256.New, token)
	h.Write(header[:18])
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(total))
	h.Write(l[:])
	return h.Sum(nil)[:8]
}

// EncodeDatagram builds a request or reply padded to total bytes.
//
// total is clamped into [UDPHeaderSize, MaxDatagram] by the caller; passing a
// value outside that range is a programming error and returns an error rather
// than a silently truncated packet.
func EncodeDatagram(token []byte, typ uint8, seq, size uint16, total int) ([]byte, error) {
	if total < UDPHeaderSize || total > MaxDatagram {
		return nil, fmt.Errorf("proto: datagram size %d outside [%d,%d]", total, UDPHeaderSize, MaxDatagram)
	}
	buf := make([]byte, total)
	copy(buf[0:4], udpMagic)
	buf[4] = udpVersion
	buf[5] = typ
	binary.BigEndian.PutUint16(buf[6:8], seq)
	binary.BigEndian.PutUint16(buf[8:10], size)
	binary.BigEndian.PutUint64(buf[10:18], uint64(time.Now().Unix()))
	copy(buf[18:26], mac(token, buf, total))
	return buf, nil
}

// DecodeDatagram validates and parses a datagram received from the wire.
func DecodeDatagram(token, buf []byte) (Datagram, error) {
	var d Datagram
	if len(buf) < UDPHeaderSize {
		return d, ErrShort
	}
	if string(buf[0:4]) != udpMagic || buf[4] != udpVersion {
		return d, ErrMagic
	}
	if !hmac.Equal(buf[18:26], mac(token, buf, len(buf))) {
		return d, ErrAuth
	}
	ts := time.Unix(int64(binary.BigEndian.Uint64(buf[10:18])), 0)
	if delta := time.Since(ts); delta > ClockSkew || delta < -ClockSkew {
		return d, ErrAuth
	}
	d.Type = buf[5]
	d.Seq = binary.BigEndian.Uint16(buf[6:8])
	d.Size = binary.BigEndian.Uint16(buf[8:10])
	d.When = ts
	d.Length = len(buf)
	return d, nil
}

// ClampReply returns the size an agent may reply with: never more than the
// request that triggered it, never less than a bare header.
func ClampReply(requested uint16, requestLen int) int {
	n := int(requested)
	if n > requestLen {
		n = requestLen
	}
	if n < UDPHeaderSize {
		n = UDPHeaderSize
	}
	if n > MaxDatagram {
		n = MaxDatagram
	}
	return n
}

// Challenge computes the response to a control-channel nonce.
func Challenge(token, nonce []byte) []byte {
	h := hmac.New(sha256.New, token)
	h.Write(nonce)
	return h.Sum(nil)
}
