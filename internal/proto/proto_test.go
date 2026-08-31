package proto

import (
	"testing"
	"time"
)

var token = []byte("test-token")

func TestDatagramRoundTrip(t *testing.T) {
	buf, err := EncodeDatagram(token, TypeRequest, 42, 1400, 1200)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if len(buf) != 1200 {
		t.Fatalf("length = %d, want 1200", len(buf))
	}
	d, err := DecodeDatagram(token, buf)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if d.Type != TypeRequest || d.Seq != 42 || d.Size != 1400 || d.Length != 1200 {
		t.Fatalf("decoded %+v", d)
	}
}

func TestDecodeRejectsWrongToken(t *testing.T) {
	buf, _ := EncodeDatagram(token, TypeRequest, 1, 100, 100)
	if _, err := DecodeDatagram([]byte("other"), buf); err != ErrAuth {
		t.Fatalf("err = %v, want ErrAuth", err)
	}
}

// A captured request must not be inflatable by appending padding: the MAC
// covers the datagram length, so growing the packet breaks authentication.
// This is what keeps the amplification clamp enforceable off-path.
func TestDecodeRejectsLengthExtension(t *testing.T) {
	buf, _ := EncodeDatagram(token, TypeRequest, 1, 9000, 100)
	grown := append(buf, make([]byte, 500)...)
	if _, err := DecodeDatagram(token, grown); err != ErrAuth {
		t.Fatalf("err = %v, want ErrAuth", err)
	}
}

func TestDecodeRejectsStaleTimestamp(t *testing.T) {
	buf, _ := EncodeDatagram(token, TypeRequest, 1, 100, 100)
	// Rewrite the timestamp to an hour ago and re-MAC it, simulating an
	// attacker who holds the token but replays an old capture.
	old := time.Now().Add(-time.Hour).Unix()
	for i := 0; i < 8; i++ {
		buf[10+i] = byte(old >> (8 * (7 - i)))
	}
	copy(buf[18:26], mac(token, buf, len(buf)))
	if _, err := DecodeDatagram(token, buf); err != ErrAuth {
		t.Fatalf("err = %v, want ErrAuth", err)
	}
}

func TestDecodeRejectsForeignTraffic(t *testing.T) {
	if _, err := DecodeDatagram(token, []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n1234567890")); err != ErrMagic {
		t.Fatalf("err = %v, want ErrMagic", err)
	}
	if _, err := DecodeDatagram(token, []byte("short")); err != ErrShort {
		t.Fatalf("err = %v, want ErrShort", err)
	}
}

func TestClampReplyNeverAmplifies(t *testing.T) {
	cases := []struct {
		requested uint16
		reqLen    int
		want      int
	}{
		{9000, 100, 100},            // the attack case: big ask, small packet
		{100, 1400, 100},            // honest small reply
		{0, 1400, UDPHeaderSize},    // never below a header
		{65535, 9200, 9200},         // request bounds the reply
		{65535, 20000, MaxDatagram}, // never above the ceiling
	}
	for _, c := range cases {
		if got := ClampReply(c.requested, c.reqLen); got != c.want {
			t.Errorf("ClampReply(%d,%d) = %d, want %d", c.requested, c.reqLen, got, c.want)
		}
	}
}

func TestEncodeRejectsOutOfRangeSize(t *testing.T) {
	if _, err := EncodeDatagram(token, TypeRequest, 1, 0, 10); err == nil {
		t.Fatal("want error for undersized datagram")
	}
	if _, err := EncodeDatagram(token, TypeRequest, 1, 0, MaxDatagram+1); err == nil {
		t.Fatal("want error for oversized datagram")
	}
}
