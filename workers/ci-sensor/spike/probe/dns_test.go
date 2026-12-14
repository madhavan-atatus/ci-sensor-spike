package main

import (
	"encoding/binary"
	"testing"
)

func encodeName(n string) []byte {
	var b []byte
	start := 0
	for i := 0; i <= len(n); i++ {
		if i == len(n) || n[i] == '.' {
			b = append(b, byte(i-start))
			b = append(b, n[start:i]...)
			start = i + 1
		}
	}
	return append(b, 0)
}

// response builds: question www.Example.com A; answers CNAME -> example.com
// (pointer into the question), A 93.184.215.14, AAAA 2606:2800::1.
func response() []byte {
	h := make([]byte, 12)
	binary.BigEndian.PutUint16(h[0:], 0x1234)
	h[2], h[3] = 0x81, 0x80 // response, rcode 0
	binary.BigEndian.PutUint16(h[4:], 1)
	binary.BigEndian.PutUint16(h[6:], 3)
	msg := append(h, encodeName("www.Example.com")...)
	msg = append(msg, 0, 1, 0, 1) // A, IN

	rr := func(name []byte, typ uint16, rdata []byte) {
		msg = append(msg, name...)
		var f [10]byte
		binary.BigEndian.PutUint16(f[0:], typ)
		binary.BigEndian.PutUint16(f[2:], 1)
		binary.BigEndian.PutUint32(f[4:], 300)
		binary.BigEndian.PutUint16(f[8:], uint16(len(rdata)))
		msg = append(msg, f[:]...)
		msg = append(msg, rdata...)
	}
	ptrQ := []byte{0xC0, 12}      // www.example.com
	ptrBase := []byte{0xC0, 12 + 4} // example.com (skip "\x03www")
	rr(ptrQ, 5, ptrBase)
	rr(ptrBase, 1, []byte{93, 184, 215, 14})
	rr(ptrBase, 28, []byte{0x26, 0x06, 0x28, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	return msg
}

func TestParseQuestion(t *testing.T) {
	name, qtype, off, err := parseQuestion(response())
	if err != nil {
		t.Fatal(err)
	}
	if name != "www.example.com" || qtype != 1 || off != 12+17+4 {
		t.Fatalf("got %q type %d off %d", name, qtype, off)
	}
}

func TestParseAnswers(t *testing.T) {
	rcode, ans, err := parseAnswers(response())
	if err != nil {
		t.Fatal(err)
	}
	if rcode != 0 || len(ans) != 3 {
		t.Fatalf("rcode %d answers %v", rcode, ans)
	}
	if ans[0]["type"] != "CNAME" || ans[0]["name"] != "example.com" {
		t.Fatalf("cname: %v", ans[0])
	}
	if ans[1]["ip"] != "93.184.215.14" || ans[2]["ip"] != "2606:2800::1" {
		t.Fatalf("addresses: %v %v", ans[1], ans[2])
	}
}

func TestReadNameLoop(t *testing.T) {
	msg := make([]byte, 14)
	msg[12], msg[13] = 0xC0, 12 // pointer to itself
	if _, _, err := readName(msg, 12); err == nil {
		t.Fatal("expected an error for a pointer loop")
	}
}

func TestParseDeny(t *testing.T) {
	k, err := parseDeny("192.0.2.10:443")
	if err != nil {
		t.Fatal(err)
	}
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], k.Addr)
	if b != [4]byte{192, 0, 2, 10} || k.Port != 443 {
		t.Fatalf("got %v port %d", b, k.Port)
	}
	if k, _ := parseDeny("192.0.2.10"); k.Port != 0 {
		t.Fatalf("bare address should mean any port, got %d", k.Port)
	}
	if _, err := parseDeny("2001:db8::1"); err == nil {
		t.Fatal("IPv6 should be refused in the spike")
	}
}
