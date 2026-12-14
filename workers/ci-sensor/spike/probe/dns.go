package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// runDNS is a minimal UDP DNS forwarder for the Phase 0 DNS test. It answers
// from one upstream and logs every question with the addresses in the answer,
// which is what the product needs to map each IP back to the domain that
// produced it. TCP DNS is not handled in the spike.
func runDNS(args []string) error {
	fs := flag.NewFlagSet("dns", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:5353", "comma-separated UDP listen addresses")
	upstream := fs.String("upstream", "", "upstream resolver ip:port (required)")
	logPath := fs.String("log", "dns.jsonl", "query log (JSON lines)")
	summaryPath := fs.String("summary", "dns-summary.json", "summary JSON path")
	readyFile := fs.String("ready-file", "", "written once listening")
	stopFile := fs.String("stop-file", "", "stops when this file appears")
	maxSeconds := fs.Int("max-seconds", 600, "hard lifetime limit")
	_ = fs.Parse(args)
	if *upstream == "" {
		return errors.New("dns: -upstream is required")
	}

	logf, err := os.Create(*logPath)
	if err != nil {
		return err
	}
	defer logf.Close()

	var mu sync.Mutex
	names := map[string]int{}
	var queries, failures int
	record := func(entry map[string]any) {
		b, _ := json.Marshal(entry)
		mu.Lock()
		defer mu.Unlock()
		logf.Write(append(b, '\n'))
		queries++
		if q, ok := entry["qname"].(string); ok && q != "" {
			names[q]++
		}
		if _, bad := entry["error"]; bad {
			failures++
		}
	}

	var conns []net.PacketConn
	for _, addr := range strings.Split(*listen, ",") {
		addr = strings.TrimSpace(addr)
		if addr == "" {
			continue
		}
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return fmt.Errorf("listen %s: %w", addr, err)
		}
		conns = append(conns, pc)
		go serveDNS(pc, *upstream, record)
	}
	if *readyFile != "" {
		_ = writeJSON(*readyFile, map[string]any{"pid": os.Getpid(), "listen": *listen})
	}

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	deadline := time.After(time.Duration(*maxSeconds) * time.Second)
	reason := ""
loop:
	for {
		select {
		case sg := <-sigs:
			reason = "signal " + sg.String()
			break loop
		case <-deadline:
			reason = "max-seconds"
			break loop
		case <-tick.C:
			if *stopFile != "" {
				if _, err := os.Stat(*stopFile); err == nil {
					reason = "stop-file"
					break loop
				}
			}
		}
	}
	for _, pc := range conns {
		pc.Close()
	}
	mu.Lock()
	defer mu.Unlock()
	list := make([]string, 0, len(names))
	for n := range names {
		list = append(list, n)
	}
	sort.Strings(list)
	return writeJSON(*summaryPath, map[string]any{
		"listen": *listen, "upstream": *upstream, "queries": queries,
		"failures": failures, "names": list, "stop_reason": reason,
	})
}

func serveDNS(pc net.PacketConn, upstream string, record func(map[string]any)) {
	buf := make([]byte, 4096)
	for {
		n, client, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		q := append([]byte(nil), buf[:n]...)
		go func() {
			t0 := time.Now()
			entry := map[string]any{"ts": t0.UTC().Format(time.RFC3339Nano), "listen": pc.LocalAddr().String(), "client": client.String()}
			name, qtype, _, perr := parseQuestion(q)
			if perr == nil {
				entry["qname"] = name
				entry["qtype"] = qtype
			}
			resp, err := forward(q, upstream)
			entry["ms"] = float64(time.Since(t0).Microseconds()) / 1000
			if err != nil {
				entry["error"] = err.Error()
				record(entry)
				return
			}
			if _, err := pc.WriteTo(resp, client); err != nil {
				entry["error"] = "reply: " + err.Error()
			}
			if rcode, answers, err := parseAnswers(resp); err == nil {
				entry["rcode"] = rcode
				if len(answers) > 0 {
					entry["answers"] = answers
				}
			}
			record(entry)
		}()
	}
}

func forward(q []byte, upstream string) ([]byte, error) {
	c, err := net.Dial("udp", upstream)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// readName reads a possibly compressed domain name starting at off and
// returns the name and the offset just after it in the original position.
func readName(msg []byte, off int) (string, int, error) {
	var labels []string
	end := -1
	for hops := 0; hops < 64; hops++ {
		if off >= len(msg) {
			return "", 0, errors.New("name out of range")
		}
		l := int(msg[off])
		switch {
		case l == 0:
			if end < 0 {
				end = off + 1
			}
			return strings.Join(labels, "."), end, nil
		case l&0xC0 == 0xC0:
			if off+1 >= len(msg) {
				return "", 0, errors.New("bad pointer")
			}
			if end < 0 {
				end = off + 2
			}
			off = int(binary.BigEndian.Uint16(msg[off:]) & 0x3FFF)
		default:
			if off+1+l > len(msg) {
				return "", 0, errors.New("label out of range")
			}
			labels = append(labels, string(msg[off+1:off+1+l]))
			off += 1 + l
		}
	}
	return "", 0, errors.New("too many labels")
}

func parseQuestion(msg []byte) (string, uint16, int, error) {
	if len(msg) < 12 || binary.BigEndian.Uint16(msg[4:]) == 0 {
		return "", 0, 0, errors.New("no question")
	}
	name, off, err := readName(msg, 12)
	if err != nil || off+4 > len(msg) {
		return "", 0, 0, errors.New("bad question")
	}
	return strings.ToLower(name), binary.BigEndian.Uint16(msg[off:]), off + 4, nil
}

func parseAnswers(msg []byte) (int, []map[string]any, error) {
	if len(msg) < 12 {
		return 0, nil, errors.New("short")
	}
	rcode := int(msg[3] & 0x0F)
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	an := int(binary.BigEndian.Uint16(msg[6:]))
	off := 12
	for i := 0; i < qd; i++ {
		_, o, err := readName(msg, off)
		if err != nil {
			return rcode, nil, err
		}
		off = o + 4
	}
	var out []map[string]any
	for i := 0; i < an; i++ {
		_, o, err := readName(msg, off)
		if err != nil || o+10 > len(msg) {
			return rcode, out, errors.New("bad answer")
		}
		typ := binary.BigEndian.Uint16(msg[o:])
		ttl := binary.BigEndian.Uint32(msg[o+4:])
		rdl := int(binary.BigEndian.Uint16(msg[o+8:]))
		rd := o + 10
		if rd+rdl > len(msg) {
			return rcode, out, errors.New("bad rdata")
		}
		switch {
		case typ == 1 && rdl == 4:
			out = append(out, map[string]any{"type": "A", "ip": net.IP(msg[rd : rd+4]).String(), "ttl": ttl})
		case typ == 28 && rdl == 16:
			out = append(out, map[string]any{"type": "AAAA", "ip": net.IP(msg[rd : rd+16]).String(), "ttl": ttl})
		case typ == 5:
			if cname, _, err := readName(msg, rd); err == nil {
				out = append(out, map[string]any{"type": "CNAME", "name": strings.ToLower(cname), "ttl": ttl})
			}
		}
		off = rd + rdl
	}
	return rcode, out, nil
}
