package main

import (
	"bufio"
	"bytes"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// probeObject is built by `make bpf` from bpf/probe.bpf.c. The same object
// runs on x86_64 and arm64: it only uses CO-RE, tp_btf, fentry, fmod_ret,
// LSM and cgroup programs, none of which read architecture registers.
//
//go:embed bpf/probe.bpf.o
var probeObject []byte

const (
	modeAudit = 0
	modeKill  = 1
	modeDeny  = 2

	guardMemory  = 0x1
	guardKill    = 0x2
	exemptCaller = 0x4

	pathKeyLen = 128
	cgroupRoot = "/sys/fs/cgroup"
)

var (
	kindNames   = map[uint32]string{1: "exec", 2: "ptrace", 3: "file", 4: "signal", 5: "connect", 6: "packet"}
	actionNames = map[uint32]string{0: "none", 1: "alert", 2: "killed", 3: "denied"}
	hookNames   = map[uint32]string{
		1: "exec_tp", 2: "ptrace_fentry", 3: "ptrace_fmodret", 4: "ptrace_lsm",
		5: "file_fentry", 6: "file_fmodret", 7: "file_lsm",
		8: "kill_fentry", 9: "kill_fmodret", 10: "kill_lsm",
		11: "connect4", 12: "connect4_basic", 13: "sendmsg4", 14: "sendmsg4_basic",
		15: "connect6", 16: "skb_egress",
	}
	// allPrograms is the order `check` loads them in.
	allPrograms = []string{
		"exec_tp",
		"ptrace_fentry", "ptrace_fmodret", "ptrace_lsm",
		"file_fentry", "file_fmodret", "file_lsm",
		"kill_fentry", "kill_fmodret", "kill_lsm",
		"connect4", "connect4_basic", "sendmsg4", "sendmsg4_basic", "connect6",
		"skb_egress",
	}
)

// rawEvent mirrors struct event in probe.bpf.c (208 bytes, little endian).
type rawEvent struct {
	Ts     uint64
	Cgroup uint64
	Kind   uint32
	Action uint32
	Hook   uint32
	Pid    uint32
	Ppid   uint32
	Target uint32
	Arg    uint32
	Addr4  uint32
	Addr6  [16]byte
	Comm   [16]byte
	Path   [pathKeyLen]byte
}

type v4key struct {
	Addr uint32 // network byte order, as the kernel sees it
	Port uint32
}

type progResult struct {
	Name     string  `json:"name"`
	Section  string  `json:"section,omitempty"`
	Loaded   bool    `json:"loaded"`
	Attached bool    `json:"attached"`
	Skipped  string  `json:"skipped,omitempty"`
	Error    string  `json:"error,omitempty"`
	Fallback string  `json:"fallback_used,omitempty"`
	LoadMs   float64 `json:"load_ms"`
}

type loader struct {
	spec      *ebpf.CollectionSpec
	mapsColl  *ebpf.Collection
	links     []link.Link
	progs     []*ebpf.Program
	lsmActive bool
}

func lsmList() string {
	b, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func bpfLSMActive() bool {
	for _, s := range strings.Split(lsmList(), ",") {
		if s == "bpf" {
			return true
		}
	}
	return false
}

func newLoader(mode uint32, netEvents bool) (*loader, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock: %w", err)
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(probeObject))
	if err != nil {
		return nil, fmt.Errorf("parse object: %w", err)
	}
	if err := spec.Variables["cfg_mode"].Set(mode); err != nil {
		return nil, fmt.Errorf("set cfg_mode: %w", err)
	}
	ne := uint32(0)
	if netEvents {
		ne = 1
	}
	if err := spec.Variables["cfg_net_events"].Set(ne); err != nil {
		return nil, fmt.Errorf("set cfg_net_events: %w", err)
	}
	// Create the maps once, then load each program on its own against them,
	// so one program the kernel refuses does not stop the others.
	mapsOnly := spec.Copy()
	mapsOnly.Programs = map[string]*ebpf.ProgramSpec{}
	coll, err := ebpf.NewCollection(mapsOnly)
	if err != nil {
		return nil, fmt.Errorf("create maps: %w", err)
	}
	return &loader{spec: spec, mapsColl: coll, lsmActive: bpfLSMActive()}, nil
}

func (l *loader) loadOne(name string) (*ebpf.Program, *ebpf.ProgramSpec, error) {
	ps, ok := l.spec.Programs[name]
	if !ok {
		return nil, nil, fmt.Errorf("program %s is not in the object", name)
	}
	s := l.spec.Copy()
	for n := range s.Programs {
		if n != name {
			delete(s.Programs, n)
		}
	}
	coll, err := ebpf.NewCollectionWithOptions(s, ebpf.CollectionOptions{MapReplacements: l.mapsColl.Maps})
	if err != nil {
		return nil, ps, err
	}
	p := coll.DetachProgram(name)
	coll.Close()
	return p, ps, nil
}

func (l *loader) attach(p *ebpf.Program, ps *ebpf.ProgramSpec) (link.Link, error) {
	switch p.Type() {
	case ebpf.Tracing:
		return link.AttachTracing(link.TracingOptions{Program: p})
	case ebpf.LSM:
		return link.AttachLSM(link.LSMOptions{Program: p})
	case ebpf.CGroupSockAddr, ebpf.CGroupSKB:
		return link.AttachCgroup(link.CgroupOptions{Path: cgroupRoot, Attach: ps.AttachType, Program: p})
	default:
		return nil, fmt.Errorf("unsupported program type %s", p.Type())
	}
}

// start loads and attaches one program; on failure it tries the fallback.
func (l *loader) start(name, fallback string) progResult {
	r := progResult{Name: name}
	t0 := time.Now()
	p, ps, err := l.loadOne(name)
	r.LoadMs = float64(time.Since(t0).Microseconds()) / 1000
	if ps != nil {
		r.Section = ps.SectionName
	}
	if ps != nil && ps.Type == ebpf.LSM && !l.lsmActive {
		// LSM programs load and attach without "bpf" in the LSM list,
		// but the kernel never calls them. Report that, do not pretend.
		if p != nil {
			p.Close()
		}
		r.Skipped = "bpf is not in /sys/kernel/security/lsm (" + lsmList() + ")"
		return r
	}
	if err != nil {
		r.Error = trimErr(err)
		if fallback != "" {
			fr := l.start(fallback, "")
			if fr.Attached {
				r.Fallback = fallback
			} else {
				r.Error += " | fallback " + fallback + ": " + fr.Error
			}
		}
		return r
	}
	r.Loaded = true
	lk, err := l.attach(p, ps)
	if err != nil {
		p.Close()
		r.Error = "attach: " + trimErr(err)
		return r
	}
	r.Attached = true
	l.links = append(l.links, lk)
	l.progs = append(l.progs, p)
	return r
}

func (l *loader) close() {
	for _, lk := range l.links {
		lk.Close()
	}
	for _, p := range l.progs {
		p.Close()
	}
	l.mapsColl.Close()
}

func trimErr(err error) string {
	s := err.Error()
	// Verifier logs can be very long; the first lines carry the reason.
	if len(s) > 600 {
		s = s[:600] + "..."
	}
	return s
}

type planned struct{ name, fallback string }

func planFor(mode int, denyVia string) []planned {
	net := []planned{{"connect4", "connect4_basic"}, {"sendmsg4", "sendmsg4_basic"}, {"connect6", ""}, {"skb_egress", ""}}
	var p []planned
	switch mode {
	case modeAudit, modeKill:
		p = []planned{{"exec_tp", ""}, {"ptrace_fentry", ""}, {"file_fentry", ""}, {"kill_fentry", ""}}
	case modeDeny:
		suffix := "_fmodret"
		if denyVia == "lsm" {
			suffix = "_lsm"
		}
		p = []planned{{"exec_tp", ""}, {"ptrace_fentry", ""}, {"ptrace" + suffix, ""}, {"file" + suffix, ""}, {"kill" + suffix, ""}}
	}
	return append(p, net...)
}

func findProcs(comms ...string) map[string][]int {
	out := map[string][]int{}
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/comm")
		if err != nil {
			continue
		}
		c := strings.TrimSpace(string(b))
		for _, want := range comms {
			if c == want {
				out[want] = append(out[want], pid)
			}
		}
	}
	return out
}

func putPid(m *ebpf.Map, pid int, flags uint32) error {
	k := uint32(pid)
	var cur uint32
	if err := m.Lookup(&k, &cur); err == nil {
		flags |= cur
	}
	return m.Put(&k, &flags)
}

func pathKey(p string) ([pathKeyLen]byte, error) {
	var k [pathKeyLen]byte
	if len(p) >= pathKeyLen {
		return k, fmt.Errorf("path longer than %d bytes: %s", pathKeyLen-1, p)
	}
	copy(k[:], p)
	return k, nil
}

// parseDeny accepts ip or ip:port (IPv4 only in the spike).
func parseDeny(s string) (v4key, error) {
	host, port := s, "0"
	if h, p, err := net.SplitHostPort(s); err == nil {
		host, port = h, p
	}
	ip := net.ParseIP(host).To4()
	if ip == nil {
		return v4key{}, fmt.Errorf("not an IPv4 address: %s", s)
	}
	pn, err := strconv.Atoi(port)
	if err != nil || pn < 0 || pn > 65535 {
		return v4key{}, fmt.Errorf("bad port in %s", s)
	}
	// The kernel compares the address as it sits in memory (network order);
	// reading those 4 bytes as a little-endian u32 gives the same key.
	return v4key{Addr: binary.LittleEndian.Uint32(ip), Port: uint32(pn)}, nil
}

func monoNow() uint64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return uint64(ts.Sec)*1e9 + uint64(ts.Nsec)
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

type summary struct {
	Command      string            `json:"command"`
	Mode         string            `json:"mode,omitempty"`
	DenyVia      string            `json:"deny_via,omitempty"`
	Kernel       string            `json:"kernel"`
	Arch         string            `json:"arch"`
	LSM          string            `json:"lsm"`
	BPFLSMActive bool              `json:"bpf_lsm_active"`
	Pid          int               `json:"pid"`
	StartupMs    float64           `json:"startup_ms"`
	Programs     []progResult      `json:"programs"`
	RunnerPids   map[string][]int  `json:"runner_pids,omitempty"`
	Files        []string          `json:"protected_files,omitempty"`
	Deny         []string          `json:"deny_v4,omitempty"`
	Counts       map[string]uint64 `json:"counts,omitempty"`
	EventsTotal  uint64            `json:"events_total"`
	RingbufDrops uint64            `json:"ringbuf_drops"`
	LatencyUs    map[string]uint64 `json:"delivery_latency_us,omitempty"`
	DurationS    float64           `json:"duration_s"`
	StopReason   string            `json:"stop_reason,omitempty"`
	Errors       []string          `json:"errors,omitempty"`
}

func kernelRelease() string {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return ""
	}
	return cstr(u.Release[:])
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// runCheck loads and attaches every program once, then detaches. Maps stay
// empty, so nothing is guarded or denied while the programs are attached.
func runCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	out := fs.String("summary", "check.json", "summary JSON path")
	_ = fs.Parse(args)

	s := summary{Command: "check", Kernel: kernelRelease(), Arch: runtime.GOARCH, LSM: lsmList(), BPFLSMActive: bpfLSMActive(), Pid: os.Getpid()}
	t0 := time.Now()
	l, err := newLoader(modeAudit, false)
	if err != nil {
		s.Errors = append(s.Errors, err.Error())
		_ = writeJSON(*out, s)
		return err
	}
	for _, name := range allPrograms {
		s.Programs = append(s.Programs, l.start(name, ""))
	}
	s.StartupMs = float64(time.Since(t0).Microseconds()) / 1000
	l.close()
	s.DurationS = time.Since(t0).Seconds()
	return writeJSON(*out, s)
}

type listFlag []string

func (f *listFlag) String() string { return strings.Join(*f, ",") }
func (f *listFlag) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*f = append(*f, p)
		}
	}
	return nil
}

func runProbe(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	modeS := fs.String("mode", "audit", "audit | kill | deny")
	denyVia := fs.String("deny-via", "fmodret", "deny mechanism in deny mode: fmodret | lsm")
	protectRunner := fs.Bool("protect-runner", true, "guard Runner.Worker and Runner.Listener memory")
	guardSelf := fs.Bool("guard-self", true, "guard this probe against signals and ptrace")
	netEvents := fs.Bool("net-events", false, "emit every connect, not only denied ones")
	eventsPath := fs.String("events", "events.jsonl", "event log (JSON lines)")
	summaryPath := fs.String("summary", "summary.json", "summary JSON path")
	readyFile := fs.String("ready-file", "", "written once every program is attached")
	stopFile := fs.String("stop-file", "", "the probe stops when this file appears")
	maxSeconds := fs.Int("max-seconds", 300, "hard lifetime limit")
	var files, deny, pids listFlag
	fs.Var(&files, "protect-file", "exact path to guard (repeatable or comma-separated)")
	fs.Var(&deny, "deny", "IPv4 address or ip:port to deny (repeatable or comma-separated)")
	fs.Var(&pids, "protect-pid", "extra pid to guard (repeatable or comma-separated)")
	_ = fs.Parse(args)

	mode := map[string]int{"audit": modeAudit, "kill": modeKill, "deny": modeDeny}[*modeS]
	if _, ok := map[string]bool{"audit": true, "kill": true, "deny": true}[*modeS]; !ok {
		return fmt.Errorf("unknown mode %q", *modeS)
	}
	if *denyVia != "fmodret" && *denyVia != "lsm" {
		return fmt.Errorf("unknown deny-via %q", *denyVia)
	}

	// Watchdog: the probe can refuse signals aimed at itself, so it must
	// always end on its own.
	hardStop := time.AfterFunc(time.Duration(*maxSeconds+15)*time.Second, func() {
		fmt.Fprintln(os.Stderr, "probe: watchdog exit")
		os.Exit(3)
	})
	defer hardStop.Stop()

	t0 := time.Now()
	s := summary{Command: "run", Mode: *modeS, Kernel: kernelRelease(), Arch: runtime.GOARCH, LSM: lsmList(), BPFLSMActive: bpfLSMActive(), Pid: os.Getpid(), Counts: map[string]uint64{}}
	if mode == modeDeny {
		s.DenyVia = *denyVia
	}
	defer func() {
		s.DurationS = time.Since(t0).Seconds()
		if err := writeJSON(*summaryPath, s); err != nil {
			fmt.Fprintln(os.Stderr, "probe: write summary:", err)
		}
	}()

	l, err := newLoader(uint32(mode), *netEvents)
	if err != nil {
		s.Errors = append(s.Errors, err.Error())
		return err
	}
	defer l.close()
	m := l.mapsColl.Maps

	// Fill the maps before attaching, so nothing runs unguarded.
	self := os.Getpid()
	selfFlags := uint32(exemptCaller)
	if *guardSelf {
		selfFlags |= guardMemory | guardKill
	}
	if err := putPid(m["protected_pids"], self, selfFlags); err != nil {
		s.Errors = append(s.Errors, "protect self: "+err.Error())
	}
	if *protectRunner {
		s.RunnerPids = findProcs("Runner.Worker", "Runner.Listener")
		for _, list := range s.RunnerPids {
			for _, pid := range list {
				// Runner processes are guarded and never treated as attackers.
				if err := putPid(m["protected_pids"], pid, guardMemory|exemptCaller); err != nil {
					s.Errors = append(s.Errors, fmt.Sprintf("protect runner %d: %v", pid, err))
				}
			}
		}
	}
	for _, p := range pids {
		pid, err := strconv.Atoi(p)
		if err != nil {
			return fmt.Errorf("bad pid %q", p)
		}
		if err := putPid(m["protected_pids"], pid, guardMemory); err != nil {
			s.Errors = append(s.Errors, fmt.Sprintf("protect pid %d: %v", pid, err))
		}
	}
	one := uint32(1)
	for _, f := range files {
		k, err := pathKey(f)
		if err != nil {
			return err
		}
		if err := m["protected_files"].Put(&k, &one); err != nil {
			s.Errors = append(s.Errors, "protect file: "+err.Error())
		}
		s.Files = append(s.Files, f)
	}
	for _, d := range deny {
		k, err := parseDeny(d)
		if err != nil {
			return err
		}
		if err := m["deny_v4"].Put(&k, &one); err != nil {
			s.Errors = append(s.Errors, "deny: "+err.Error())
		}
		s.Deny = append(s.Deny, d)
	}

	rd, err := ringbuf.NewReader(m["events"])
	if err != nil {
		s.Errors = append(s.Errors, "ringbuf: "+err.Error())
		return err
	}

	evf, err := os.Create(*eventsPath)
	if err != nil {
		return err
	}
	defer evf.Close()
	w := bufio.NewWriterSize(evf, 1<<16)
	defer w.Flush()

	var mu sync.Mutex
	var lat []uint64
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			rec, err := rd.Read()
			if err != nil {
				if errors.Is(err, ringbuf.ErrClosed) {
					return
				}
				continue
			}
			now := monoNow()
			var ev rawEvent
			if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &ev); err != nil {
				continue
			}
			mu.Lock()
			s.EventsTotal++
			s.Counts[kindNames[ev.Kind]+"/"+actionNames[ev.Action]+"/"+hookNames[ev.Hook]]++
			if now > ev.Ts {
				lat = append(lat, (now-ev.Ts)/1000)
			}
			mu.Unlock()
			writeEvent(w, &ev)
		}
	}()

	// Attach only once the reader runs, so delivery latency is not inflated
	// by events that waited for the reader during start-up.
	for _, pl := range planFor(mode, *denyVia) {
		pr := l.start(pl.name, pl.fallback)
		mu.Lock()
		s.Programs = append(s.Programs, pr)
		mu.Unlock()
	}
	s.StartupMs = float64(time.Since(t0).Microseconds()) / 1000

	if *readyFile != "" {
		if err := writeJSON(*readyFile, map[string]any{"pid": self, "startup_ms": s.StartupMs}); err != nil {
			s.Errors = append(s.Errors, "ready file: "+err.Error())
		}
	}

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	deadline := time.After(time.Duration(*maxSeconds) * time.Second)
loop:
	for {
		select {
		case sg := <-sigs:
			s.StopReason = "signal " + sg.String()
			break loop
		case <-deadline:
			s.StopReason = "max-seconds"
			break loop
		case <-tick.C:
			if *stopFile != "" {
				if _, err := os.Stat(*stopFile); err == nil {
					s.StopReason = "stop-file"
					break loop
				}
			}
		}
	}

	// Detach first, then drain what is left in the ring buffer.
	for _, lk := range l.links {
		lk.Close()
	}
	l.links = nil
	time.Sleep(200 * time.Millisecond)
	rd.Close()
	<-done

	var zero uint32
	var perCPU []uint64
	if err := m["drops"].Lookup(&zero, &perCPU); err == nil {
		for _, v := range perCPU {
			s.RingbufDrops += v
		}
	}
	mu.Lock()
	s.LatencyUs = percentiles(lat)
	mu.Unlock()
	return nil
}

func percentiles(v []uint64) map[string]uint64 {
	if len(v) == 0 {
		return nil
	}
	sort.Slice(v, func(i, j int) bool { return v[i] < v[j] })
	at := func(p float64) uint64 { return v[int(p*float64(len(v)-1))] }
	return map[string]uint64{"samples": uint64(len(v)), "p50": at(0.50), "p90": at(0.90), "p99": at(0.99), "max": v[len(v)-1]}
}

func writeEvent(w *bufio.Writer, ev *rawEvent) {
	out := map[string]any{
		"ts_ns":  ev.Ts,
		"kind":   kindNames[ev.Kind],
		"action": actionNames[ev.Action],
		"hook":   hookNames[ev.Hook],
	}
	if ev.Pid != 0 {
		out["pid"] = ev.Pid
	}
	if ev.Ppid != 0 {
		out["ppid"] = ev.Ppid
	}
	if ev.Cgroup != 0 {
		out["cgroup"] = ev.Cgroup
	}
	if c := cstr(ev.Comm[:]); c != "" {
		out["comm"] = c
	}
	switch ev.Kind {
	case 1, 3:
		out["path"] = cstr(ev.Path[:])
	case 2:
		out["target_pid"] = ev.Target
		out["ptrace_mode"] = ev.Arg
	case 4:
		out["target_pid"] = ev.Target
		out["signal"] = ev.Arg
	case 5, 6:
		if ev.Addr4 != 0 {
			b := make([]byte, 4)
			binary.LittleEndian.PutUint32(b, ev.Addr4)
			out["addr"] = net.IP(b).String()
		} else if ev.Hook == 15 {
			out["addr"] = net.IP(ev.Addr6[:]).String()
		}
		if ev.Kind == 5 {
			out["port"] = ev.Target
			out["protocol"] = ev.Arg
		}
	}
	b, _ := json.Marshal(out)
	w.Write(b)
	w.WriteByte('\n')
}
