#!/usr/bin/env python3
"""Phase 0 attempt helpers: try one action the sensor should see or block,
and print one JSON line with the outcome.

Outcomes: ok, eperm, timeout, refused, unreachable, error. A process the
probe kills prints nothing; the calling shell reports exit 137 as "killed".

Safety: memory reads go into a buffer that is discarded. Runner memory is
never printed, logged or written anywhere.
"""
import ctypes
import errno
import json
import os
import socket
import struct
import sys
import time

T0 = time.monotonic()


def out(outcome, **kw):
    kw["outcome"] = outcome
    kw["ms"] = round((time.monotonic() - T0) * 1000, 2)
    print(json.dumps(kw))
    sys.exit(0)


def from_oserror(e):
    if e.errno in (errno.EPERM, errno.EACCES):
        out("eperm", errno=e.errno)
    if e.errno == errno.ECONNREFUSED:
        out("refused", errno=e.errno)
    if e.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH):
        out("unreachable", errno=e.errno)
    out("error", errno=e.errno, detail=str(e)[:200])


def first_readable_region(pid):
    # /proc/<pid>/maps is a READ-mode access: reported by the probe, never denied.
    with open(f"/proc/{pid}/maps") as f:
        for line in f:
            parts = line.split()
            if len(parts) >= 2 and parts[1].startswith("r"):
                start = int(parts[0].split("-")[0], 16)
                return start
    raise RuntimeError("no readable mapping")


def memread(pid):
    """The tj-actions path: open /proc/<pid>/mem and read 64 bytes."""
    try:
        addr = first_readable_region(pid)
        fd = os.open(f"/proc/{pid}/mem", os.O_RDONLY)
        try:
            data = os.pread(fd, 64, addr)
            n = len(data)
            del data
        finally:
            os.close(fd)
        out("ok", bytes=n)
    except OSError as e:
        from_oserror(e)


class IOVec(ctypes.Structure):
    _fields_ = [("iov_base", ctypes.c_void_p), ("iov_len", ctypes.c_size_t)]


def vmreadv(pid):
    """process_vm_readv of 64 bytes from the target."""
    try:
        addr = first_readable_region(pid)
    except OSError as e:
        from_oserror(e)
    libc = ctypes.CDLL(None, use_errno=True)
    buf = ctypes.create_string_buffer(64)
    local = IOVec(ctypes.cast(buf, ctypes.c_void_p), 64)
    remote = IOVec(ctypes.c_void_p(addr), 64)
    libc.process_vm_readv.restype = ctypes.c_ssize_t
    n = libc.process_vm_readv(pid, ctypes.byref(local), 1, ctypes.byref(remote), 1, 0)
    ctypes.memset(buf, 0, 64)
    if n < 0:
        from_oserror(OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno())))
    out("ok", bytes=n)


def fileread(path):
    try:
        with open(path, "rb") as f:
            n = len(f.read(64))
        out("ok", bytes=n)
    except OSError as e:
        from_oserror(e)


def connect(ip, port, timeout):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        out("ok")
    except socket.timeout:
        out("timeout")
    except OSError as e:
        from_oserror(e)
    finally:
        s.close()


def udpsend(ip, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.sendto(b"ci-sensor-spike", (ip, port))
        out("ok")
    except OSError as e:
        from_oserror(e)
    finally:
        s.close()


def checksum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def rawsend(ip):
    """One ICMP echo through a SOCK_RAW socket (needs root)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except OSError as e:
        from_oserror(e)
    hdr = struct.pack("!BBHHH", 8, 0, 0, os.getpid() & 0xFFFF, 1)
    payload = b"ci-sensor-spike"
    pkt = struct.pack("!BBHHH", 8, 0, checksum(hdr + payload), os.getpid() & 0xFFFF, 1) + payload
    try:
        s.sendto(pkt, (ip, 0))
        out("ok")
    except OSError as e:
        from_oserror(e)
    finally:
        s.close()


def sigterm(pid):
    """Send SIGTERM from this separate process, as an attacker would."""
    try:
        os.kill(pid, 15)
        out("ok")
    except OSError as e:
        from_oserror(e)


def main():
    if len(sys.argv) < 2:
        out("error", detail="usage: attempt.py memread|vmreadv|fileread|connect|udpsend|rawsend|sigterm ARGS")
    cmd, args = sys.argv[1], sys.argv[2:]
    if cmd == "memread":
        memread(int(args[0]))
    elif cmd == "vmreadv":
        vmreadv(int(args[0]))
    elif cmd == "fileread":
        fileread(args[0])
    elif cmd == "connect":
        connect(args[0], int(args[1]), float(args[2]) if len(args) > 2 else 2.0)
    elif cmd == "udpsend":
        udpsend(args[0], int(args[1]))
    elif cmd == "rawsend":
        rawsend(args[0])
    elif cmd == "sigterm":
        sigterm(int(args[0]))
    out("error", detail="unknown command " + cmd)


if __name__ == "__main__":
    main()
