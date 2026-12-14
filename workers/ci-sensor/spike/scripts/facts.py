#!/usr/bin/env python3
"""Collect the kernel and runner facts Phase 0 needs, as one JSON document.

Usage: sudo python3 facts.py OUT.json   (root is needed for the kernel
config, kallsyms addresses and the error-injection list; it still runs
without root and marks what it could not read).
"""
import gzip
import json
import os
import platform
import shutil
import subprocess
import sys

CONFIG_KEYS = [
    "CONFIG_BPF", "CONFIG_BPF_SYSCALL", "CONFIG_BPF_JIT", "CONFIG_BPF_JIT_ALWAYS_ON",
    "CONFIG_DEBUG_INFO_BTF", "CONFIG_BPF_LSM", "CONFIG_BPF_KPROBE_OVERRIDE",
    "CONFIG_FUNCTION_ERROR_INJECTION", "CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS",
    "CONFIG_DYNAMIC_FTRACE_WITH_ARGS", "CONFIG_FPROBE", "CONFIG_CGROUP_BPF",
    "CONFIG_BPF_EVENTS", "CONFIG_SECURITY", "CONFIG_SECURITY_YAMA", "CONFIG_LSM",
    "CONFIG_AUDIT", "CONFIG_NF_TABLES", "CONFIG_NETFILTER_XT_TARGET_NFLOG",
]

HOOK_FUNCS = [
    "security_ptrace_access_check", "security_file_open", "security_task_kill",
    "security_bpf", "security_socket_create", "security_bprm_check",
    "proc_mem_open", "mem_open", "process_vm_rw",
]


def read(path, default=None):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError as e:
        return default if default is not None else f"unreadable: {e.strerror}"


def run(cmd, timeout=10):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return {"rc": p.returncode, "out": p.stdout.strip()[:4000], "err": p.stderr.strip()[:1000]}
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"rc": None, "error": str(e)[:300]}


def kernel_config():
    rel = platform.release()
    text = None
    for path in (f"/boot/config-{rel}", "/proc/config.gz"):
        try:
            if path.endswith(".gz"):
                with gzip.open(path, "rt") as f:
                    text = f.read()
            else:
                with open(path) as f:
                    text = f.read()
            source = path
            break
        except OSError:
            continue
    if text is None:
        return {"source": None}
    vals = {}
    for line in text.splitlines():
        for k in CONFIG_KEYS:
            if line.startswith(k + "="):
                vals[k] = line.split("=", 1)[1].strip('"')
            elif line == f"# {k} is not set":
                vals[k] = "n"
    return {"source": source, "values": {k: vals.get(k, "absent") for k in CONFIG_KEYS}}


def kallsyms():
    found = {f: False for f in HOOK_FUNCS}
    try:
        with open("/proc/kallsyms") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 3 and parts[2] in found:
                    found[parts[2]] = True
    except OSError as e:
        return {"error": e.strerror}
    return found


def error_injection():
    path = "/sys/kernel/debug/error_injection/list"
    try:
        with open(path) as f:
            names = {line.split()[0] for line in f if line.strip()}
    except OSError as e:
        return {"readable": False, "error": e.strerror}
    return {"readable": True, "count": len(names),
            **{fn: fn in names for fn in HOOK_FUNCS if fn.startswith("security_")}}


def procs(names):
    found = {n: [] for n in names}
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        comm = read(f"/proc/{pid}/comm", "")
        if comm in found:
            found[comm].append(int(pid))
    return found


def main():
    out_path = sys.argv[1] if len(sys.argv) > 1 else "facts.json"
    facts = {
        "runner_image": os.environ.get("ImageOS", "") + " " + os.environ.get("ImageVersion", ""),
        "runner_label": os.environ.get("SPIKE_RUNNER", ""),
        "kernel": platform.release(),
        "arch": platform.machine(),
        "is_root": os.geteuid() == 0,
        "os_release": read("/etc/os-release").splitlines()[:4],
        "btf_vmlinux": os.path.exists("/sys/kernel/btf/vmlinux"),
        "lsm": read("/sys/kernel/security/lsm"),
        "cgroup_v2": os.path.exists("/sys/fs/cgroup/cgroup.controllers"),
        "unprivileged_bpf_disabled": read("/proc/sys/kernel/unprivileged_bpf_disabled"),
        "bpf_jit_enable": read("/proc/sys/net/core/bpf_jit_enable"),
        "yama_ptrace_scope": read("/proc/sys/kernel/yama/ptrace_scope"),
        "kernel_lockdown": read("/sys/kernel/security/lockdown"),
        "kernel_config": kernel_config(),
        "hook_functions_in_kallsyms": kallsyms(),
        "error_injection": error_injection(),
        "runner_processes": procs(["Runner.Worker", "Runner.Listener", "auditd", "systemd-resolve", "dockerd", "containerd"]),
        "tools": {t: bool(shutil.which(t)) for t in ["sudo", "docker", "nft", "iptables", "auditctl", "bpftool", "clang", "dig", "resolvectl"]},
        "sudo_nopasswd": run(["sudo", "-n", "true"])["rc"] == 0,
        "iptables_version": run(["iptables", "--version"]).get("out", ""),
        "resolv_conf": read("/etc/resolv.conf").splitlines()[:8],
        "resolvectl_dns": run(["resolvectl", "dns"]).get("out", ""),
        "docker_daemon_json": read("/etc/docker/daemon.json", "absent"),
        "docker_bridge_ip": run(["ip", "-4", "-o", "addr", "show", "docker0"]).get("out", ""),
        "nproc": os.cpu_count(),
        "mem_total": read("/proc/meminfo").splitlines()[0] if os.path.exists("/proc/meminfo") else "",
    }
    with open(out_path, "w") as f:
        json.dump(facts, f, indent=2)
    print(json.dumps({"kernel": facts["kernel"], "arch": facts["arch"], "btf": facts["btf_vmlinux"], "lsm": facts["lsm"]}))


if __name__ == "__main__":
    main()
