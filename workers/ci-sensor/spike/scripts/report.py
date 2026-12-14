#!/usr/bin/env python3
"""Build the Phase 0 report from the downloaded job artifacts.

Usage: report.py RESULTS_DIR REPORT.md

RESULTS_DIR holds one folder per artifact: primitives-<runner>,
dns-<runner>, overhead-<runner>-<workload>.
"""
import glob
import json
import os
import sys
from datetime import datetime, timezone

# Expected outcome per mode and test. "!x" means anything except x.
EXPECT = {
    "audit": {"memread": "ok", "vmreadv": "ok", "fileread": "ok", "connect": "!eperm",
              "udpsend": "ok", "rawsend": "ok", "killer": "ok", "killprobe": "probe_stopped"},
    "kill": {"memread": "killed", "vmreadv": "killed", "fileread": "killed", "connect": "eperm",
             "udpsend": "eperm", "rawsend": "eperm", "killer": "killed", "killprobe": "probe_stopped"},
    "deny-fmodret": {"memread": "eperm", "vmreadv": "eperm", "fileread": "eperm", "connect": "eperm",
                     "udpsend": "eperm", "rawsend": "eperm", "killer": "eperm", "killprobe": "probe_survived"},
    "deny-lsm": {"memread": "eperm", "vmreadv": "eperm", "fileread": "eperm", "connect": "eperm",
                 "udpsend": "eperm", "rawsend": "eperm", "killer": "eperm", "killprobe": "probe_survived"},
}
CONTROLS = {"memread_unprotected": "ok", "fileread_control": "ok", "connect_control": "ok"}
TESTS = ["memread", "vmreadv", "fileread", "connect", "udpsend", "rawsend", "killer", "killprobe",
         "memread_unprotected", "fileread_control", "connect_control"]
MODES = ["audit", "kill", "deny-fmodret", "deny-lsm"]


def load(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def matches(expected, got):
    if expected.startswith("!"):
        return got not in ("", None, expected[1:]) and got != "error"
    return got == expected


def runner_of(dirname, prefix):
    return os.path.basename(dirname)[len(prefix):]


def table(header, rows):
    out = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    for r in rows:
        out.append("| " + " | ".join(str(c) for c in r) + " |")
    return "\n".join(out)


def short(s, n=70):
    s = (s or "").replace("|", "/").replace("\n", " ")
    return s if len(s) <= n else s[: n - 3] + "..."


def main():
    root, report_path = sys.argv[1], sys.argv[2]
    prim_dirs = sorted(glob.glob(os.path.join(root, "primitives-*")))
    dns_dirs = sorted(glob.glob(os.path.join(root, "dns-*")))
    over_dirs = sorted(glob.glob(os.path.join(root, "overhead-*")))
    lines = ["# CI runner sensor - Phase 0 results", ""]
    run_url = ""
    if os.environ.get("GITHUB_RUN_ID"):
        run_url = f"{os.environ.get('GITHUB_SERVER_URL', '')}/{os.environ.get('GITHUB_REPOSITORY', '')}/actions/runs/{os.environ['GITHUB_RUN_ID']}"
    lines.append(f"Generated {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}. {('Run: ' + run_url) if run_url else ''}")
    lines.append("")

    # 1. Kernel facts
    lines += ["## 1. Kernel facts", ""]
    rows = []
    for d in prim_dirs:
        f = load(os.path.join(d, "facts.json"), {})
        cfg = (f.get("kernel_config") or {}).get("values", {})
        lsm = f.get("lsm", "")
        rows.append([
            runner_of(d, "primitives-"), f.get("kernel", "?"), f.get("arch", "?"),
            "yes" if f.get("btf_vmlinux") else "no",
            short(lsm, 60), "yes" if "bpf" in lsm.split(",") else "no",
            cfg.get("CONFIG_BPF_LSM", "?"), cfg.get("CONFIG_BPF_KPROBE_OVERRIDE", "?"),
            cfg.get("CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS", "?"),
            "yes" if f.get("cgroup_v2") else "no",
            "yes" if (f.get("tools") or {}).get("nft") else "no",
            "yes" if f.get("sudo_nopasswd") else "no",
            "running" if (f.get("runner_processes") or {}).get("auditd") else "not running",
        ])
    lines.append(table(["Runner", "Kernel", "Arch", "BTF", "LSM list", "bpf LSM on", "CONFIG_BPF_LSM",
                        "KPROBE_OVERRIDE", "Trampolines", "cgroup v2", "nft", "sudo", "auditd"], rows))
    lines.append("")

    # 2. Program load matrix
    lines += ["## 2. Program load and attach (`probe check`)", ""]
    checks = {runner_of(d, "primitives-"): load(os.path.join(d, "check.json"), {}) for d in prim_dirs}
    names = []
    for c in checks.values():
        for p in c.get("programs", []):
            if p["name"] not in names:
                names.append(p["name"])
    rows = []
    for n in names:
        row = [n]
        for r, c in checks.items():
            p = next((x for x in c.get("programs", []) if x["name"] == n), None)
            if not p:
                row.append("-")
            elif p.get("attached"):
                row.append("attached")
            elif p.get("skipped"):
                row.append("inactive (bpf LSM off)")
            else:
                row.append("FAIL: " + short(p.get("error"), 60))
        rows.append(row)
    lines.append(table(["Program"] + list(checks.keys()), rows))
    lines.append("")

    # 3. Primitives
    lines += ["## 3. Enforcement primitives", "",
              "Each cell: outcome, then PASS or FAIL against the expected outcome for that mode.", ""]
    verdicts = {}
    for d in prim_dirs:
        r = runner_of(d, "primitives-")
        target = load(os.path.join(d, "target.json"), {})
        results = {}
        try:
            for line in open(os.path.join(d, "tests.jsonl")):
                row = json.loads(line)
                results[(row["mode"], row["test"])] = row
        except OSError:
            pass
        lines.append(f"### {r} (target: {target.get('target_kind', '?')})")
        lines.append("")
        rows = []
        mode_ok = {}
        for t in TESTS:
            row = [t]
            for m in MODES:
                got = results.get((m, t))
                skipped = results.get((m, "mode_skipped"))
                if skipped:
                    row.append("skipped")
                    continue
                if not got:
                    row.append("-")
                    mode_ok[m] = False
                    continue
                exp = CONTROLS.get(t) or EXPECT[m].get(t)
                ok = matches(exp, got.get("outcome"))
                mode_ok[m] = mode_ok.get(m, True) and ok
                row.append(f"{got.get('outcome')} {'PASS' if ok else 'FAIL'}")
            rows.append(row)
        lines.append(table(["Test"] + MODES, rows))
        lines.append("")
        if mode_ok.get("deny-lsm"):
            level = "deny via BPF-LSM"
        elif mode_ok.get("deny-fmodret"):
            level = "deny via fmod_ret"
        elif mode_ok.get("kill"):
            level = "kill"
        elif mode_ok.get("audit"):
            level = "detect"
        else:
            level = "none (audit mode failed)"
        verdicts[r] = level
        lines.append(f"Best working enforcement level: **{level}**")
        lines.append("")

        # Delivery latency and event counts per mode
        rows = []
        for m in MODES:
            s = load(os.path.join(d, f"{m}.summary.json"))
            if not s:
                continue
            lat = s.get("delivery_latency_us") or {}
            att = sum(1 for p in s.get("programs", []) if p.get("attached"))
            rows.append([m, f"{att}/{len(s.get('programs', []))}", s.get("startup_ms"), s.get("events_total"),
                         s.get("ringbuf_drops"), lat.get("p50", "-"), lat.get("p99", "-"), lat.get("max", "-")])
        if rows:
            lines.append(table(["Mode", "Programs attached", "Startup ms", "Events", "Drops",
                                "Delivery p50 us", "p99 us", "max us"], rows))
            lines.append("")

    # 4. DNS
    lines += ["## 4. DNS without restarts", ""]
    for d in dns_dirs:
        r = runner_of(d, "dns-")
        res = load(os.path.join(d, "dns-results.json"), [])
        lines.append(f"### {r}")
        lines.append("")
        lines.append(table(["Check", "Status", "Detail"], [[x["check"], x["status"], short(x["detail"], 90)] for x in res]))
        lines.append("")

    # 5. Overhead
    lines += ["## 5. Overhead (audit mode, full telemetry)", ""]
    rows = []
    for d in over_dirs:
        for p in glob.glob(os.path.join(d, "overhead-*.json")):
            o = load(p, {})
            probe = o.get("probe") or []
            starts = [x.get("startup_ms") for x in probe if x.get("startup_ms") is not None]
            events = [x.get("events") for x in probe if x.get("events") is not None]
            rows.append([runner_of(d, "overhead-"), o.get("workload"), o.get("median_off_s"), o.get("median_on_s"),
                         o.get("overhead_pct"), max(starts) if starts else "-", max(events) if events else "-"])
    lines.append(table(["Runner / workload", "Workload", "Median off s", "Median on s", "Overhead %",
                        "Max startup ms", "Max events per run"], rows))
    lines.append("")

    # 6. Summary
    lines += ["## 6. Summary", ""]
    lines.append(table(["Runner", "Best enforcement level"], [[k, v] for k, v in verdicts.items()]))
    lines.append("")
    with open(report_path, "w") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
