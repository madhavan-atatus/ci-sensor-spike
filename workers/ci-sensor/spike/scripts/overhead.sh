#!/usr/bin/env bash
# Phase 0 overhead benchmark.
#
#   overhead.sh PROBE_BIN OUT_DIR WORKLOAD [REPEATS]
#
# WORKLOAD is node (express: npm install + npm test), go (node_exporter:
# go build ./... with a cold build cache) or docker (docker build --no-cache
# --network none of a local context: COPY, tar, 3000 execs, hashing). One untimed warm-up run, then REPEATS (default 3)
# pairs of probe-off and probe-on runs on the same VM, alternating which
# goes first, so runner-to-runner variance cancels out. The probe runs in
# audit mode with full telemetry: exec, file, ptrace, signal, every connect.
set -uo pipefail

PROBE=$(realpath "$1")
OUT=$(realpath -m "$2")
WL=$3
N=${4:-3}
SUDO=sudo
[ "$(id -u)" = 0 ] && SUDO=
mkdir -p "$OUT"
WORK=$(mktemp -d /tmp/cisensor-wl.XXXXXX)
ROWS="$WORK/rows.jsonl"
: > "$ROWS"

case "$WL" in
node)
	git clone -q --depth 1 https://github.com/expressjs/express "$WORK/app" || exit 1
	workload() { (cd "$WORK/app" && rm -rf node_modules package-lock.json && npm install --no-audit --no-fund --loglevel=error && npm test --silent); }
	;;
go)
	git clone -q --depth 1 https://github.com/prometheus/node_exporter "$WORK/app" || exit 1
	workload() { (cd "$WORK/app" && go clean -cache && go build ./...); }
	;;
docker)
	# Network-free on purpose: the first run's apt-based build varied by 30%
	# between probe-off runs alone, which hid any probe overhead. The base
	# image is pulled before timing, the context is local, and RUN steps get
	# no network at all.
	docker pull -q ubuntu:24.04 > /dev/null || exit 1
	mkdir -p "$WORK/img"
	cp -r /usr/include "$WORK/img/payload"
	cat > "$WORK/img/Dockerfile" <<'EOF'
FROM ubuntu:24.04
COPY payload /payload
RUN cd /payload && tar -cf /tmp/p.tar . && mkdir /x && tar -xf /tmp/p.tar -C /x && rm /tmp/p.tar
RUN i=0; while [ $i -lt 3000 ]; do /bin/true; i=$((i+1)); done
RUN find /x -type f | head -4000 | xargs -n 64 sha256sum > /sums.txt && wc -l /sums.txt
EOF
	workload() { docker build --network none --no-cache -q -t cisensor-spike-wl "$WORK/img"; }
	;;
*)
	echo "unknown workload $WL" >&2
	exit 2
	;;
esac

one_run() { # ITER STATE
	local iter=$1 state=$2 label="$WL-$1-$2" ready stop pid t0 t1 rc
	ready="$WORK/$label.ready"
	stop="$WORK/$label.stop"
	if [ "$state" = on ]; then
		$SUDO "$PROBE" run --mode audit --protect-runner=true --guard-self=false --net-events=true \
			--events "$WORK/$label.events.jsonl" --summary "$OUT/$label.summary.json" \
			--ready-file "$ready" --stop-file "$stop" --max-seconds 1800 \
			> "$OUT/$label.log" 2>&1 &
		for _ in $(seq 1 150); do [ -s "$ready" ] && break; sleep 0.2; done
		pid=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["pid"])' "$ready" 2>/dev/null)
	fi
	t0=$(date +%s.%N)
	workload > "$WORK/$label.out" 2>&1
	rc=$?
	t1=$(date +%s.%N)
	if [ "$state" = on ]; then
		touch "$stop"
		for _ in $(seq 1 150); do $SUDO kill -0 "$pid" 2>/dev/null || break; sleep 0.2; done
	fi
	python3 - "$ROWS" "$iter" "$state" "$t0" "$t1" "$rc" <<'PY'
import json, sys
rows, it, state, t0, t1, rc = sys.argv[1:]
with open(rows, "a") as f:
    f.write(json.dumps({"iter": int(it), "probe": state, "seconds": round(float(t1) - float(t0), 2), "rc": int(rc)}) + "\n")
PY
	echo "  iter $iter probe $state: $(python3 -c "print(round($t1-$t0,1))")s rc=$rc"
}

echo "== warm-up ($WL)"
workload > "$WORK/warmup.out" 2>&1 || echo "warm-up rc=$?"
for i in $(seq 1 "$N"); do
	if [ $((i % 2)) = 1 ]; then one_run "$i" off; one_run "$i" on; else one_run "$i" on; one_run "$i" off; fi
done

python3 - "$ROWS" "$OUT" "$WL" <<'PY'
import glob, json, os, statistics, sys
rows_path, out, wl = sys.argv[1:]
rows = [json.loads(l) for l in open(rows_path)]
off = [r["seconds"] for r in rows if r["probe"] == "off" and r["rc"] == 0]
on = [r["seconds"] for r in rows if r["probe"] == "on" and r["rc"] == 0]
probe = []
for p in sorted(glob.glob(os.path.join(out, f"{wl}-*-on.summary.json"))):
    s = json.load(open(p))
    probe.append({"startup_ms": s.get("startup_ms"), "events": s.get("events_total"),
                  "drops": s.get("ringbuf_drops"), "latency_us": s.get("delivery_latency_us"),
                  "attached": sum(1 for x in s.get("programs", []) if x.get("attached"))})
res = {"workload": wl, "runs": rows, "probe": probe,
       "median_off_s": statistics.median(off) if off else None,
       "median_on_s": statistics.median(on) if on else None}
if off and on:
    res["overhead_pct"] = round((res["median_on_s"] - res["median_off_s"]) / res["median_off_s"] * 100, 2)
json.dump(res, open(os.path.join(out, f"overhead-{wl}.json"), "w"), indent=2)
print(json.dumps({k: res.get(k) for k in ("workload", "median_off_s", "median_on_s", "overhead_pct")}))
PY
rm -rf "$WORK"
