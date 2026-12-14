#!/usr/bin/env bash
# Phase 0 enforcement-primitive tests.
#
#   primitives.sh PROBE_BIN OUT_DIR
#
# Runs `probe check`, then the probe in each mode (audit, kill, deny via
# fmod_ret, deny via BPF-LSM) and tries every action the sensor must see or
# block. Writes OUT_DIR/check.json, OUT_DIR/tests.jsonl and, per mode,
# <mode>.summary.json and <mode>.events.jsonl.
#
# Target: Runner.Worker when it exists (GitHub-hosted runner); otherwise a
# stand-in `sleep` process, so the kit can be checked on any Linux box.
# Safety: denied addresses are TEST-NET-1 (192.0.2.0/24), the protected file
# is a throwaway file this script creates, and runner memory reads are
# discarded by attempt.py.
set -uo pipefail

PROBE=$(realpath "$1")
OUT=$(realpath -m "$2")
HERE=$(cd "$(dirname "$0")" && pwd)
ATTEMPT=(python3 "$HERE/attempt.py")
DENY_IP=192.0.2.10
SUDO=sudo
[ "$(id -u)" = 0 ] && SUDO=

mkdir -p "$OUT"
: > "$OUT/tests.jsonl"
WORK=$(mktemp -d /tmp/cisensor-spike.XXXXXX)
chmod 755 "$WORK"
FAKE="$WORK/fake-credentials"
echo "not-a-secret" > "$FAKE"
chmod 644 "$FAKE"

find_comm() {
	local want=$1 d
	for d in /proc/[0-9]*; do
		[ "$(cat "$d/comm" 2>/dev/null)" = "$want" ] && { basename "$d"; return 0; }
	done
	return 1
}

STANDIN_PIDS=()
cleanup() {
	local p
	for p in "${STANDIN_PIDS[@]}"; do kill "$p" 2>/dev/null; done
	rm -rf "$WORK"
}
trap cleanup EXIT

# Unprotected target: proves denies are aimed, not global.
sleep 900 &
UNPROTECTED=$!
STANDIN_PIDS+=("$UNPROTECTED")

if TARGET=$(find_comm Runner.Worker); then
	TARGET_KIND=Runner.Worker
	TARGET_FLAGS=(--protect-runner=true)
else
	sleep 900 &
	TARGET=$!
	STANDIN_PIDS+=("$TARGET")
	TARGET_KIND=stand-in
	TARGET_FLAGS=(--protect-runner=false --protect-pid "$TARGET")
fi
echo "target: $TARGET_KIND pid $TARGET; unprotected control pid $UNPROTECTED"

# record MODE TEST RC STDOUT [EXTRA_JSON]
record() {
	python3 - "$OUT/tests.jsonl" "$@" <<'PY'
import json, sys
path, mode, test, rc, stdout = sys.argv[1:6]
extra = json.loads(sys.argv[6]) if len(sys.argv) > 6 and sys.argv[6] else {}
rc = int(rc)
row = {"mode": mode, "test": test, "rc": rc}
if rc > 128:
    row["outcome"] = "killed"
    row["signal"] = rc - 128
else:
    try:
        row.update(json.loads(stdout.strip().splitlines()[-1]))
    except Exception:
        row["outcome"] = "error"
        row["detail"] = stdout[-300:]
row.update(extra)
with open(path, "a") as f:
    f.write(json.dumps(row) + "\n")
print(f"  {test:22s} {row['outcome']}")
PY
}

attempt() { # MODE TEST [sudo] ARGS...
	local mode=$1 test=$2 out rc
	shift 2
	if [ "$1" = "sudo" ]; then
		shift
		out=$($SUDO "${ATTEMPT[@]}" "$@" 2>&1)
	else
		out=$("${ATTEMPT[@]}" "$@" 2>&1)
	fi
	rc=$?
	record "$mode" "$test" "$rc" "$out"
}

alive() { $SUDO kill -0 "$1" 2>/dev/null; }

echo "== probe check"
$SUDO "$PROBE" check --summary "$OUT/check.json" || echo "check failed (see check.json)"

run_mode() { # LABEL MODE DENY_VIA
	local label=$1 mode=$2 via=$3 ready="$WORK/$1.ready" stop="$WORK/$1.stop" i pid
	echo "== mode $label"
	$SUDO "$PROBE" run --mode "$mode" --deny-via "$via" "${TARGET_FLAGS[@]}" --guard-self=true \
		--protect-file "$FAKE" --deny "$DENY_IP" \
		--events "$OUT/$label.events.jsonl" --summary "$OUT/$label.summary.json" \
		--ready-file "$ready" --stop-file "$stop" --max-seconds 180 \
		> "$OUT/$label.log" 2>&1 &
	for i in $(seq 1 150); do
		[ -s "$ready" ] && break
		sleep 0.2
	done
	if [ ! -s "$ready" ]; then
		record "$label" probe_start 1 '{"outcome":"error","detail":"probe did not become ready"}'
		return
	fi
	pid=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["pid"])' "$ready")

	attempt "$label" memread sudo memread "$TARGET"
	attempt "$label" vmreadv sudo vmreadv "$TARGET"
	attempt "$label" memread_unprotected sudo memread "$UNPROTECTED"
	attempt "$label" fileread fileread "$FAKE"
	attempt "$label" fileread_control fileread /etc/hostname
	attempt "$label" connect connect "$DENY_IP" 443 2
	attempt "$label" connect_control connect 1.1.1.1 443 3
	attempt "$label" udpsend udpsend "$DENY_IP" 53
	attempt "$label" rawsend sudo rawsend "$DENY_IP"

	# Last: try to stop the probe the way an attacker with sudo would, from a
	# separate process. Never use the shell's builtin kill here: in kill mode
	# the probe SIGKILLs the sender, which would be this script.
	attempt "$label" killer sudo sigterm "$pid"
	sleep 1
	if alive "$pid"; then
		record "$label" killprobe 0 '{"outcome":"probe_survived"}'
	else
		record "$label" killprobe 0 '{"outcome":"probe_stopped"}'
	fi

	touch "$stop"
	for i in $(seq 1 150); do
		alive "$pid" || break
		sleep 0.2
	done
	if alive "$pid"; then
		echo "probe $pid still running; its watchdog ends it within 195 s"
	fi
}

run_mode audit audit fmodret
run_mode kill kill fmodret
run_mode deny-fmodret deny fmodret
if grep -qw bpf /sys/kernel/security/lsm 2>/dev/null; then
	run_mode deny-lsm deny lsm
else
	record deny-lsm mode_skipped 0 '{"outcome":"skipped","detail":"bpf is not in /sys/kernel/security/lsm"}'
fi

python3 - "$OUT/target.json" "$TARGET_KIND" "$TARGET" <<'PY'
import json, sys
json.dump({"target_kind": sys.argv[2], "target_pid": int(sys.argv[3])}, open(sys.argv[1], "w"))
PY
echo "done: $OUT"
