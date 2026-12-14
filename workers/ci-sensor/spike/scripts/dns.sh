#!/usr/bin/env bash
# Phase 0 DNS test, for GitHub-hosted Ubuntu runners.
#
#   dns.sh PROBE_BIN OUT_DIR
#
# 1. Starts the probe's DNS forwarder as uid 65534 on 127.0.0.1:5353 (and
#    172.17.0.1:5353 when docker0 exists).
# 2. With nftables only (no restart of systemd-resolved or Docker):
#    - redirects every UDP/53 packet the host sends, except the forwarder's
#      own, to the forwarder. That covers systemd-resolved's upstream queries
#      and tools that query a server directly;
#    - redirects UDP/53 arriving from docker0 and user-defined bridges.
# 3. Runs lookups from the host and from containers, and checks that the
#    forwarder saw every name.
# 4. Reverts and checks that DNS still works on the host and in Docker.
# Writes OUT_DIR/dns-results.json, dns.jsonl and dns-summary.json.
set -uo pipefail

PROBE=$(realpath "$1")
OUT=$(realpath -m "$2")
SUDO=sudo
[ "$(id -u)" = 0 ] && SUDO=
mkdir -p "$OUT"
WORK=$(mktemp -d /tmp/cisensor-dns.XXXXXX)
chmod 777 "$WORK"
cp "$PROBE" "$WORK/probe"
chmod 755 "$WORK/probe"
RESULTS="$WORK/results.tsv"
: > "$RESULTS"
TABLE=cisensor_spike

note() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "$RESULTS"; echo "  $1: $2 $3"; }

revert() {
	$SUDO nft delete table inet "$TABLE" 2>/dev/null
	touch "$WORK/stop"
	docker network rm cisensor-spike-net >/dev/null 2>&1
}
trap revert EXIT

# Upstream: the resolver systemd-resolved uses today.
UPSTREAM=$(resolvectl dns 2>/dev/null | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -1)
[ -z "$UPSTREAM" ] && UPSTREAM=$(grep -oE '^nameserver ([0-9]{1,3}\.){3}[0-9]{1,3}' /run/systemd/resolve/resolv.conf 2>/dev/null | awk '{print $2}' | head -1)
if [ -z "$UPSTREAM" ]; then
	note setup fail "no upstream resolver found"
	exit 0
fi
note upstream ok "$UPSTREAM"

if ! command -v nft >/dev/null; then
	t0=$(date +%s)
	$SUDO apt-get install -y -qq nftables >/dev/null 2>&1
	note nft_install "$(command -v nft >/dev/null && echo ok || echo fail)" "$(( $(date +%s) - t0 ))s"
fi

LISTEN=127.0.0.1:5353
HAVE_DOCKER=0
if ip -4 addr show docker0 2>/dev/null | grep -q 172.17.0.1; then
	LISTEN="$LISTEN,172.17.0.1:5353"
	HAVE_DOCKER=1
fi

$SUDO setpriv --reuid=65534 --regid=65534 --clear-groups \
	"$WORK/probe" dns --listen "$LISTEN" --upstream "$UPSTREAM:53" \
	--log "$WORK/dns.jsonl" --summary "$WORK/dns-summary.json" \
	--ready-file "$WORK/ready" --stop-file "$WORK/stop" --max-seconds 600 \
	> "$WORK/forwarder.log" 2>&1 &
for _ in $(seq 1 50); do [ -s "$WORK/ready" ] && break; sleep 0.2; done
if [ ! -s "$WORK/ready" ]; then
	note forwarder fail "$(tail -c 300 "$WORK/forwarder.log")"
	cp "$WORK/forwarder.log" "$OUT/" 2>/dev/null
	exit 0
fi
note forwarder ok "$LISTEN"

RULES="table inet $TABLE {
	chain output {
		type nat hook output priority -110; policy accept;
		meta skuid != 65534 ip daddr != 127.0.0.0/8 udp dport 53 redirect to :5353
	}
	chain prerouting {
		type nat hook prerouting priority -110; policy accept;
		iifname \"docker0\" udp dport 53 dnat ip to 172.17.0.1:5353
		iifname \"br-*\" udp dport 53 dnat ip to 172.17.0.1:5353
	}
}"
if echo "$RULES" | $SUDO nft -f - 2> "$WORK/nft.err"; then
	note nft_rules ok "no restart of systemd-resolved or Docker"
else
	note nft_rules fail "$(head -c 300 "$WORK/nft.err")"
	exit 0
fi
$SUDO resolvectl flush-caches 2>/dev/null

seen() { sleep 1; grep -q "\"qname\":\"$1\"" "$WORK/dns.jsonl"; }
check() { # NAME DOMAIN CMD...
	local name=$1 domain=$2 rc
	shift 2
	timeout 60 "$@" > /dev/null 2>&1
	rc=$?
	if seen "$domain"; then note "$name" ok "rc=$rc, $domain seen by forwarder"; else note "$name" fail "rc=$rc, $domain NOT seen"; fi
}

check host_getent github.com getent ahosts github.com
check host_curl example.com curl -sS -o /dev/null -m 15 https://example.com
if command -v dig >/dev/null; then
	check host_dig_direct example.org dig +short +time=3 +tries=1 @8.8.8.8 example.org
fi
if [ "$HAVE_DOCKER" = 1 ]; then
	timeout 120 docker pull -q busybox:1.36 > /dev/null 2>&1
	check docker_default_bridge example.net docker run --rm busybox:1.36 nslookup example.net
	docker network create cisensor-spike-net > /dev/null 2>&1
	check docker_user_network iana.org docker run --rm --network cisensor-spike-net busybox:1.36 nslookup iana.org
fi

# Revert, then prove DNS still works without our rules.
revert
trap - EXIT
sleep 1
if timeout 20 getent ahosts www.wikipedia.org > /dev/null; then note host_after_revert ok ""; else note host_after_revert fail ""; fi
if [ "$HAVE_DOCKER" = 1 ]; then
	if timeout 60 docker run --rm busybox:1.36 nslookup www.wikipedia.org > /dev/null 2>&1; then note docker_after_revert ok ""; else note docker_after_revert fail ""; fi
fi

for _ in $(seq 1 25); do [ -s "$WORK/dns-summary.json" ] && break; sleep 0.2; done
cp "$WORK/dns.jsonl" "$WORK/dns-summary.json" "$WORK/forwarder.log" "$OUT/" 2>/dev/null
python3 - "$RESULTS" "$OUT/dns-results.json" <<'PY'
import json, sys
rows = []
for line in open(sys.argv[1]):
    name, status, detail = (line.rstrip("\n").split("\t") + ["", ""])[:3]
    rows.append({"check": name, "status": status, "detail": detail})
json.dump(rows, open(sys.argv[2], "w"), indent=2)
PY
rm -rf "$WORK"
echo "done: $OUT"
