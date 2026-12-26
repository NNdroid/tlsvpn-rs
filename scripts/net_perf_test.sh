#!/usr/bin/env bash
# net_perf_test.sh — end-to-end network tests over a REAL TAP tunnel:
#
#   * ping        (v4 + v6: RTT avg, packet loss; asserts 0% loss)
#   * traceroute  (v4 + v6: gateway must answer through the tunnel)
#   * throughput  (iperf3 up/down if installed; librespeed if
#                  LIBRESPEED_CLI + a backend binary are available)
#
# Requirements: root + the full RTNL path over a real TAP device — create,
# bring the link up, and assign addresses. Anything short of that prints
# SKIP with the precise missing step and exits 0, keeping CI green.
#
# Server and client run in separate network namespaces connected only by a
# veth underlay. Their 10.77.0.x / fd77:: tunnel addresses therefore cannot
# become local addresses in the same namespace and bypass the TAP/tunnel path.
# The measured throughput is local-machine tunnel-stack throughput
# (TAP + TLS + inner crypto + vswitch), not physical-network throughput.
#
# Env:
#   BIN_SRV / BIN_CLI       server/client binary paths (required)
#   FLAVOR_SRV / FLAVOR_CLI "rs" | "go" (default rs)
#   PORT                    tunnel TCP port (default 18600)
#   PSK                     tunnel secret (default: openssl rand -hex 16)
#   IPERF_MIN_MBPS          throughput assert threshold (default 100)
#   PERF_CONNS              parallel TLSVPN connections (default 4)
#   LIBRESPEED_CLI          path to librespeed-cli (optional)
#   LIBRESPEED_SRV_BIN      librespeed backend binary (optional;
#                           default "speedtest-backend" if on PATH)
#
# Fixed addressing (defaults): v4 10.77.0.0/24 (gw .1 = server, client .2),
# v6 fd77::/64 (gw fd77::1, client fd77::2).
set -uo pipefail
PERF_METRICS_SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/perf_metrics.py"

PORT="${PORT:-18600}"
SUBNET_V4="${SUBNET_V4:-10.77.0.0/24}"
GW_V4="10.77.0.1"
CLI_V4="10.77.0.2"
GW_V6="fd77::1"
CLI_V6="fd77::2"
IPERF_MIN_MBPS="${IPERF_MIN_MBPS:-100}"
IPERF_SECONDS="${IPERF_SECONDS:-3}"
[[ "$IPERF_SECONDS" =~ ^[0-9]+$ ]] && (( IPERF_SECONDS >= 1 && IPERF_SECONDS <= 120 )) || {
  echo '[netperf] invalid IPERF_SECONDS (expected 1..120)'; exit 2;
}
PERF_CONNS="${PERF_CONNS:-4}"
FLAVOR_SRV="${FLAVOR_SRV:-rs}"
FLAVOR_CLI="${FLAVOR_CLI:-rs}"
TAP_SRV="tap_t0"
TAP_CLI="tap_t1"
WEB_ADDR="127.0.0.1:18780"
WEB_AUTH="perf:tlsvpn"

case "$PERF_CONNS" in
  1|2|4) ;;
  *) echo "[netperf] invalid PERF_CONNS=$PERF_CONNS (expected 1, 2 or 4)"; exit 2 ;;
esac

# Keep tunnel endpoints in separate network namespaces. If both tunnel IPs
# live in one namespace, Linux table local can satisfy ping/iperf without TAP.
NS_SRV="tlsvpn-srv-$$"
NS_CLI="tlsvpn-cli-$$"
UNDERLAY_SRV="192.0.2.1"
UNDERLAY_CLI="192.0.2.2"
UNDERLAY_PREFIX=30
VETH_SRV="tvs$$"
VETH_CLI="tvc$$"

PASS=0; FAIL=0; SKIPPED=0
log()  { echo "[netperf] $*"; }
ok()   { echo "[netperf] ✅ $*"; PASS=$((PASS+1)); }
fail() { echo "[netperf] ❌ $*"; FAIL=$((FAIL+1)); }
skip() { echo "[netperf] ⏭️  $*"; SKIPPED=$((SKIPPED+1)); }

# ---------------------------------------------------------------------------
# Capability gate: a valid benchmark needs root, netns/veth, and the whole
# TAP/RTNL path. Probe those exact primitives before building the topology so
# an incapable runner SKIPs instead of producing a partial or misleading test.
# ---------------------------------------------------------------------------
skip_reason=""
CAP_NS="tlsvpn-cap-$$"
CAP_VETH_A="tca$$"
CAP_VETH_B="tcb$$"
if [[ $EUID -ne 0 ]]; then
  skip_reason="not running as root"
elif [[ ! -c /dev/net/tun ]]; then
  skip_reason="/dev/net/tun not available"
else
  # Probe the exact primitives required by the isolated real-TAP test.
  if ! ip netns add "$CAP_NS" 2>/dev/null; then
    skip_reason="cannot create network namespace (netns unavailable)"
  elif ! ip link add "$CAP_VETH_A" type veth peer name "$CAP_VETH_B" 2>/dev/null; then
    skip_reason="cannot create veth pair (CAP_NET_ADMIN unavailable)"
  elif ! ip link set "$CAP_VETH_B" netns "$CAP_NS" 2>/dev/null; then
    skip_reason="cannot move veth into network namespace"
  elif ! ip netns exec "$CAP_NS" ip link set lo up 2>/dev/null; then
    skip_reason="cannot configure loopback inside network namespace"
  elif ! ip netns exec "$CAP_NS" ip tuntap add dev tap_capchk mode tap 2>/dev/null; then
    skip_reason="cannot create TAP inside network namespace"
  elif ! ip netns exec "$CAP_NS" ip link set dev tap_capchk up 2>/dev/null; then
    skip_reason="TAP created but cannot bring the link up (RTNL refused)"
  elif ! ip netns exec "$CAP_NS" ip addr replace 10.77.99.1/24 dev tap_capchk 2>/dev/null; then
    skip_reason="TAP created but cannot assign an address (RTNL refused)"
  fi
  ip link del "$CAP_VETH_A" 2>/dev/null || true
  ip netns del "$CAP_NS" 2>/dev/null || true
fi
if [[ -n "$skip_reason" ]]; then
  log "SKIP: $skip_reason"
  log "Run this on a runner/server with network namespaces + CAP_NET_ADMIN for real results."
  exit 0
fi
if [[ -z "${BIN_SRV:-}" || -z "${BIN_CLI:-}" ]]; then
  log "SKIP: BIN_SRV / BIN_CLI not provided"
  exit 0
fi
if ! command -v openssl >/dev/null 2>&1; then
  log "SKIP: openssl missing (needed for the tunnel TLS certificate)"
  exit 0
fi

# 放在上面的 openssl 门之后：openssl 缺失时这里会生成空串，而两实现的配置
# 校验都会以 "psk is required" 拒绝空串。两实现只拒空串加 4 个占位符
# (quic_secret / change-me / change-me-please / replace-with-a-random-secret)，
# 十六进制随机串必然通过。
PSK="${PSK:-$(openssl rand -hex 16)}"

# Best-effort optional tools (root can apt-install; ignore failures).
if ! command -v iperf3 >/dev/null 2>&1 || ! command -v traceroute >/dev/null 2>&1 || ! command -v tcpdump >/dev/null 2>&1; then
  apt-get update -qq >/dev/null 2>&1 || true
  apt-get install -y -qq iperf3 traceroute tcpdump >/dev/null 2>&1 || true
fi
HAVE_IPERF=$(command -v iperf3 || true)
HAVE_TRACEROUTE=$(command -v traceroute || true)
HAVE_TCPDUMP=$(command -v tcpdump || true)
HAVE_AWK=$(command -v awk || true)

SRV_DIR=""
PIDS=()
CAPTURE_PIDS=()
CLI_WATCHDOG_PID=""

# Generate a JSON config for either implementation — both are config-file-only
# since 2026-09-19 (their command-line flags were removed; launch with -c),
# and both consume the same top-level key names.
#   impl_config OUT MODE ADDR [json-fragment...]
# "tap" is NOT preset here — the real TAP device name is passed as a fragment
# (unlike the mem-tap e2e helper).
impl_config() {
  local out="$1" mode="$2" addr="$3"; shift 3
  {
    # mode / addr / psk 是两实现都必需的顶层键，在这里预置而不是让每个
    # 调用点自己记得带。psk 曾就是这样被漏掉的：三处调用都没写，脚本自
    # 2026-09-19 改为 -c 配置启动起就没真正跑通过，托管 runner 上一直被
    # TAP 能力门拦成 SKIP，所以没人发现。
    printf '{\n  "mode": "%s",\n  "addr": "%s",\n  "psk": "%s"' "$mode" "$addr" "$PSK"
    local frag
    for frag in "$@"; do
      [ -n "$frag" ] || continue
      # Historical profile baselines may predate newer config keys. Keep the
      # production schema strict; omit only the newer routing selector when
      # explicitly profiling such a baseline binary.
      if [[ "${PERF_OMIT_ROUTING_ALGO:-0}" == "1" && "$frag" == '"routing_algo":'* ]]; then
        continue
      fi
      printf ',\n  %s' "$frag"
    done
    printf '\n}\n'
  } >"$out"
}

cleanup() {
  if [[ -n "$CLI_WATCHDOG_PID" ]]; then kill "$CLI_WATCHDOG_PID" 2>/dev/null || true; wait "$CLI_WATCHDOG_PID" 2>/dev/null || true; CLI_WATCHDOG_PID=""; fi
  for p in "${CAPTURE_PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done
  for p in "${CAPTURE_PIDS[@]:-}"; do wait "$p" 2>/dev/null || true; done
  if [[ -n "${PERF_PROFILE_DIR:-}" && -d "$SRV_DIR" ]]; then
    mkdir -p "$PERF_PROFILE_DIR"
    cp "$SRV_DIR"/*.log "$PERF_PROFILE_DIR/" 2>/dev/null || true
  fi
  for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done
  sleep 0.5
  ip netns del "$NS_SRV" 2>/dev/null || true
  ip netns del "$NS_CLI" 2>/dev/null || true
  # Cover partial setup failures before the veths were moved.
  ip link del "$VETH_SRV" 2>/dev/null || true
  ip link del "$VETH_CLI" 2>/dev/null || true
  [[ -n "$SRV_DIR" && -d "$SRV_DIR" ]] && rm -rf "$SRV_DIR"
  return 0
}
trap cleanup EXIT

setup_namespaces() {
  ip netns add "$NS_SRV" || return 1
  ip netns add "$NS_CLI" || return 1
  ip link add "$VETH_SRV" type veth peer name "$VETH_CLI" || return 1
  ip link set "$VETH_SRV" netns "$NS_SRV" || return 1
  ip link set "$VETH_CLI" netns "$NS_CLI" || return 1

  ip netns exec "$NS_SRV" ip link set lo up || return 1
  ip netns exec "$NS_CLI" ip link set lo up || return 1
  ip netns exec "$NS_SRV" ip link set "$VETH_SRV" name underlay0 || return 1
  ip netns exec "$NS_CLI" ip link set "$VETH_CLI" name underlay0 || return 1
  ip netns exec "$NS_SRV" ip addr add "$UNDERLAY_SRV/$UNDERLAY_PREFIX" dev underlay0 || return 1
  ip netns exec "$NS_CLI" ip addr add "$UNDERLAY_CLI/$UNDERLAY_PREFIX" dev underlay0 || return 1
  ip netns exec "$NS_SRV" ip link set underlay0 up || return 1
  ip netns exec "$NS_CLI" ip link set underlay0 up || return 1
}

if ! setup_namespaces; then
  fail "failed to create isolated server/client network namespaces"
  exit 1
fi

wait_for_port() {
  local ns="$1" host="$2" port="$3" timeout="${4:-20}"
  local deadline=$(( $(date +%s) + timeout ))
  while ! ip netns exec "$ns" bash -c "exec 3<>/dev/tcp/$host/$port" 2>/dev/null; do
    [[ $(date +%s) -lt $deadline ]] || return 1
    sleep 0.3
  done
  return 0
}

# Wait until the client tunnel IP shows up inside its namespace (handshake done).
wait_for_client_ip() {
  local deadline=$(( $(date +%s) + 30 ))
  while [[ $(date +%s) -lt $deadline ]]; do
    if ip netns exec "$NS_CLI" ip -4 addr show "$TAP_CLI" 2>/dev/null | grep -q "$CLI_V4"; then
      return 0
    fi
    sleep 0.5
  done
  return 1
}

# Prove that benchmark traffic cannot take a table-local/loopback shortcut.
route_path_check() {
  local croute sroute
  croute=$(ip netns exec "$NS_CLI" ip -4 route get "$GW_V4" 2>&1) || {
    fail "client route lookup to $GW_V4 failed"; return 1;
  }
  sroute=$(ip netns exec "$NS_SRV" ip -4 route get "$CLI_V4" 2>&1) || {
    fail "server route lookup to $CLI_V4 failed"; return 1;
  }
  log "client route: $croute"
  log "server route: $sroute"
  if [[ "$croute" == *"dev $TAP_CLI"* ]]; then
    ok "client route to server tunnel IP uses $TAP_CLI"
  else
    fail "client route bypasses $TAP_CLI (benchmark would be invalid)"
    return 1
  fi
  if [[ "$sroute" == *"dev $TAP_SRV"* ]]; then
    ok "server route to client tunnel IP uses $TAP_SRV"
  else
    fail "server route bypasses $TAP_SRV (benchmark would be invalid)"
    return 1
  fi
}

# ---------------------------------------------------------------------------
# ping: 0% loss asserted; avg RTT reported.
# ---------------------------------------------------------------------------
ping_check() {
  local label="$1" target="$2" v6="$3"
  local warmup="" warmup_attempt=0 out loss avg preflight="" preflight_ok=0
  # Resolve the tunnel gateway's L2 neighbor before starting the strict
  # consecutive-reply warm-up. On a newly created TAP, the first IPv4 probes
  # can otherwise race ARP: the client reports Destination Host Unreachable
  # while the server's ARP reply is still in flight. This is setup convergence,
  # not ICMP loss. The measured 10-packet sample below remains strict (0% loss).
  for attempt in $(seq 1 12); do
    if [[ "$v6" == "v6" ]]; then
      preflight=$(ip netns exec "$NS_CLI" ping -6 -n -c 1 -W 1 "$target" 2>&1) || true
    else
      preflight=$(ip netns exec "$NS_CLI" ping -n -c 1 -W 1 "$target" 2>&1) || true
    fi
    if printf '%s\n' "$preflight" | grep -Eq '\bbytes from\b'; then
      preflight_ok=1
      break
    fi
    sleep 0.5
  done
  if [[ "$preflight_ok" -ne 1 ]]; then
    log "ping $label neighbor preflight did not receive an Echo Reply; continuing with strict warm-up for full diagnostics"
  fi
  # Send the same maximum of 30 probes at 200ms intervals, but do not wait
  # three seconds serially after every lost packet. The 15s overall deadline
  # leaves time for TAP/underlay captures and runtime diagnostics on failure.
  # A valid warm-up still requires five replies for consecutive ICMP sequence
  # numbers; the measured 10-packet sample below remains strict (zero loss).
  # Set an explicit measured-sample deadline as well: without -w, iputils may
  # finish as soon as the final request is sent, before its reply is processed.
  # The TAP capture showed the final echo reply on-wire even when ping reported
  # 9/10 received, so wait for outstanding replies instead of a send-only exit.
  if [[ "$v6" == "v6" ]]; then
    warmup=$(ip netns exec "$NS_CLI" ping -6 -n -i 0.2 -c 30 -W 3 -w 15 "$target" 2>&1) || true
  else
    warmup=$(ip netns exec "$NS_CLI" ping -n -i 0.2 -c 30 -W 3 -w 15 "$target" 2>&1) || true
  fi
  warmup_attempt=$(printf '%s\n' "$warmup" | python3 -c '
import re, sys
seqs = []
for line in sys.stdin.read().splitlines():
    # Local errors such as Destination Host Unreachable also contain
    # icmp_seq=N; only a received Echo Reply proves the gateway answered.
    if not re.search(r"\bbytes from\b", line):
        continue
    match = re.search(r"icmp_seq=(\d+)", line)
    if match:
        seqs.append(int(match.group(1)))
best = streak = 0
previous = None
for sequence in seqs:
    streak = streak + 1 if previous is not None and sequence == previous + 1 else 1
    best = max(best, streak)
    previous = sequence
print(best)
')
  if [[ "$warmup_attempt" -lt 5 ]]; then
    log "ping $label warm-up did not receive five consecutive ICMP Echo Replies among 30 probes:"
    echo "$warmup" | sed 's/^/[netperf]     /'
    fail "ping $label ($target): gateway path did not stabilize during warm-up"
    return
  fi
  if [[ "$v6" == "v6" ]]; then
    out=$(ip netns exec "$NS_CLI" ping -6 -n -c 10 -i 0.2 -W 3 -w 8 "$target" 2>&1) || true
  else
    out=$(ip netns exec "$NS_CLI" ping -n -c 10 -i 0.2 -W 3 -w 8 "$target" 2>&1) || true
  fi
  loss=$(echo "$out" | grep -oE '[0-9]+(\.[0-9]+)?% packet loss' | grep -oE '^[0-9]+(\.[0-9]+)?')
  avg=$(echo "$out" | grep -oE '= [0-9.]+/[0-9.]+/[0-9.]+' | head -1 | cut -d/ -f2)
  if [[ "${loss:-100}" == "0" || "${loss:-100}" == "0.0" ]]; then
    ok "ping $label ($target): 0% loss, avg ${avg:-?} ms (five consecutive warm-up replies)"
  else
    log "ping $label measured output (warm-up observed ${warmup_attempt} consecutive Echo Replies):"
    echo "$out" | sed 's/^/[netperf]     /'
    fail "ping $label ($target): loss ${loss:-?}%"
  fi
}

# ---------------------------------------------------------------------------
# traceroute: the gateway itself must answer through the tunnel (1 hop).
# ---------------------------------------------------------------------------
traceroute_check() {
  local label="$1" target="$2" v6="$3"
  if [[ -z "$HAVE_TRACEROUTE" ]]; then
    skip "traceroute not installed — $label skipped"
    return 0
  fi
  local out
  if [[ "$v6" == "v6" ]]; then
    out=$(ip netns exec "$NS_CLI" traceroute -6 -n -w 1 -q 1 -m 3 "$target" 2>&1) || true
  else
    out=$(ip netns exec "$NS_CLI" traceroute -n -w 1 -q 1 -m 3 "$target" 2>&1) || true
  fi
  log "traceroute $label:"
  echo "$out" | sed 's/^/[netperf]     /'
  # Do not match the destination in traceroute's first-line header.
  # Only a numbered hop whose address field equals the target is a response.
  if echo "$out" | awk -v target="$target" '$1 ~ /^[0-9]+$/ && $2 == target { found=1 } END { exit !found }'; then
    ok "traceroute $label: gateway answered through the tunnel"
  else
    fail "traceroute $label: gateway did not answer"
  fi
}

# Capture per-socket TCP state and qdisc/kernel counters around a multipath
# transfer. These snapshots are retained only when the sample fails.
capture_transport_state() {
  local direction="$1" phase="$2"
  local role ns tap
  for role in client server; do
    if [[ "$role" == client ]]; then ns="$NS_CLI"; tap="$TAP_CLI"; else ns="$NS_SRV"; tap="$TAP_SRV"; fi
    ip netns exec "$ns" ss -tinm >"$SRV_DIR/${role}-ss-${direction}-${phase}.txt" 2>&1 || true
    ip netns exec "$ns" tc -s qdisc show dev underlay0 >"$SRV_DIR/${role}-underlay-qdisc-${direction}-${phase}.txt" 2>&1 || true
    ip netns exec "$ns" tc -s qdisc show dev "$tap" >"$SRV_DIR/${role}-tap-qdisc-${direction}-${phase}.txt" 2>&1 || true
    ip netns exec "$ns" ip -s link show dev underlay0 >"$SRV_DIR/${role}-underlay-link-${direction}-${phase}.txt" 2>&1 || true
    ip netns exec "$ns" ip -s link show dev "$tap" >"$SRV_DIR/${role}-tap-link-${direction}-${phase}.txt" 2>&1 || true
    ip netns exec "$ns" cat /proc/net/snmp >"$SRV_DIR/${role}-snmp-${direction}-${phase}.txt" 2>&1 || true
    ip netns exec "$ns" cat /proc/net/netstat >"$SRV_DIR/${role}-netstat-${direction}-${phase}.txt" 2>&1 || true
  done
}

persist_perf_failure() {
  local direction="$1" scheduler_samples="$2"
  [[ -n "${PERF_DIAG_DIR:-}" ]] || return 0
  mkdir -p "$PERF_DIAG_DIR"
  local prefix="${PERF_CASE_NAME:-netperf}-${direction}" file
  for file in "$SRV_DIR"/{client,server}-*-"$direction"-*.txt \
              "$SRV_DIR"/{client,server}-underlay-"$direction".pcap* \
              "$SRV_DIR"/*-underlay-"$direction"-tcpdump.log \
              "$SRV_DIR"/metrics-"$direction".json \
              "$SRV_DIR"/ping-load-"$direction".log; do
    [[ -f "$file" ]] || continue
    cp "$file" "$PERF_DIAG_DIR/$prefix-$(basename "$file")" 2>/dev/null || true
  done
  [[ ! -s "$scheduler_samples" ]] || cp "$scheduler_samples" "$PERF_DIAG_DIR/$prefix-scheduler.jsonl"
}

# ---------------------------------------------------------------------------
# Adaptive multipath diagnostics. Upload is scheduled by the client; download
# by the server. The scheduler widens/narrows the active path set with demand
# (active_target, Go-aligned), so "all N paths must carry traffic" is NOT the
# contract anymore. What must hold:
#   1. at least one participating path (>= 1 MiB assigned bytes; handshake
#      dust left on deactivated paths does not count),
#   2. every path the scheduler marks active must be participating — an
#      active-but-starved path is a real scheduling defect,
#   3. with >= 2 participating paths, none may hold > 96% of the bytes; a lone
#      active path is the scheduler's deliberate low-demand concentration.
# ---------------------------------------------------------------------------
runtime_diag() {
  local ns="$1" role="$2"
  ip netns exec "$ns" python3 - "$WEB_ADDR" "$WEB_AUTH" "$role" <<'PY'
import base64, json, sys, time, urllib.request
addr, auth, role = sys.argv[1:]
req = urllib.request.Request(
    "http://" + addr + "/api/stats",
    headers={"Authorization": "Basic " + base64.b64encode(auth.encode()).decode()},
)
last = None
for _ in range(20):
    try:
        with urllib.request.urlopen(req, timeout=0.5) as response:
            data = json.load(response)
        break
    except Exception as exc:
        last = exc
        time.sleep(0.05)
else:
    print(f"[netperf] runtime stats unavailable for {role}: {last}")
    raise SystemExit(0)
keys = ("mode", "live_conns", "reorder", "drop_breakdown", "dropped_frames",
        "tap_write_errors", "fec", "sessions", "server_conns", "conns")
snapshot = {key: data.get(key) for key in keys if key in data}
print("[netperf] runtime stats " + role + ": " + json.dumps(snapshot, sort_keys=True))
PY
}

scheduler_diag() {
  local direction="$1" samples_file="$2"
  [[ "$PERF_CONNS" -gt 1 ]] || return 0
  local role
  if [[ "$direction" == "upload" ]]; then role="client"; else role="server"; fi

  ip netns exec "$([[ "$role" == client ]] && echo "$NS_CLI" || echo "$NS_SRV")" \
    env PYTHONPATH="$(dirname "$PERF_METRICS_SCRIPT")" python3 - "$PERF_CONNS" "$role" "$samples_file" <<'PY'
import json, sys
from perf_metrics import (scheduler_active_windows, scheduler_participating_paths,
                          scheduler_starved_paths)
want, role, path = int(sys.argv[1]), sys.argv[2], sys.argv[3]
raw = []
with open(path, encoding="utf-8") as f:
    for line in f:
        try:
            item = json.loads(line)
            paths = item.get("paths")
            sampled_at = item.get("sampled_at")
            if isinstance(paths, dict) and len(paths) == want and isinstance(sampled_at, (int, float)):
                raw.append(item)
        except (ValueError, TypeError):
            pass
if len(raw) < 2:
    raise SystemExit(f"scheduler sampler captured only {len(raw)} valid snapshots for {role}")
# conn_id, not response-array position, identifies a physical connection.
# Ignore incomplete snapshots and compare only the same connection set.
ids = set(raw[0]["paths"])
samples = [item for item in raw if set(item["paths"]) == ids]
if len(samples) < 2:
    raise SystemExit(f"scheduler sampler did not retain a stable {want}-path identity set for {role}")
ordered = sorted(ids)
first = samples[0]["paths"]
last = samples[-1]["paths"]
base = {key: int(first[key]["assigned"]) for key in ordered}
final = {key: int(last[key]["assigned"]) for key in ordered}
assigned = {key: max(0, final[key] - base[key]) for key in ordered}
real_payload = 1 << 20
# Break active windows across missing API snapshots; a polling gap cannot prove
# that the scheduler kept a path active continuously during the unknown interval.
active_windows = scheduler_active_windows(samples, ordered, max_gap_s=0.20)
# Emit per-path scheduler inputs over the sustained-active window. The assigned
# byte delta alone cannot distinguish a legitimately low-capacity path from a
# stale/incorrect capacity estimate or a queue/health feedback loop.
for key in ordered:
    active_rows = [item["paths"][key] for item in samples if item["paths"][key].get("active") is True]
    def numeric(name):
        values = [row.get(name) for row in active_rows]
        return [float(v) for v in values if isinstance(v, (int, float)) and not isinstance(v, bool)]
    summary = {}
    for name in ("rate_mbps", "deliver_rate_mbps", "queued_bytes", "eta_us",
                 "min_rtt_us", "eff_rtt_us", "retrans_delta", "probe_timeout_streak",
                 "ret_congest_us", "peer_probe_loss_ppm", "reply_probe_loss_ppm",
                 "probe_request_enqueue_rejects", "probe_reply_enqueue_rejects"):
        values = numeric(name)
        if values:
            values.sort()
            summary[name] = {
                "min": round(values[0], 3),
                "median": round(values[len(values) // 2], 3),
                "max": round(values[-1], 3),
            }
    print(f"[netperf] scheduler path {key}: active_samples={len(active_rows)} "
          f"longest_active_s={active_windows[key]['longest_active_s']:.3f} "
          f"assigned_delta={assigned.get(key, 0)} inputs={json.dumps(summary, sort_keys=True)}")
participating = scheduler_participating_paths(assigned, min_payload=real_payload, min_share=0.005)
# The active flag is a scheduler snapshot, not a promise that a path receives
# payload immediately. During adaptive set transitions a path can remain
# active briefly while in-flight work drains elsewhere. Treat it as starved
# only when the active state is sustained for at least 1.5 seconds; this
# catches persistent active-but-idle paths without failing on short transitions.
active_during = {
    key: active_windows[key]["longest_active_s"] >= 1.5
    for key in ordered
}
starved = scheduler_starved_paths(assigned, active_windows, real_payload, min_active_s=1.5)
total = sum(assigned.values())
print(f"[netperf] scheduler load-sample {role}: samples={len(samples)} assigned_delta={assigned} active_during={active_during} active_windows={active_windows} participating={participating}")
if total <= 0:
    raise SystemExit(f"scheduler assigned no bytes during transfer: {assigned}")
if not participating:
    raise SystemExit(f"adaptive scheduler has no participating path (>= {real_payload} bytes): {assigned}")
if starved:
    raise SystemExit(f"adaptive scheduler active-but-starved paths {starved}: {assigned}")
if len(participating) > 1:
    # Capacity-weighted WFQ permits substantial asymmetry; 96% catches near-total starvation.
    worst = max(assigned[key] for key in participating) / sum(assigned[key] for key in participating)
    if worst > 0.96:
        raise SystemExit(f"adaptive scheduler path monopoly {worst * 100:.1f}% during transfer: {assigned}")
PY
}

# ---------------------------------------------------------------------------
# iperf3: server binds the tunnel gateway IP; client tests through tunnel.
# Namespace-isolated tunnel endpoints measure the tunnel stack overhead itself.
# ---------------------------------------------------------------------------
iperf_one_way() {
  local label="$1" extra="${2:-}" direction="${3:-upload}"
  local json mbps latency_output
  local iperf_err="$SRV_DIR/iperf-$direction.stderr"
  local metrics_file="$SRV_DIR/metrics-$direction.json"
  local metrics_args=("$srv_tunnel_pid" "$cli_tunnel_pid" "$NS_SRV" "$NS_CLI" "$TAP_SRV" "$TAP_CLI")
  local profiler_srv=""
  local profiler_cli=""
  local perf_tool=""
  local pinger=""
  local transport_capture_pids=() capture_pid
  if [[ "${PERF_LATENCY:-0}" == 1 ]]; then
    ip netns exec "$NS_CLI" ping -n -i 0.05 -c "$((IPERF_SECONDS * 20))" -w "$((IPERF_SECONDS + 2))" "$GW_V4" \
      > "$SRV_DIR/ping-load-$direction.log" 2>&1 &
    pinger=$!
    PIDS+=("$pinger")
  fi
  if [[ -n "${PERF_PROFILE_DIR:-}" && "${PERF_PROFILE_CPU:-1}" == 1 ]]; then
    mkdir -p "$PERF_PROFILE_DIR"
    perf_tool="${PERF_TOOL:-perf}"
    if ! "$perf_tool" stat -e cpu-clock -- true >/dev/null 2>&1; then
      for tool in /usr/lib/linux-tools/*/perf; do
        if [[ -x "$tool" ]] && "$tool" stat -e cpu-clock -- true >/dev/null 2>&1; then perf_tool="$tool"; break; fi
      done
    fi
    if "$perf_tool" stat -e cpu-clock -- true >/dev/null 2>&1; then
      # Keep endpoint samples separate. A combined PID list makes client and
      # server stacks indistinguishable in the same report and flame graph.
      "$perf_tool" record -e cpu-clock -F 99 -g --call-graph fp -p "$srv_tunnel_pid" \
        -o "$PERF_PROFILE_DIR/$direction-server.data" -- sleep "$IPERF_SECONDS" \
        >"$PERF_PROFILE_DIR/$direction-server-perf.log" 2>&1 &
      profiler_srv=$!
      PIDS+=("$profiler_srv")
      "$perf_tool" record -e cpu-clock -F 99 -g --call-graph fp -p "$cli_tunnel_pid" \
        -o "$PERF_PROFILE_DIR/$direction-client.data" -- sleep "$IPERF_SECONDS" \
        >"$PERF_PROFILE_DIR/$direction-client-perf.log" 2>&1 &
      profiler_cli=$!
      PIDS+=("$profiler_cli")
    else
      echo 'PERF_PROFILE SKIP: perf tool or CPU-clock permission unavailable' | tee "$PERF_PROFILE_DIR/SKIP.txt"
    fi
  fi
  python3 "$PERF_METRICS_SCRIPT" start "$metrics_file" "$direction" "${metrics_args[@]}" || {
    fail "could not sample VPN CPU/TAP counters before $direction"; return 1;
  }
  local scheduler_samples="$SRV_DIR/scheduler-$direction.jsonl"
  local scheduler_sampler=""
  if [[ "$PERF_CONNS" -gt 1 ]]; then
    local scheduler_ns scheduler_role
    if [[ "$direction" == "upload" ]]; then scheduler_ns="$NS_CLI"; scheduler_role="client"
    else scheduler_ns="$NS_SRV"; scheduler_role="server"; fi
    ip netns exec "$scheduler_ns" python3 - "$WEB_ADDR" "$WEB_AUTH" "$PERF_CONNS" "$scheduler_role" <<'PY' >"$scheduler_samples" &
import base64, json, sys, time, urllib.request
addr, auth, want_s, role = sys.argv[1:]
want = int(want_s)
req = urllib.request.Request(
    "http://" + addr + "/api/stats",
    headers={"Authorization": "Basic " + base64.b64encode(auth.encode()).decode()},
)
while True:
    try:
        with urllib.request.urlopen(req, timeout=0.25) as response:
            data = json.load(response)
        rows = data.get("conns", []) if role == "client" else data.get("server_conns", [])
        paths = {}
        for row in rows:
            scheduler = row.get("scheduler")
            conn_id = row.get("conn_id")
            if not isinstance(scheduler, dict) or not isinstance(conn_id, str) or not conn_id:
                continue
            assigned_bytes = scheduler.get("assigned_bytes")
            active = scheduler.get("active")
            if not isinstance(assigned_bytes, int) or isinstance(assigned_bytes, bool):
                continue
            if not isinstance(active, bool):
                continue
            if conn_id in paths:
                paths = {}
                break
            path = {
                "assigned": assigned_bytes,
                "active": active,
            }
            # Preserve the scheduler inputs that explain why an active path
            # receives little traffic; failure artifacts must distinguish a
            # low measured capacity from stale RTT/rate/health feedback.
            for key in (
                "queued_bytes", "rate_mbps", "deliver_rate_mbps", "eta_us",
                "min_rtt_us", "eff_rtt_us", "retrans_delta",
                "probe_timeout_streak", "retrans_delta", "ret_congest_us",
                "peer_probe_loss_ppm", "reply_probe_loss_ppm",
                "peer_probe_pending", "reply_probe_pending",
                "probe_request_enqueue_rejects", "probe_reply_enqueue_rejects",
                "stalled", "fwd_oneway_us", "ret_oneway_us",
                "tx_delay_variation_ewma_ns",
                "rx_probe_delay_variation_ewma_ns",
                "rx_reply_delay_variation_ewma_ns",
            ):
                if key in scheduler:
                    path[key] = scheduler[key]
            paths[conn_id] = path
        # A complete, uniquely keyed snapshot is required; array order is not identity.
        if len(paths) == want:
            print(json.dumps({"sampled_at": time.monotonic(), "paths": paths}, separators=(",", ":")), flush=True)
    except Exception:
        pass
    time.sleep(0.05)
PY
    scheduler_sampler=$!
    PIDS+=("$scheduler_sampler")
  fi
  if [[ -n "${PERF_DIAG_DIR:-}" ]]; then
    capture_transport_state "$direction" before
  fi
  if [[ "${PERF_DIAG_CAPTURE:-0}" == 1 && "$PERF_CONNS" -gt 1 && -n "${PERF_DIAG_DIR:-}" && -n "$HAVE_TCPDUMP" ]]; then
    # Capture only the scheduler endpoint to avoid doubling packet-socket load.
    # A two-file ring bounds disk I/O while retaining the tail of the failure window.
    local capture_log="$SRV_DIR/${scheduler_role}-underlay-$direction-tcpdump.log"
    ip netns exec "$scheduler_ns" tcpdump -i underlay0 -s 128 -nn -U -C 32 -W 2 \
      -w "$SRV_DIR/${scheduler_role}-underlay-$direction.pcap" "tcp port $PORT" \
      >"$capture_log" 2>&1 &
    capture_pid=$!
    transport_capture_pids+=("$capture_pid")
    sleep 0.1
    if ! kill -0 "$capture_pid" 2>/dev/null; then
      wait "$capture_pid" 2>/dev/null || true
      transport_capture_pids=()
      log "underlay tcpdump exited during startup; see $(basename "$capture_log")"
    fi
  fi
  json=$(ip netns exec "$NS_CLI" iperf3 -c "$GW_V4" -p "$((PORT + 1))" -t "$IPERF_SECONDS" -J $extra 2>"$iperf_err") || {
    log "iperf3 $label stderr:"
    sed 's/^/[netperf]     /' "$iperf_err" | tail -30 || true
    if [[ -n "$scheduler_sampler" ]]; then
      kill "$scheduler_sampler" 2>/dev/null || true
      wait "$scheduler_sampler" 2>/dev/null || true
      PIDS=("${PIDS[@]:0:${#PIDS[@]}-1}")
    fi
    for capture_pid in "${transport_capture_pids[@]}"; do kill "$capture_pid" 2>/dev/null || true; wait "$capture_pid" 2>/dev/null || true; done
    if [[ -n "${PERF_DIAG_DIR:-}" ]]; then
      capture_transport_state "$direction" after
      persist_perf_failure "$direction" "$scheduler_samples"
    fi
    fail "iperf3 $label: transfer failed"; return 1;
  }
  if [[ -n "$scheduler_sampler" ]]; then
    kill "$scheduler_sampler" 2>/dev/null || true
    wait "$scheduler_sampler" 2>/dev/null || true
    PIDS=("${PIDS[@]:0:${#PIDS[@]}-1}")
  fi
  for capture_pid in "${transport_capture_pids[@]}"; do kill "$capture_pid" 2>/dev/null || true; wait "$capture_pid" 2>/dev/null || true; done
  if [[ -n "${PERF_DIAG_DIR:-}" ]]; then
    capture_transport_state "$direction" after
  fi
  python3 "$PERF_METRICS_SCRIPT" finish "$metrics_file" "$direction" "${metrics_args[@]}" || {
    persist_perf_failure "$direction" "$scheduler_samples"
    fail "could not sample VPN CPU/TAP counters after $direction"; return 1;
  }
  if [[ -n "$profiler_srv" || -n "$profiler_cli" ]]; then
    local profile_role profile_pid profile_data
    for profile_role in server client; do
      if [[ "$profile_role" == server ]]; then
        profile_pid="$profiler_srv"
      else
        profile_pid="$profiler_cli"
      fi
      [[ -n "$profile_pid" ]] || continue
      wait "$profile_pid" || { fail "perf record failed ($direction/$profile_role)"; return 1; }
      # perf creates root-owned mode-0600 data; the CI artifact uploader is not root.
      profile_data="$PERF_PROFILE_DIR/$direction-$profile_role.data"
      chmod a+r "$profile_data"
      "$perf_tool" report --stdio --sort comm,dso,symbol -i "$profile_data" \
        > "$PERF_PROFILE_DIR/$direction-$profile_role-report.txt"
      "$perf_tool" script -i "$profile_data" \
        > "$PERF_PROFILE_DIR/$direction-$profile_role-stacks.txt"
      "$perf_tool" buildid-list -i "$profile_data" \
        > "$PERF_PROFILE_DIR/$direction-$profile_role-buildids.txt" 2>&1 || true
      python3 "$(dirname "$PERF_METRICS_SCRIPT")/perf_flame.py" \
        "$PERF_PROFILE_DIR/$direction-$profile_role-stacks.txt" \
        "$PERF_PROFILE_DIR/$direction-$profile_role-flame.svg"
      echo "PERF_PROFILE captured direction=$direction endpoint=$profile_role"
    done
  fi
  if [[ -n "$pinger" ]]; then
    wait "$pinger" || true
    latency_output=$(python3 "$(dirname "$PERF_METRICS_SCRIPT")/latency_metrics.py" \
      "$SRV_DIR/ping-load-$direction.log" "$direction") || { fail 'load latency sample invalid'; return 1; }
    printf '%s\n' "$latency_output"
    if printf '%s\n' "$latency_output" | python3 -c 'import json,sys; line=next((x for x in sys.stdin if x.startswith("LOAD_LATENCY ")), ""); d=json.loads(line.split(" ",1)[1]) if line else {}; sys.exit(0 if d.get("loss_pct",0)>0 or d.get("p95_ms",0)>=250 else 1)'; then
      persist_perf_failure "$direction" "$scheduler_samples"
    fi
  fi
  # iperf3 -J 的 end.sum_received / end.sum_sent 位于 JSON 尾部；
  # 最后一个 bits_per_second 就是最终汇总速率。用 grep+awk 解析，避免
  # hosted runner / 极简 rootfs 缺 Python 时把吞吐断言静默降级成“transfer ok”。
  if [[ -n "$HAVE_AWK" ]]; then
    mbps=$(printf '%s' "$json" |
      grep -oE '"bits_per_second"[[:space:]]*:[[:space:]]*[0-9.eE+-]+' |
      tail -1 |
      "$HAVE_AWK" -F: '{gsub(/[[:space:]]/,"",$2); printf "%.1f", ($2+0)/1000000}')
    [[ "$mbps" =~ ^[0-9]+([.][0-9]+)?$ ]] || mbps="?"
  else
    mbps="?"
  fi
  if [[ "$mbps" == "?" ]]; then
    fail "iperf3 $label: transfer completed but Mbps result could not be parsed"
    return 1
  fi
  # awk 做浮点比较：POSIX 且每个 runner 都有。此前用 bc，而 bc 缺失时
  # `… | bc -l 2>/dev/null || echo 1` 把失败的比较替换成字面量 1，
  # `(( 1 ))` 为真 —— 吞吐断言静默通过，等于没断言。
  if "$HAVE_AWK" -v a="$mbps" -v b="$IPERF_MIN_MBPS" 'BEGIN { exit !(a + 0 >= b + 0) }'; then
    ok "iperf3 $label: ${mbps} Mbps (>= ${IPERF_MIN_MBPS})"
  else
    persist_perf_failure "$direction" "$scheduler_samples"
    fail "iperf3 $label: ${mbps} Mbps < ${IPERF_MIN_MBPS} threshold"
    log "iperf3 $label end-summary diagnostics:"
    printf "%s\n" "$json" |
      grep -E '"(error|bytes|bits_per_second|retransmits)"' | tail -24 |
      sed 's/^/[netperf]     /' || true
  fi
  if ! scheduler_diag "$direction" "$scheduler_samples"; then
    persist_perf_failure "$direction" "$scheduler_samples"
    fail "adaptive scheduler utilization gate failed ($direction, conns=$PERF_CONNS)"
    return 1
  fi
}

iperf_check() {
  if [[ -z "$HAVE_IPERF" ]]; then
    skip "iperf3 not installed — throughput test skipped"
    return 0
  fi
  ip netns exec "$NS_SRV" iperf3 -s -B "$GW_V4" -p "$((PORT + 1))" >/dev/null 2>&1 &
  PIDS+=($!)
  sleep 0.5
  iperf_one_way "upload (cli→srv)" "" upload
  iperf_one_way "download (srv→cli)" "-R" download
  kill "${PIDS[-1]}" 2>/dev/null || true
  PIDS=("${PIDS[@]:0:${#PIDS[@]}-1}")
}

# ---------------------------------------------------------------------------
# librespeed (optional): needs LIBRESPEED_CLI plus a backend binary. The
# backend is started on the tunnel gateway IP; the CLI runs a standard
# HTML5-speedtest (ping/jitter/download/upload) through the tunnel.
# ---------------------------------------------------------------------------
librespeed_check() {
  local cli="${LIBRESPEED_CLI:-$(command -v librespeed-cli || true)}"
  local srv_bin="${LIBRESPEED_SRV_BIN:-$(command -v speedtest-backend || command -v librespeed-backend || true)}"
  if [[ -z "$cli" || -z "$srv_bin" ]]; then
    skip "librespeed not available (need LIBRESPEED_CLI + backend binary)"
    return 0
  fi
  local dir; dir=$(mktemp -d)
  ip netns exec "$NS_SRV" "$srv_bin" >/dev/null 2>&1 &
  local srv_pid=$!
  PIDS+=($srv_pid)
  sleep 1
  cat > "$dir/servers.json" <<'JSONEOF'
[{"name":"tunnel","id":1,"server":"http://SERVERURL","dl":"/backend/garbage.php","ul":"/backend/empty.php","ping":"/backend/empty.php","getIP":"/backend/getIP.php"}]
JSONEOF
  sed -i "s|SERVERURL|${GW_V4}:8080|" "$dir/servers.json"
  local out
  out=$(ip netns exec "$NS_CLI" "$cli" --server-json "$dir/servers.json" --json 2>/dev/null) || true
  kill "$srv_pid" 2>/dev/null || true
  PIDS=("${PIDS[@]:0:${#PIDS[@]}-1}")
  rm -rf "$dir"
  log "librespeed output:"
  echo "$out" | sed 's/^/[netperf]     /' | head -5
  if echo "$out" | grep -q '"download"'; then
    ok "librespeed: speed test completed through the tunnel"
  else
    fail "librespeed: no result produced"
  fi
}

# Capture both sides of the tunnel boundary during ICMP diagnostics.
# TAP captures prove whether the inner frame reached each kernel/userspace edge;
# underlay captures correlate TCP sequence/ACK progress across the same interval.
# Do not use tcpdump -Q direction: TAP direction metadata is driver-dependent.
start_tap_icmp_capture() {
  [[ -n "$HAVE_TCPDUMP" ]] || { log "tcpdump unavailable; packet capture skipped"; return 0; }
  local side ns dev
  for side in client server; do
    if [[ "$side" == "client" ]]; then ns="$NS_CLI"; dev="$TAP_CLI"; else ns="$NS_SRV"; dev="$TAP_SRV"; fi
    ip netns exec "$ns" tcpdump -i "$dev" -e -nn -tt -l 'arp or icmp or icmp6' \
      >"$SRV_DIR/${side}-tap.log" 2>&1 &
    CAPTURE_PIDS+=($!)
    # Snaplen 128 keeps the capture focused on TCP headers/options (seq, ack,
    # retransmission-visible timing) without recording TLS application payload.
    ip netns exec "$ns" tcpdump -i underlay0 -s 128 -nn -tt -vvv -l "tcp port $PORT" \
      >"$SRV_DIR/${side}-underlay.log" 2>&1 &
    CAPTURE_PIDS+=($!)
  done
  sleep 0.1
}

stop_tap_icmp_capture() {
  for p in "${CAPTURE_PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done
  for p in "${CAPTURE_PIDS[@]:-}"; do wait "$p" 2>/dev/null || true; done
  CAPTURE_PIDS=()
}

log_tap_icmp_capture() {
  local file
  for file in "$SRV_DIR"/{client,server}-{tap,underlay}.log; do
    [[ -f "$file" ]] || continue
    log "--- $(basename "$file") ---"
    if [[ "$file" == *-underlay.log ]]; then
      # Preserve the complete short diagnostic window: the tail can omit the
      # TCP segments carrying the delayed ICMP replies.
      sed 's/^/[netperf]     /' "$file"
    else
      sed 's/^/[netperf]     /' "$file" | tail -2000
    fi
  done
}

# ---------------------------------------------------------------------------
# One full group = server + client (real TAP) + all checks.
# ---------------------------------------------------------------------------
run_group() {
  SRV_DIR=$(mktemp -d)

  log "--- group: ${FLAVOR_SRV}_srv <- ${FLAVOR_CLI}_cli (real TAP, conns=$PERF_CONNS) ---"

  # 两实现 flags 均已移除（2026-09-19）：键名两边一致，服务端配置共用一份
  local scfg="$SRV_DIR/srv.json"
  impl_config "$scfg" server "$UNDERLAY_SRV:$PORT" \
    '"encrypt": true' \
    '"log_level": "debug"' \
    '"routing_algo": "auto"' \
    "\"web\": {\"addr\": \"$WEB_ADDR\", \"bind\": \"all\", \"auth\": \"$WEB_AUTH\"}" \
    "\"tap\": \"$TAP_SRV\"" \
    "\"server\": {\"cert\": \"$SRV_DIR/e2e_cert.pem\", \"key\": \"$SRV_DIR/e2e_key.pem\", \"v4_cidr\": \"$SUBNET_V4\", \"v6_cidr\": \"fd77::/64\"}"

  # 证书生成失败以前是被 >/dev/null 吞掉的：服务端随后在 build_server_tls
  # 退出（"Invalid configuration: ..."），表象只有 "server did not start"，
  # 看不出是证书没生成还是别的原因。这里直接断掉。
  if ! openssl req -x509 -newkey rsa:2048 -nodes \
      -keyout "$SRV_DIR/e2e_key.pem" -out "$SRV_DIR/e2e_cert.pem" \
      -days 2 -subj "/CN=tlsvpn-netperf" >/dev/null 2>&1 \
     || { [ ! -s "$SRV_DIR/e2e_key.pem" ] || [ ! -s "$SRV_DIR/e2e_cert.pem" ]; }; then
    fail "TLS cert generation failed ($SRV_DIR) — openssl is $(openssl version 2>/dev/null || echo 'missing')"
    return 1
  fi

  ip netns exec "$NS_SRV" "$BIN_SRV" -c "$scfg" > "$SRV_DIR/srv.log" 2>&1 &
  local srv_pid=$!
  local srv_tunnel_pid=$srv_pid
  PIDS+=($srv_pid)
  if ! wait_for_port "$NS_CLI" "$UNDERLAY_SRV" "$PORT" 20; then
    fail "server did not start ($UNDERLAY_SRV:$PORT never opened/reached within 20s)"
    log "server process: $(kill -0 "$srv_pid" 2>/dev/null && echo 'still alive (hangs before binding)' || echo 'already exited (see log)')"
    log "--- server log ---"; sed 's/^/[netperf]     /' "$SRV_DIR/srv.log" | tail -25 || true
    log "--- server config ---"; sed 's/^/[netperf]     /' "$scfg" || true
    return 1
  fi

  # 自签证书：客户端必须 pin 指纹（或 insecure），否则 TLS 校验失败
  local fp
  fp=$(openssl x509 -in "$SRV_DIR/e2e_cert.pem" -noout -fingerprint -sha256 \
       | cut -d= -f2 | tr -d ':' | tr 'A-Z' 'a-z')
  log "server cert sha256 pinned: $fp"

  # Go 客户端的 cert_sha256 仅设置 VerifyPeerCertificate，链验证先行失败
  # （自签证书），需配合 insecure 才能真正生效；Rust 客户端的 cert_sha256
  # 走 dangerous() 完整替换验证器，无需也不应叠加 insecure。
  local ccfg="$SRV_DIR/cli.json"
  if [[ "$FLAVOR_CLI" == "go" ]]; then
    impl_config "$ccfg" client "$UNDERLAY_SRV:$PORT" \
      '"encrypt": true' \
      '"log_level": "info"' \
      '"routing_algo": "auto"' \
      "\"web\": {\"addr\": \"$WEB_ADDR\", \"bind\": \"all\", \"auth\": \"$WEB_AUTH\"}" \
      "\"tap\": \"$TAP_CLI\"" \
      "\"client\": {\"cert_sha256\": \"$fp\", \"insecure\": true, \"conns\": $PERF_CONNS}"
  else
    impl_config "$ccfg" client "$UNDERLAY_SRV:$PORT" \
      '"encrypt": true' \
      '"log_level": "info"' \
      '"routing_algo": "auto"' \
      "\"web\": {\"addr\": \"$WEB_ADDR\", \"bind\": \"all\", \"auth\": \"$WEB_AUTH\"}" \
      "\"tap\": \"$TAP_CLI\"" \
      "\"client\": {\"cert_sha256\": \"$fp\", \"conns\": $PERF_CONNS}"
  fi
  ip netns exec "$NS_CLI" "$BIN_CLI" -c "$ccfg" > "$SRV_DIR/cli.log" 2>&1 &
  local cli_tunnel_pid=$!
  PIDS+=("$cli_tunnel_pid")
  # Keep the client process log when it aborts asynchronously during long
  # real-TAP runs. Previously the EXIT trap removed SRV_DIR before the failure
  # artifact could include cli.log, leaving only Bash's generic "Aborted".
  (
    while kill -0 "$cli_tunnel_pid" 2>/dev/null; do
      state=$(ps -o stat= -p "$cli_tunnel_pid" 2>/dev/null | tr -d '[:space:]')
      [[ "$state" == Z* ]] && break
      sleep 0.2
    done
    state=$(ps -o stat= -p "$cli_tunnel_pid" 2>/dev/null | tr -d '[:space:]')
    if [[ "$state" == Z* ]] || ! kill -0 "$cli_tunnel_pid" 2>/dev/null; then
      echo "[netperf] ❌ Rust/Go client process exited unexpectedly (pid=$cli_tunnel_pid state=${state:-gone})"
      echo "[netperf] --- client log at unexpected exit ---"
      tail -160 "$SRV_DIR/cli.log" 2>/dev/null | sed 's/^/[netperf]     /' || true
    fi
  ) &
  CLI_WATCHDOG_PID=$!

  if ! wait_for_client_ip; then
    fail "client tunnel IP ($CLI_V4) never appeared"
    log "--- server log tail ---"; tail -5 "$SRV_DIR/srv.log" || true
    log "--- client log tail ---"; tail -5 "$SRV_DIR/cli.log" || true
    return 1
  fi
  sleep 1  # let the vswitch learn MACs via first ARPs

  route_path_check || return 1
  start_tap_icmp_capture
  local fail_before_checks=$FAIL
  ping_check "v4 cli→gw" "$GW_V4" v4
  ping_check "v6 cli→gw" "$GW_V6" v6
  traceroute_check "v4" "$GW_V4" v4
  traceroute_check "v6" "$GW_V6" v6
  stop_tap_icmp_capture
  if (( FAIL > fail_before_checks )); then
    log_tap_icmp_capture
    log "--- client TAP counters after ping/traceroute failure ---"
    ip netns exec "$NS_CLI" ip -s link show "$TAP_CLI" 2>&1 | sed 's/^/[netperf]     /' || true
    log "--- server TAP counters after ping/traceroute failure ---"
    ip netns exec "$NS_SRV" ip -s link show "$TAP_SRV" 2>&1 | sed 's/^/[netperf]     /' || true
    log "--- client runtime reorder/scheduler counters ---"
    runtime_diag "$NS_CLI" client || true
    log "--- server runtime reorder/scheduler counters ---"
    runtime_diag "$NS_SRV" server || true
    log "--- client log tail after ping/traceroute failure ---"
    tail -80 "$SRV_DIR/cli.log" 2>/dev/null | sed 's/^/[netperf]     /' || true
    log "--- server log tail after ping/traceroute failure ---"
    tail -80 "$SRV_DIR/srv.log" 2>/dev/null | sed 's/^/[netperf]     /' || true
  fi
  local fail_before_iperf=$FAIL
  iperf_check
  if (( FAIL > fail_before_iperf )); then
    log "--- client TAP counters after iperf failure ---"
    ip netns exec "$NS_CLI" ip -s link show "$TAP_CLI" 2>&1 | sed 's/^/[netperf]     /' || true
    log "--- server TAP counters after iperf failure ---"
    ip netns exec "$NS_SRV" ip -s link show "$TAP_SRV" 2>&1 | sed 's/^/[netperf]     /' || true
    log "--- client log tail after iperf failure ---"
    tail -80 "$SRV_DIR/cli.log" 2>/dev/null | sed 's/^/[netperf]     /' || true
    log "--- server log tail after iperf failure ---"
    tail -80 "$SRV_DIR/srv.log" 2>/dev/null | sed 's/^/[netperf]     /' || true
  fi
  librespeed_check
  return 0
}

run_group
log "=== summary: pass=$PASS fail=$FAIL skip=$SKIPPED ==="
[[ $FAIL -eq 0 ]]
