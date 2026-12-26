#!/usr/bin/env bash
# Each candidate has a same-binary negative control. Final ABBA uses all pairs.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${RS_BIN:?set RS_BIN}" "${GO_BIN:?set GO_BIN}"
out="${RX_PERF_OUTPUT:-perf-results/rx-real-tap}/candidates"
mkdir -p "$out"
run_case() {
  local name="$1" pair="$2" seconds="$3"; shift 3
  local srv="${pair%-*}" cli="${pair#*-}" srv_bin="$RS_BIN" cli_bin="$RS_BIN"
  [[ "$srv" == go ]] && srv_bin="$GO_BIN"
  [[ "$cli" == go ]] && cli_bin="$GO_BIN"
  local log="$out/$name-$pair.txt" attempt_log
  local allow_reject="${CANDIDATE_ALLOW_REJECT:-0}" scheduler_rejected=0
  # The utilization gate reads one cumulative stats snapshot; on a noisy
  # runner the adaptive scheduler can legitimately concentrate traffic on the
  # healthy paths for that sample. Treat a gate trip as an invalid sample and
  # redraw it (same contract as crypto_backend_ab.sh's rc=75 retries).
  local attempt rc
  mkdir -p "$out/diagnostics"
  for ((attempt = 1; attempt <= 3; attempt++)); do
    attempt_log="$out/.$name-$pair-attempt$attempt.tmp"
    if (( attempt == 1 )); then
      echo "DATAPLANE_CASE name=$name pair=$pair seconds=$seconds flags=$* attempt=$attempt" | tee "$log"
    else
      echo "DATAPLANE_CASE name=$name pair=$pair seconds=$seconds flags=$* attempt=$attempt" | tee -a "$log"
    fi
    set +e
    env TLSVPN_RX_OWNED=0 TLSVPN_TX_BATCH=0 TLSVPN_RX_COMPACT=0 TLSVPN_SWITCH_BATCH=0 \
      TLSVPN_PORT_DISPATCH=0 \
      TLSVPN_TX_BATCH_SIZE=8 TLSVPN_RX_BATCH_SIZE=16 TLSVPN_RX_BYPASS=1 PERF_CONNS=1 \
      PERF_LATENCY=1 IPERF_SECONDS="$seconds" BIN_SRV="$srv_bin" BIN_CLI="$cli_bin" \
      PERF_DIAG_DIR="$out/diagnostics" PERF_DIAG_CAPTURE=1 PERF_CASE_NAME="$name-$pair-attempt$attempt" \
      FLAVOR_SRV="$srv" FLAVOR_CLI="$cli" "$@" timeout --signal=TERM --kill-after=10s "${NETPERF_CASE_TIMEOUT:-120s}" bash scripts/net_perf_test.sh 2>&1 | tee "$attempt_log" | tee -a "$log"
    rc=${PIPESTATUS[0]}
    set -e
    if grep -Fq '[netperf] SKIP:' "$attempt_log"; then
      rm -f "$attempt_log"
      echo 'DATAPLANE_CASE SKIP; no performance evidence' | tee "$out/SKIP.txt"
      exit 0
    fi
    if grep -Fq 'adaptive scheduler utilization gate failed' "$attempt_log"; then
      rm -f "$attempt_log"
      if [[ $attempt -lt 3 ]]; then
        echo "[candidates] invalid scheduler sample; retrying attempt=$attempt" | tee -a "$log"
        continue
      fi
      scheduler_rejected=1
      break
    fi
    rm -f "$attempt_log"
    break
  done
  if (( scheduler_rejected )); then
    if [[ "$allow_reject" == "1" ]]; then
      echo "[candidates] REJECTED: scheduler utilization gate failed after 3 samples; experimental flag remains disabled" | tee -a "$log" "$out/REJECTED.txt"
      return 0
    fi
    echo "[candidates] required candidate failed scheduler utilization gate after 3 samples" | tee -a "$log"
    exit "$rc"
  fi
  [[ $rc -eq 0 ]] || exit "$rc"
  grep -Fq VPN_METRICS "$log" || exit 1
  grep -Fq LOAD_LATENCY "$log" || exit 1
}
# Single-draw flag A/Bs flipped sign between runner days (SWITCH_BATCH c1 up:
# -11% on 2026-10-04, +1.7% on 2026-10-05), so every flag now gets the same
# 10 s ABBA treatment the conns=4 cases use before a default change.
trial=0
for enabled in 0 1 1 0; do
  trial=$((trial + 1))
  for flag in TLSVPN_RX_OWNED TLSVPN_TX_BATCH TLSVPN_RX_COMPACT TLSVPN_SWITCH_BATCH; do
    run_case "$flag-abba-trial$trial" rs-rs 10 "$flag=$enabled"
  done
done

# PORT_DISPATCH moves per-frame seq allocation, adaptive pick and batch enqueue
# off the shared TAP reader onto a per-port dispatch thread (Go AsyncPort.run
# parity). Same-width ABBA before any default flip.
trial=0
for enabled in 0 1 1 0; do
  trial=$((trial + 1))
  run_case "port-dispatch-abba-trial$trial" rs-rs 10 "TLSVPN_PORT_DISPATCH=$enabled"
done
for size in 8 16 32; do
  run_case "tx-size-$size" rs-rs 5 TLSVPN_TX_BATCH=1 "TLSVPN_TX_BATCH_SIZE=$size"
done

# The netperf matrix shows the Rust server falling behind the go/go control at
# conns=4 (rs-rs down 1226 vs 2874 Mbps on 2026-10-04) while go_srv <- rs_cli
# keeps pace, so the server TX path is the suspect. First single-draw c4 A/Bs
# (2026-10-05) put SWITCH_BATCH up +35% and TX_BATCH down -26%, but c4 spreads
# 25%+ between same-config runs, so these ABBA trials at 10 s with a go/go
# control per trial firm the signals up before any server-side default change.
trial=0
for enabled in 0 1 1 0; do
  trial=$((trial + 1))
  run_case "c4-control-trial$trial" go-go 10 "PERF_CONNS=4"
  run_case "sw-batch-c4-trial$trial" rs-rs 10 "PERF_CONNS=4" "TLSVPN_SWITCH_BATCH=$enabled"
  run_case "tx-batch-c4-trial$trial" rs-rs 10 "PERF_CONNS=4" "TLSVPN_TX_BATCH=$enabled"
  if [[ "$enabled" == "1" ]]; then
    # Port-dispatch is an opt-in experiment, not the production default.
    # Keep its multipath utilization gate strict, but record a rejected
    # candidate instead of failing unrelated correctness CI when it cannot
    # sustain all selected paths. The disabled control remains mandatory.
    CANDIDATE_ALLOW_REJECT=1 run_case "port-dispatch-c4-trial$trial" rs-rs 10 "PERF_CONNS=4" "TLSVPN_PORT_DISPATCH=$enabled"
  else
    run_case "port-dispatch-c4-trial$trial" rs-rs 10 "PERF_CONNS=4" "TLSVPN_PORT_DISPATCH=$enabled"
  fi
done

# Compare rustls' outer TLS crypto provider without changing the production
# manifest: the helper builds ring/aws-lc variants from this exact source tree,
# restores Cargo.toml/Cargo.lock, then runs same-runner B/A/A/B Real-TAP cases.
if [[ "${SKIP_CRYPTO_AB:-0}" != "1" ]]; then
  GO_BIN="$GO_BIN" RX_PERF_OUTPUT="${RX_PERF_OUTPUT:-perf-results/rx-real-tap}" \
    bash scripts/crypto_backend_ab.sh
fi

trial=0
for enabled in 0 1 1 0; do
  trial=$((trial + 1))
  for pair in rs-rs rs-go go-rs go-go; do
    run_case "all-$enabled-trial$trial" "$pair" 10 \
      "TLSVPN_RX_OWNED=$enabled" "TLSVPN_TX_BATCH=$enabled" \
      "TLSVPN_RX_COMPACT=$enabled" "TLSVPN_SWITCH_BATCH=$enabled"
  done
done
