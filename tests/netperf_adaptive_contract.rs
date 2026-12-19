use std::fs;

/// The perf gate is a script, so this test pins it by literal marker instead
/// of exercising it. Markers fall into two groups: telemetry wiring, which
/// keeps the gate from going vacuous (it must read per-conn `/api/stats` and
/// honour `PERF_CONNS`), and the scheduler clauses themselves (one per
/// assertion in `scheduler_diag`). Markers must match code, not the comments
/// next to it — a comment match would let the clause be deleted unnoticed.
/// When the contract changes, update the clause markers together with
/// `scheduler_diag` in scripts/net_perf_test.sh.
#[test]
fn real_tap_exercises_adaptive_multipath_and_enforces_utilization() {
    let script = fs::read_to_string("scripts/net_perf_test.sh").expect("read net_perf_test.sh");
    let metrics = fs::read_to_string("scripts/perf_metrics.py").expect("read perf_metrics.py");
    for marker in [
        r#"PERF_CONNS="${PERF_CONNS:-4}""#,
        r#"\"conns\": $PERF_CONNS"#,
        "/api/stats",
        "assigned_bytes",
        r#".get("active""#,
        "real_payload = 1 << 20",
        "if not participating:",
        "starved = scheduler_starved_paths(assigned, active_windows, real_payload, min_active_s=1.5)",
        "samples_file",
        "scheduler load-sample",
        r#""sampled_at""#,
        "active_windows = scheduler_active_windows(samples, ordered, max_gap_s=0.20)",
        r#""longest_active_s""#,
        r#""assigned_in_longest_active""#,
        "time.sleep(0.05)",
        "ping -n -i 0.2 -c 30 -W 3 -w 15",
        r"icmp_seq=(\d+)",
        "sequence == previous + 1",
        r#"if [[ "$warmup_attempt" -lt 5 ]]; then"#,
        "json.dumps({",
        "conn_id",
        r#"set(raw[0]["paths"])"#,
        r#"set(item["paths"]) == ids"#,
        "assigned[key]",
        "if conn_id in paths:",
        "if not isinstance(active, bool):",
        "if not isinstance(assigned_bytes, int)",
        "len(paths) == want",
        "if len(participating) > 1:",
        "worst > 0.96",
        "'arp or icmp or icmp6'",
        r#"tcpdump -i "$dev""#,
        "{client,server}-{tap,underlay}.log",
        "capture_transport_state",
        "persist_perf_failure",
        "ss -tinm",
        "tc -s qdisc show dev underlay0",
        "cat /proc/net/snmp",
        "tcpdump -i underlay0 -s 128 -nn -U",
        "PERF_DIAG_DIR",
        "loss_pct",
        "p95_ms",
        "deliver_rate_mbps",
        "eff_rtt_us",
        "probe_timeout_streak",
        "ret_congest_us",
        "peer_probe_loss_ppm",
        "reply_probe_loss_ppm",
        "peer_probe_pending",
        "reply_probe_pending",
        "rx_probe_delay_variation_ewma_ns",
        "rx_reply_delay_variation_ewma_ns",
        "queued_bytes",
        "persist_perf_failure \"$direction\" \"$scheduler_samples\"",
    ] {
        let source = if marker == r#""assigned_in_longest_active""# {
            &metrics
        } else {
            &script
        };
        assert!(
            source.contains(marker),
            "net-perf adaptive gate missing {marker:?}"
        );
    }
    let candidates = fs::read_to_string("scripts/dataplane_candidates.sh")
        .expect("read dataplane_candidates.sh");
    for marker in [
        "PERF_DIAG_CAPTURE=1",
        "PERF_CASE_NAME=",
        "tee -a \"$log\"",
        "attempt=$attempt",
        "attempt_log=",
    ] {
        assert!(candidates.contains(marker), "candidate diagnostics missing {marker:?}");
    }
}
