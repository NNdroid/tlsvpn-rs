//! Pure directional measurement primitives shared semantically with Go.
//! These functions deliberately do not infer absolute one-way delay.

/// Computes (receiver interval - sender interval). A fixed clock offset
/// cancels; this is signed delay variation, not absolute one-way delay.
pub fn delay_variation_ns(
    prev_send: u64,
    curr_send: u64,
    prev_recv: u64,
    curr_recv: u64,
) -> Option<i64> {
    if curr_send <= prev_send || curr_recv <= prev_recv {
        return None;
    }
    let send_delta = curr_send - prev_send;
    let recv_delta = curr_recv - prev_recv;
    if recv_delta >= send_delta {
        i64::try_from(recv_delta - send_delta).ok()
    } else {
        i64::try_from(send_delta - recv_delta).ok().map(|v| -v)
    }
}

/// Computes lost / (unique_received + lost). Duplicates are excluded by the
/// caller. Empty windows and denominator overflow are unknown.
pub fn directional_loss_ratio(unique_received: u64, lost: u64) -> Option<f64> {
    let total = unique_received.checked_add(lost)?;
    if total == 0 {
        return None;
    }
    Some(lost as f64 / total as f64)
}

/// Nearest-rank percentile: sorted[ceil(p*n/100)-1].
pub fn nearest_rank_percentile(values: &[u64], percentile: u8) -> Option<u64> {
    if values.is_empty() || !(1..=100).contains(&percentile) {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let rank = (usize::from(percentile) * sorted.len() + 99) / 100;
    sorted.get(rank - 1).copied()
}


use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

pub const DIRECTIONAL_RETIRED_EPOCH_HISTORY: usize = 64;
pub const DIRECTIONAL_REORDER_DEADLINE: Duration = Duration::from_secs(2);
pub const DIRECTIONAL_SEQUENCE_HISTORY: u32 = 4096;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DirectionalSequenceSnapshot {
    pub received: u64,
    pub lost: u64,
    pub duplicates: u64,
    pub reordered: u64,
    pub late: u64,
    pub pending: u64,
}

#[derive(Clone, Copy)]
struct OverflowGap {
    from: u32,
    until: u32,
    at: Instant,
}

pub struct DirectionalSequenceTracker {
    epoch: u32,
    retired_epochs: [u32; DIRECTIONAL_RETIRED_EPOCH_HISTORY],
    retired_count: usize,
    retired_next: usize,
    highest: u32,
    seen: HashSet<u32>,
    missing: HashMap<u32, Instant>,
    overflow_gaps: Vec<OverflowGap>,
    stats: DirectionalSequenceSnapshot,
}

impl Default for DirectionalSequenceTracker {
    fn default() -> Self {
        Self {
            epoch: 0,
            retired_epochs: [0; DIRECTIONAL_RETIRED_EPOCH_HISTORY],
            retired_count: 0,
            retired_next: 0,
            highest: 0,
            seen: HashSet::with_capacity(DIRECTIONAL_SEQUENCE_HISTORY as usize),
            missing: HashMap::with_capacity(64),
            overflow_gaps: Vec::new(),
            stats: DirectionalSequenceSnapshot::default(),
        }
    }
}

impl DirectionalSequenceTracker {
    fn has_retired_epoch(&self, epoch: u32) -> bool {
        self.retired_epochs[..self.retired_count].contains(&epoch)
    }

    fn remember_retired_epoch(&mut self, epoch: u32) {
        if epoch == 0 {
            return;
        }
        self.retired_epochs[self.retired_next] = epoch;
        self.retired_next = (self.retired_next + 1) % DIRECTIONAL_RETIRED_EPOCH_HISTORY;
        self.retired_count = (self.retired_count + 1).min(DIRECTIONAL_RETIRED_EPOCH_HISTORY);
    }

    pub fn snapshot(&self) -> DirectionalSequenceSnapshot { self.stats }

    pub fn observe(&mut self, epoch: u32, sequence: u32, now: Instant) {
        if epoch == 0 || sequence == 0 { return; }
        if self.epoch == 0 || self.epoch != epoch && !self.has_retired_epoch(epoch) {
            self.remember_retired_epoch(self.epoch);
            self.epoch = epoch;
            self.highest = 0;
            self.seen.clear();
            self.missing.clear();
            self.overflow_gaps.clear();
            self.stats = DirectionalSequenceSnapshot::default();
        } else if self.epoch != epoch {
            return; // delayed frame from a recently retired session/sequence epoch
        }
        if self.seen.contains(&sequence) {
            self.stats.duplicates += 1;
            return;
        }
        if let Some(missing_at) = self.missing.remove(&sequence) {
            if now.saturating_duration_since(missing_at) <= DIRECTIONAL_REORDER_DEADLINE {
                self.seen.insert(sequence);
                self.stats.received += 1;
                self.stats.reordered += 1;
            } else {
                self.stats.lost += 1;
                self.stats.late += 1;
                self.seen.insert(sequence);
            }
            self.prune();
            return;
        }
        if let Some(index) = self.overflow_gaps.iter().position(|gap| sequence >= gap.from && sequence <= gap.until) {
            let gap = self.overflow_gaps.remove(index);
            if gap.from < sequence {
                self.overflow_gaps.push(OverflowGap { from: gap.from, until: sequence - 1, at: gap.at });
            }
            if sequence < gap.until {
                self.overflow_gaps.push(OverflowGap { from: sequence + 1, until: gap.until, at: gap.at });
            }
            if now.saturating_duration_since(gap.at) <= DIRECTIONAL_REORDER_DEADLINE {
                self.stats.received += 1;
                self.stats.reordered += 1;
            } else {
                self.stats.lost += 1;
                self.stats.late += 1;
            }
            self.prune();
            self.seen.insert(sequence);
            return;
        }
        if sequence <= self.highest {
            self.stats.late += 1;
            self.seen.insert(sequence);
            self.prune();
            return;
        }
        let gap = sequence - self.highest - 1;
        if gap > DIRECTIONAL_SEQUENCE_HISTORY {
            let overflow_end = sequence - DIRECTIONAL_SEQUENCE_HISTORY - 1;
            self.overflow_gaps.push(OverflowGap {
                from: self.highest + 1,
                until: overflow_end,
                at: now,
            });
            let start = sequence - DIRECTIONAL_SEQUENCE_HISTORY;
            for missing in start..sequence { self.missing.insert(missing, now); }
        } else {
            for missing in (self.highest + 1)..sequence { self.missing.insert(missing, now); }
        }
        self.highest = sequence;
        self.seen.insert(sequence);
        self.stats.received += 1;
        self.prune();
    }

    pub fn sweep(&mut self, now: Instant) {
        let mut pending_gaps = Vec::with_capacity(self.overflow_gaps.len());
        for gap in self.overflow_gaps.drain(..) {
            if now.saturating_duration_since(gap.at) >= DIRECTIONAL_REORDER_DEADLINE {
                self.stats.lost += u64::from(gap.until) - u64::from(gap.from) + 1;
            } else {
                pending_gaps.push(gap);
            }
        }
        self.overflow_gaps = pending_gaps;
        let expired: Vec<u32> = self.missing.iter()
            .filter(|(_, at)| now.saturating_duration_since(**at) >= DIRECTIONAL_REORDER_DEADLINE)
            .map(|(seq, _)| *seq).collect();
        for seq in expired {
            self.missing.remove(&seq);
            self.stats.lost += 1;
        }
        self.prune();
    }

    fn prune(&mut self) {
        if self.highest > DIRECTIONAL_SEQUENCE_HISTORY {
            let floor = self.highest - DIRECTIONAL_SEQUENCE_HISTORY;
            self.seen.retain(|seq| *seq >= floor);
        }
        self.stats.pending = self.missing.len() as u64
            + self.overflow_gaps.iter().map(|gap| u64::from(gap.until) - u64::from(gap.from) + 1).sum::<u64>();
    }
}

#[derive(Clone, Copy, Debug)]
struct VariationSample { epoch: u32, sequence: u32, send_ns: u64, recv_ns: u64 }

pub struct DirectionalVariationTracker {
    last: Option<VariationSample>,
    retired_epochs: [u32; DIRECTIONAL_RETIRED_EPOCH_HISTORY],
    retired_count: usize,
    retired_next: usize,
    pub count: u64,
    pub last_ns: i64,
    pub ewma_ns: i64,
}

impl Default for DirectionalVariationTracker {
    fn default() -> Self {
        Self {
            last: None,
            retired_epochs: [0; DIRECTIONAL_RETIRED_EPOCH_HISTORY],
            retired_count: 0,
            retired_next: 0,
            count: 0,
            last_ns: 0,
            ewma_ns: 0,
        }
    }
}

impl DirectionalVariationTracker {
    fn has_retired_epoch(&self, epoch: u32) -> bool {
        self.retired_epochs[..self.retired_count].contains(&epoch)
    }

    fn remember_retired_epoch(&mut self, epoch: u32) {
        if epoch == 0 {
            return;
        }
        self.retired_epochs[self.retired_next] = epoch;
        self.retired_next = (self.retired_next + 1) % DIRECTIONAL_RETIRED_EPOCH_HISTORY;
        self.retired_count = (self.retired_count + 1).min(DIRECTIONAL_RETIRED_EPOCH_HISTORY);
    }

    pub fn observe(&mut self, epoch: u32, sequence: u32, send_ns: u64, recv_ns: u64) -> Option<i64> {
        if epoch == 0 || sequence == 0 || send_ns == 0 || recv_ns == 0 { return None; }
        let current = VariationSample { epoch, sequence, send_ns, recv_ns };
        let Some(previous) = self.last else { self.last = Some(current); return None; };
        if previous.epoch != epoch {
            if self.has_retired_epoch(epoch) {
                return None; // stale epoch must not replace the current baseline
            }
            self.remember_retired_epoch(previous.epoch);
            self.last = Some(current);
            self.count = 0;
            self.last_ns = 0;
            self.ewma_ns = 0;
            return None;
        }
        if sequence <= previous.sequence { return None; }
        let variation = delay_variation_ns(previous.send_ns, send_ns, previous.recv_ns, recv_ns)?;
        self.last = Some(current);
        self.count += 1;
        self.last_ns = variation;
        self.ewma_ns = if self.count == 1 { variation } else {
            self.ewma_ns / 2 + variation / 2 + (self.ewma_ns % 2 + variation % 2) / 2
        };
        Some(variation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delay_variation_matches_shared_vectors() {
        assert_eq!(delay_variation_ns(0, 1_000_000_000, 0, 1_012_000_000), Some(12_000_000));
        assert_eq!(delay_variation_ns(0, 1_000_000_000, 0, 992_000_000), Some(-8_000_000));
        assert_eq!(delay_variation_ns(10, 9, 0, 1), None);
        assert_eq!(delay_variation_ns(0, u64::MAX, 0, 1), None);
    }

    #[test]
    fn directional_loss_excludes_duplicates_and_empty_is_unknown() {
        assert!((directional_loss_ratio(96, 4).unwrap() - 0.04).abs() < 1e-12);
        assert_eq!(directional_loss_ratio(0, 0), None);
        assert_eq!(directional_loss_ratio(u64::MAX, 1), None);
    }

    #[test]
    fn sequence_tracker_handles_reorder_duplicate_and_late_without_rewriting_loss() {
        let mut tracker = DirectionalSequenceTracker::default();
        let now = Instant::now();
        tracker.observe(7, 1, now);
        tracker.observe(7, 3, now);
        assert_eq!(tracker.snapshot().pending, 1);
        tracker.observe(7, 2, now + Duration::from_millis(100));
        let s = tracker.snapshot();
        assert_eq!((s.received, s.reordered, s.lost), (3, 1, 0));
        tracker.observe(7, 3, now + Duration::from_millis(110));
        assert_eq!(tracker.snapshot().duplicates, 1);
        tracker.observe(7, 5, now + Duration::from_millis(200));
        tracker.sweep(now + DIRECTIONAL_REORDER_DEADLINE + Duration::from_millis(300));
        assert_eq!(tracker.snapshot().lost, 1);
        tracker.observe(7, 4, now + Duration::from_secs(3));
        tracker.observe(7, 4, now + Duration::from_millis(3100));
        let s = tracker.snapshot();
        assert_eq!((s.lost, s.late, s.duplicates), (1, 1, 2));
        assert!(directional_loss_ratio(s.received, s.lost).unwrap() > 0.0);
    }

    #[test]
    fn large_sequence_gap_waits_for_reorder_deadline() {
        let mut tracker = DirectionalSequenceTracker::default();
        let now = Instant::now();
        tracker.observe(9, 1, now);
        tracker.observe(9, 5000, now);
        assert_eq!((tracker.snapshot().lost, tracker.snapshot().pending), (0, 4998));
        tracker.sweep(now + DIRECTIONAL_REORDER_DEADLINE - Duration::from_millis(1));
        assert_eq!(tracker.snapshot().lost, 0);
        tracker.sweep(now + DIRECTIONAL_REORDER_DEADLINE + Duration::from_millis(1));
        assert_eq!((tracker.snapshot().lost, tracker.snapshot().pending), (4998, 0));
    }

    #[test]
    fn oversized_gaps_keep_independent_deadlines() {
        let mut tracker = DirectionalSequenceTracker::default();
        let now = Instant::now();
        tracker.observe(9, 1, now);
        tracker.observe(9, 5000, now);
        tracker.observe(9, 10000, now + Duration::from_millis(1900));

        tracker.sweep(now + Duration::from_millis(2100));
        assert_eq!((tracker.snapshot().lost, tracker.snapshot().pending), (4998, 4999));

        tracker.sweep(now + Duration::from_secs(4));
        assert_eq!((tracker.snapshot().lost, tracker.snapshot().pending), (9997, 0));
    }

    #[test]
    fn oversized_gap_late_arrival_does_not_remain_lost() {
        let mut tracker = DirectionalSequenceTracker::default();
        let now = Instant::now();
        tracker.observe(3, 1, now);
        tracker.observe(3, 5000, now);

        tracker.observe(3, 2, now + Duration::from_millis(100));
        let snapshot = tracker.snapshot();
        assert_eq!((snapshot.received, snapshot.reordered, snapshot.pending, snapshot.lost), (3, 1, 4997, 0));
        tracker.observe(3, 2, now + Duration::from_millis(110));
        assert_eq!(tracker.snapshot().duplicates, 1);

        tracker.sweep(now + Duration::from_secs(3));
        assert_eq!((tracker.snapshot().lost, tracker.snapshot().pending), (4997, 0));
    }

    #[test]
    fn expired_oversized_gap_late_arrival_is_not_double_counted() {
        let mut tracker = DirectionalSequenceTracker::default();
        let now = Instant::now();
        tracker.observe(4, 1, now);
        tracker.observe(4, 5000, now);

        tracker.observe(4, 2, now + Duration::from_secs(3));
        let snapshot = tracker.snapshot();
        assert_eq!((snapshot.lost, snapshot.late, snapshot.pending), (1, 1, 4997));
        tracker.sweep(now + Duration::from_secs(4));
        assert_eq!((tracker.snapshot().lost, tracker.snapshot().pending), (4998, 0));
    }

    #[test]
    fn variation_tracker_ignores_reordered_samples_and_resets_epoch() {
        let mut tracker = DirectionalVariationTracker::default();
        assert_eq!(tracker.observe(1, 1, 100, 200), None);
        assert_eq!(tracker.observe(1, 2, 1_000_000_100, 1_012_000_200), Some(12_000_000));
        assert_eq!(tracker.observe(1, 1, 100, 200), None);
        assert_eq!(tracker.observe(2, 1, 5, 5), None);
        assert_eq!(tracker.count, 0);
    }

    #[test]
    fn trackers_ignore_stale_epoch_after_rollover() {
        let now = Instant::now();
        let mut tracker = DirectionalSequenceTracker::default();
        tracker.observe(u32::MAX, 1, now);
        tracker.observe(u32::MAX, 3, now);
        tracker.observe(1, 1, now + Duration::from_secs(1));
        let before = tracker.snapshot();
        tracker.observe(u32::MAX, 2, now + Duration::from_secs(1) + Duration::from_millis(1));
        assert_eq!(tracker.snapshot(), before, "stale epoch rewound sequence tracker");
        tracker.observe(1, 2, now + Duration::from_secs(1) + Duration::from_millis(2));
        assert_eq!(tracker.snapshot().received, 2, "current epoch did not continue");

        let mut variation = DirectionalVariationTracker::default();
        assert_eq!(variation.observe(u32::MAX, 1, 100, 200), None);
        assert_eq!(variation.observe(u32::MAX, 2, 1_000_000_100, 1_000_000_200), Some(0));
        assert_eq!(variation.observe(1, 1, 5, 5), None);
        assert_eq!(variation.observe(u32::MAX, 3, 10, 10), None);
        assert_eq!(variation.last.unwrap().epoch, 1, "stale epoch rewound variation tracker");
        assert_eq!(variation.count, 0);
        assert!(variation.observe(1, 2, 1_000_000_005, 1_000_000_015).is_some());

        // A restarted peer may choose an unrelated random session epoch.
        tracker.observe(0x8765_4321, 1, now + Duration::from_secs(2));
        let session_snapshot = tracker.snapshot();
        tracker.observe(1, 3, now + Duration::from_secs(2) + Duration::from_millis(1));
        assert_eq!(tracker.snapshot(), session_snapshot, "retired session epoch rewound tracker");
        variation.observe(0x8765_4321, 1, 20, 30);
        assert_eq!(variation.observe(1, 3, 40, 50), None);
        assert_eq!(variation.last.unwrap().epoch, 0x8765_4321);
    }

    #[test]
    fn shared_one_way_measurement_golden_vectors_match_go() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/one_way_delay_vectors.json")).unwrap();
        for vector in fixture["vectors"].as_array().unwrap() {
            let name = vector["name"].as_str().unwrap();
            match name {
                "four_timestamp_asymmetry_is_not_clock_offset" => {
                    let forward = vector["t2_minus_t1_ns"].as_i64().unwrap();
                    let reverse = vector["t4_minus_t3_ns"].as_i64().unwrap();
                    let expected = vector["computed_theta_like_ns"].as_i64().unwrap();
                    assert_eq!((forward - reverse) / 2, expected);
                }
                "constant_offset_cancels_in_delay_variation" | "delay_improvement" => {
                    let send = vector["send_delta_ns"].as_u64().unwrap();
                    let recv = vector["receive_delta_ns"].as_u64().unwrap();
                    let expected = vector["delay_variation_ns"].as_i64().unwrap();
                    assert_eq!(delay_variation_ns(0, send, 0, recv), Some(expected));
                }
                "directional_loss" | "duplicates_do_not_inflate_received" => {
                    let received = vector["unique_received"].as_u64().unwrap();
                    let lost = vector["lost_after_reorder_deadline"].as_u64().unwrap();
                    let expected = vector["loss_ratio"].as_f64().unwrap();
                    assert!((directional_loss_ratio(received, lost).unwrap() - expected).abs() < 1e-12);
                }
                "nearest_rank_p95" => {
                    let samples: Vec<u64> = vector["sorted_samples"].as_array().unwrap()
                        .iter().map(|v| v.as_u64().unwrap()).collect();
                    assert_eq!(nearest_rank_percentile(&samples, 95), vector["p95"].as_u64());
                }
                other => panic!("unhandled shared vector {other}"),
            }
        }
    }

    #[test]
    fn percentile_uses_nearest_rank() {
        let values = [20, 1, 19, 2, 18, 3, 17, 4, 16, 5, 15, 6, 14, 7, 13, 8, 12, 9, 11, 10];
        assert_eq!(nearest_rank_percentile(&values, 95), Some(19));
        assert_eq!(nearest_rank_percentile(&[], 95), None);
        assert_eq!(nearest_rank_percentile(&values, 0), None);
    }
}
