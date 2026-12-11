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
    fn percentile_uses_nearest_rank() {
        let values = [20, 1, 19, 2, 18, 3, 17, 4, 16, 5, 15, 6, 14, 7, 13, 8, 12, 9, 11, 10];
        assert_eq!(nearest_rank_percentile(&values, 95), Some(19));
        assert_eq!(nearest_rank_percentile(&[], 95), None);
        assert_eq!(nearest_rank_percentile(&values, 0), None);
    }
}
