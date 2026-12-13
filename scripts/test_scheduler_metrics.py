import unittest

from perf_metrics import scheduler_active_windows, scheduler_starved_paths


def snapshot(at, active, assigned):
    return {
        "sampled_at": at,
        "paths": {
            "path-a": {"active": active, "assigned": assigned},
        },
    }


class SchedulerActiveWindowTests(unittest.TestCase):
    def test_transient_active_window_below_threshold_is_not_starved(self):
        samples = [
            snapshot(0.0, True, 0),
            snapshot(0.45, True, 100),
            snapshot(0.90, True, 200),
            snapshot(0.95, False, 200),
        ]
        windows = scheduler_active_windows(samples, ["path-a"])
        self.assertEqual(windows["path-a"]["longest_active_s"], 0.9)
        self.assertEqual(
            scheduler_starved_paths({"path-a": 200}, windows), []
        )

    def test_sustained_active_but_idle_path_is_starved(self):
        samples = [
            snapshot(0.0, True, 0),
            snapshot(0.5, True, 0),
            snapshot(1.0, True, 0),
            snapshot(1.5, True, 0),
        ]
        windows = scheduler_active_windows(samples, ["path-a"])
        self.assertEqual(windows["path-a"]["longest_active_s"], 1.5)
        self.assertEqual(
            scheduler_starved_paths({"path-a": 0}, windows), ["path-a"]
        )

    def test_sampling_gap_breaks_continuous_active_window(self):
        samples = [
            snapshot(0.0, True, 0),
            snapshot(0.05, True, 100),
            snapshot(0.10, True, 200),
            # A 350ms gap exceeds the 200ms sampling continuity budget.
            snapshot(0.45, True, 300),
            snapshot(0.50, True, 400),
            snapshot(0.55, True, 500),
        ]
        windows = scheduler_active_windows(samples, ["path-a"])
        self.assertEqual(windows["path-a"]["longest_active_s"], 0.1)
        self.assertEqual(
            scheduler_starved_paths({"path-a": 500}, windows), []
        )

    def test_sustained_active_path_with_payload_is_not_starved(self):
        samples = [
            snapshot(0.0, True, 0),
            snapshot(0.5, True, 1 << 20),
            snapshot(1.0, True, 2 << 20),
            snapshot(1.5, True, 3 << 20),
        ]
        windows = scheduler_active_windows(samples, ["path-a"])
        self.assertEqual(
            scheduler_starved_paths({"path-a": 3 << 20}, windows), []
        )


if __name__ == "__main__":
    unittest.main()
