import unittest

from perf_metrics import (
    scheduler_active_windows,
    scheduler_participating_paths,
    scheduler_starved_paths,
)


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
            snapshot(index * 0.05, True, index * 100)
            for index in range(19)
        ] + [snapshot(0.95, False, 1800)]
        windows = scheduler_active_windows(samples, ["path-a"])
        self.assertEqual(windows["path-a"]["longest_active_s"], 0.9)
        self.assertEqual(
            scheduler_starved_paths({"path-a": 200}, windows), []
        )

    def test_sustained_active_but_idle_path_is_starved(self):
        samples = [
            snapshot(index * 0.05, True, 0)
            for index in range(31)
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

    def test_payload_outside_active_window_does_not_hide_starvation(self):
        samples = [
            snapshot(index * 0.05, True, 0)
            for index in range(31)
        ]
        # Payload arrives only after the sustained active window has ended.
        samples.append(snapshot(1.55, False, 3 << 20))
        windows = scheduler_active_windows(samples, ["path-a"])
        self.assertEqual(windows["path-a"]["assigned_in_longest_active"], 0)
        self.assertEqual(
            scheduler_starved_paths({"path-a": 3 << 20}, windows), ["path-a"]
        )

    def test_sustained_active_path_with_payload_is_not_starved(self):
        samples = [
            snapshot(index * 0.05, True, index * (100 << 10))
            for index in range(31)
        ]
        windows = scheduler_active_windows(samples, ["path-a"])
        self.assertEqual(
            scheduler_starved_paths({"path-a": 3 << 20}, windows), []
        )


class SchedulerParticipationTests(unittest.TestCase):
    def test_transition_dust_does_not_count_as_participating_path(self):
        assigned = {
            "dominant": 2_932_202_231,
            "transition": 2_104_853,
            "idle-a": 18_168,
            "idle-b": 3_028,
        }
        self.assertEqual(
            scheduler_participating_paths(assigned), ["dominant"]
        )

    def test_meaningful_secondary_path_is_counted(self):
        assigned = {"fast": 970 << 20, "secondary": 30 << 20}
        self.assertEqual(
            set(scheduler_participating_paths(assigned)),
            {"fast", "secondary"},
        )

    def test_zero_and_negative_assignments_are_ignored(self):
        self.assertEqual(
            scheduler_participating_paths({"a": 0, "b": -1}), []
        )


if __name__ == "__main__":
    unittest.main()
