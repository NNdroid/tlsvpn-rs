"""Whole VPN-process CPU and logical TAP packet rates, never iperf's CPU."""
import json
import os
import subprocess
import sys
import time
from pathlib import Path


def cpu_ticks_from_stat(text):
    # comm can contain spaces/parentheses; field 3 begins after its final ') '.
    fields = text.rsplit(") ", 1)[1].split()
    return int(fields[11]) + int(fields[12])  # fields 14/15: utime + stime


def snapshot(server_pid, client_pid, server_ns, client_ns, server_tap, client_tap):
    result = {"ticks": {}, "packets": {}}
    for name, pid, ns, tap in (
        ("server", server_pid, server_ns, server_tap),
        ("client", client_pid, client_ns, client_tap),
    ):
        result["ticks"][name] = cpu_ticks_from_stat(Path(f"/proc/{int(pid)}/stat").read_text())
        link = json.loads(subprocess.check_output(
            ["ip", "netns", "exec", ns, "ip", "-j", "-s", "link", "show", "dev", tap],
            text=True,
        ))[0]
        stats = link.get("stats64", link.get("stats"))
        result["packets"][name] = {d: stats[d]["packets"] for d in ("rx", "tx")}
    result["at"] = time.monotonic()
    return result


def summarize(before, after, ticks_per_second, direction):
    elapsed = after["at"] - before["at"]
    if elapsed <= 0 or ticks_per_second <= 0:
        raise ValueError("invalid CPU measurement interval")
    out = {"direction": direction, "seconds": round(elapsed, 4)}
    for name in ("server", "client"):
        ticks = after["ticks"][name] - before["ticks"][name]
        if ticks < 0:
            raise ValueError("VPN process counters reset during measurement")
        out[f"{name}_cpu_pct"] = round(100 * ticks / ticks_per_second / elapsed, 2)
        for d in ("rx", "tx"):
            packets = after["packets"][name][d] - before["packets"][name][d]
            if packets < 0:
                raise ValueError("TAP counters reset during measurement")
            out[f"{name}_{d}_pps"] = round(packets / elapsed, 2)
    return out


if __name__ == "__main__":
    command, file, direction, *endpoints = sys.argv[1:]
    current = snapshot(*endpoints)
    if command == "start":
        Path(file).write_text(json.dumps(current))
    elif command == "finish":
        before = json.loads(Path(file).read_text())
        print("VPN_METRICS " + json.dumps(summarize(before, current, os.sysconf("SC_CLK_TCK"), direction)))
    else:
        raise ValueError("expected start or finish")


def scheduler_active_windows(samples, ordered, max_gap_s=0.20):
    """Return sustained active windows, breaking continuity across missing samples.

    The scheduler sampler targets 50ms intervals. A gap above 200ms means at
    least one polling interval was missed; it must not be counted as continuous
    active time because the scheduler state during that interval is unknown.
    """
    result = {}
    for key in ordered:
        runs = []
        start = None
        previous = None

        def close(end):
            if start is None or end is None:
                return
            runs.append((
                max(0.0, float(samples[end]["sampled_at"]) -
                    float(samples[start]["sampled_at"])),
                max(0, int(samples[end]["paths"][key]["assigned"]) -
                    int(samples[start]["paths"][key]["assigned"])),
            ))

        for index, item in enumerate(samples):
            if previous is not None:
                gap = (float(item["sampled_at"]) -
                       float(samples[previous]["sampled_at"]))
                if gap > max_gap_s:
                    close(previous)
                    start = None

            if bool(item["paths"][key]["active"]):
                if start is None:
                    start = index
            elif start is not None:
                close(previous if previous is not None else index)
                start = None
            previous = index

        if start is not None:
            close(len(samples) - 1)

        longest = max(runs, default=(0.0, 0), key=lambda run: run[0])
        result[key] = {
            "active_samples": sum(bool(item["paths"][key]["active"]) for item in samples),
            "longest_active_s": round(longest[0], 3),
            "assigned_in_longest_active": longest[1],
        }
    return result


def scheduler_starved_paths(assigned, active_windows, real_payload=1 << 20,
                            min_active_s=1.5):
    """Identify sustained active windows that received less than real payload.

    Use bytes assigned during the longest continuous active window, not the
    whole transfer: payload sent before or after that window must not hide an
    active-but-idle interval.
    """
    return [
        key for key, window in active_windows.items()
        if window["longest_active_s"] >= min_active_s
        and window.get("assigned_in_longest_active", assigned.get(key, 0)) < real_payload
    ]


def scheduler_participating_paths(assigned, min_payload=1 << 20, min_share=0.005):
    """Return paths with meaningful transfer volume, excluding transition dust.

    A fixed byte floor alone treats a few MiB of residual in-flight traffic as
    a second participating path during a multi-GiB transfer. Require both the
    absolute floor and a small transfer-relative share. Sustained active-but-
    idle paths are checked independently by scheduler_starved_paths().
    """
    total = sum(max(0, int(value)) for value in assigned.values())
    if total <= 0:
        return []
    threshold = max(min_payload, total * min_share)
    return [
        key for key, value in assigned.items()
        if int(value) >= threshold
    ]
