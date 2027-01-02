"""Turns the logs into a short report.

Run:   python3 report.py                            (reads honeypot.jsonl and scans.jsonl)
       python3 report.py honeypot.jsonl*            (includes older, rotated logs)
"""
import json
import os
import sys
from collections import Counter


def load(paths):
    """Return every valid event, skipping damaged lines."""
    events = []
    for path in paths:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    event = json.loads(line)
                    event["event"], event["time"], event["ip"]
                except (ValueError, KeyError, TypeError):
                    continue
                events.append(event)
    return sorted(events, key=lambda e: e["time"])


def safe(value):
    """Escape control characters, so a hostile password can't take over the terminal."""
    if value is None:
        return "(none)"
    text = "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in str(value))
    return (text[:47] + "...") if len(text) > 50 else text or "(empty)"


def table(title, counter, limit=10):
    lines = ["", title, "-" * len(title)]
    lines += [f"{count:>7}  {safe(name)}" for name, count in counter.most_common(limit)]
    return lines if counter else []


def report(events):
    if not events:
        return "No events yet."
    by_type = Counter(e["event"] for e in events)
    logins = [e for e in events if e["event"] == "login"]
    lines = [
        f"From {safe(events[0]['time'])} to {safe(events[-1]['time'])}",
        "",
        f"{by_type['connect']:>7}  connections",
        f"{len({e['ip'] for e in events}):>7}  different IP addresses",
        f"{len(logins):>7}  login attempts",
        f"{by_type['probe']:>7}  scanner probes",
        f"{by_type['port_scan'] + by_type['syn_scan']:>7}  port scan alerts",
    ]
    lines += table("Top usernames", Counter(e.get("username") for e in logins))
    lines += table("Top passwords", Counter(e.get("password") for e in logins))
    lines += table("Most active IP addresses", Counter(e["ip"] for e in events if e["event"] == "connect"))
    lines += table("Scanner probes by type", Counter(e.get("kind") for e in events if e["event"] == "probe"))
    hours = Counter(str(e["time"])[11:13] for e in logins)
    if hours:
        lines += ["", "Login attempts by hour (UTC)", "----------------------------"]
        peak = max(hours.values())
        lines += [f"  {h}:00  {'#' * max(1, round(40 * n / peak))} {n}" for h, n in sorted(hours.items())]
    return "\n".join(lines)


if __name__ == "__main__":
    files = sys.argv[1:] or [p for p in ("honeypot.jsonl", "scans.jsonl") if os.path.exists(p)]
    if not files:
        sys.exit("No logs found. Run honeypot.py first.")
    print(report(load(files)))
