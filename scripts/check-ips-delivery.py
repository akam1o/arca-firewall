"""Validate the lab's first-packet delivery measurements."""
import itertools
import json
import sys


def check(rows):
    missing = set(itertools.product(
        ("ipv4", "ipv6"), ("routed", "bridged"), ("udp", "syn"), ("allow", "deny")
    ))
    for row in rows:
        key = tuple(row[k] for k in ("family", "mode", "packet", "verdict"))
        if key not in missing:
            raise ValueError(f"duplicate or unexpected case: {key}")
        missing.remove(key)
        allowed = int(row["verdict"] == "allow")
        counts = tuple(row[k] for k in ("sent", "received", "dropped"))
        if any(type(n) is not int for n in counts) or counts != (1, allowed, 1 - allowed):
            raise ValueError(f"{key}: invalid sent/received/dropped: {counts}")
    if missing:
        raise ValueError(f"missing cases: {sorted(missing)}")


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as report:
        check(json.load(report))
