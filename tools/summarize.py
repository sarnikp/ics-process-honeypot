#!/usr/bin/env python3
"""Summarise a honeypot JSONL log per source IP: sessions, writes, techniques."""

import argparse
import json
from collections import defaultdict


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("log", help="events.jsonl")
    a = ap.parse_args()
    src = defaultdict(lambda: {"sessions": 0, "requests": 0, "writes": 0, "techniques": set(), "unsafe": set()})
    with open(a.log, encoding="utf-8") as fh:
        for line in fh:
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            ip = e.get("source", {}).get("ip")
            if not ip:
                continue
            s = src[ip]
            act = e["event"]["action"]
            if act == "connection_opened":
                s["sessions"] += 1
            elif act.startswith("modbus_"):
                s["requests"] += 1
                if "change" in e["event"].get("type", []):
                    s["writes"] += 1
            elif act == "process_unsafe_state":
                s["unsafe"].add(e["ics_honeypot"]["condition"])
            s["techniques"].update(e.get("threat", {}).get("technique", {}).get("id", []))
    print(f"{'source':<40} {'sess':>5} {'reqs':>6} {'writes':>6}  techniques / consequences")
    for ip, s in sorted(src.items(), key=lambda kv: -kv[1]["requests"]):
        print(
            f"{ip:<40} {s['sessions']:>5} {s['requests']:>6} {s['writes']:>6}  "
            f"{' '.join(sorted(s['techniques']))}  {' '.join(sorted(s['unsafe']))}"
        )


if __name__ == "__main__":
    main()
