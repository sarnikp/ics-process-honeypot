#!/usr/bin/env python3
"""Validate the honeypot's ATT&CK for ICS technique ids against MITRE's live STIX bundle.

Fails if any id is unknown, revoked or deprecated, so renumbering (such as
T0855 -> T1692.001 in v20) is caught by CI instead of silently mis-tagging logs.
"""

import json
import sys
import urllib.request

from ics_honeypot.attack import TECHNIQUES

URL = "https://raw.githubusercontent.com/mitre/cti/master/ics-attack/ics-attack.json"


def main() -> int:
    with urllib.request.urlopen(URL, timeout=60) as r:
        bundle = json.load(r)
    live = {}
    for o in bundle["objects"]:
        if o.get("type") != "attack-pattern":
            continue
        for ref in o.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                live[ref["external_id"]] = o
    bad = 0
    for tid in sorted(TECHNIQUES):
        o = live.get(tid)
        if o is None:
            print(f"{tid}: not found")
            bad += 1
        elif o.get("revoked") or o.get("x_mitre_deprecated"):
            print(f"{tid}: revoked or deprecated ({o['name']})")
            bad += 1
        else:
            print(f"{tid}: ok ({o['name']})")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
