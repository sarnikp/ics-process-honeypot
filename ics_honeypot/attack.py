"""MITRE ATT&CK for ICS technique catalogue and per-session behaviour tagging.

Tags are heuristics. They describe what an interaction *looks like*, not a
verdict about intent: a legitimate engineering workstation would trip many of
the same rules. On a honeypot nobody legitimate should be talking at all,
which is why the tags are useful here.
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from dataclasses import dataclass, field

# Checked against ATT&CK for ICS v20.1 (mitre/cti ics-attack.json). v20 revoked
# T0855 "Unauthorized Command Message" in favour of T1692.001. Run
# tools/check_attack_ids.py to re-validate against the live bundle.
TECHNIQUES: dict[str, tuple[str, tuple[str, ...]]] = {
    # id: (name, tactics)
    "T0846": ("Remote System Discovery", ("Discovery",)),
    "T0888": ("Remote System Information Discovery", ("Discovery",)),
    "T0861": ("Point & Tag Identification", ("Collection",)),
    "T0801": ("Monitor Process State", ("Collection",)),
    "T0868": ("Detect Operating Mode", ("Collection",)),
    "T1692.001": ("Unauthorized Message: Command Message", ("Impair Process Control", "Evasion")),
    "T0836": ("Modify Parameter", ("Impair Process Control",)),
    "T0806": ("Brute Force I/O", ("Impair Process Control",)),
    "T0858": ("Change Operating Mode", ("Execution", "Evasion")),
    "T0838": ("Modify Alarm Settings", ("Inhibit Response Function",)),
    "T0878": ("Alarm Suppression", ("Inhibit Response Function",)),
    "T0816": ("Device Restart/Shutdown", ("Inhibit Response Function",)),
    "T0814": ("Denial of Service", ("Inhibit Response Function",)),
    "T0831": ("Manipulation of Control", ("Impact",)),
    "T0880": ("Loss of Safety", ("Impact",)),
    "T0879": ("Damage to Property", ("Impact",)),
}


def threat_block(ids: list[str]) -> dict | None:
    """Build an ECS `threat` object for a list of technique ids."""
    ids = sorted(set(ids))
    if not ids:
        return None
    return {
        "framework": "MITRE ATT&CK for ICS",
        "technique": {
            "id": ids,
            "name": [TECHNIQUES[i][0] for i in ids],
            "reference": [f"https://attack.mitre.org/techniques/{i.replace('.', '/')}/" for i in ids],
        },
        "tactic": {"name": sorted({t for i in ids for t in TECHNIQUES[i][1]})},
    }


@dataclass
class Thresholds:
    tag_sweep_points: int = 20  # distinct addresses read in a session
    poll_repeats: int = 10  # same read block repeated
    unit_id_sweep: int = 3  # distinct unit ids in a session
    brute_force_writes: int = 5  # writes to one point ...
    brute_force_window_s: float = 10.0  # ... within this window
    flood_rps: int = 50  # requests per second
    malformed_frames: int = 5


@dataclass
class SessionTracker:
    """Keeps per-connection state used to raise behavioural tags once."""

    thresholds: Thresholds = field(default_factory=Thresholds)
    read_points: set = field(default_factory=set)
    read_blocks: dict = field(default_factory=lambda: defaultdict(int))
    unit_ids: set = field(default_factory=set)
    write_times: dict = field(default_factory=lambda: defaultdict(deque))
    req_times: deque = field(default_factory=deque)
    malformed: int = 0
    requests: int = 0
    reads: int = 0
    writes: int = 0
    raised: set = field(default_factory=set)
    techniques_seen: set = field(default_factory=set)

    def _once(self, tid: str) -> list[str]:
        if tid in self.raised:
            return []
        self.raised.add(tid)
        return [tid]

    def on_request(self, unit_id: int, now: float | None = None) -> list[str]:
        now = now if now is not None else time.monotonic()
        self.requests += 1
        self.unit_ids.add(unit_id)
        self.req_times.append(now)
        while self.req_times and now - self.req_times[0] > 1.0:
            self.req_times.popleft()
        tags: list[str] = []
        if len(self.unit_ids) >= self.thresholds.unit_id_sweep:
            tags += self._once("T0846")
        if len(self.req_times) >= self.thresholds.flood_rps:
            tags += self._once("T0814")
        return tags

    def on_malformed(self) -> list[str]:
        self.malformed += 1
        if self.malformed >= self.thresholds.malformed_frames:
            return self._once("T0814")
        return []

    def on_read(self, table: str, start: int, count: int) -> list[str]:
        self.reads += 1
        tags: list[str] = []
        for a in range(start, start + count):
            self.read_points.add((table, a))
        if len(self.read_points) >= self.thresholds.tag_sweep_points:
            tags += self._once("T0861")
        key = (table, start, count)
        self.read_blocks[key] += 1
        if self.read_blocks[key] >= self.thresholds.poll_repeats:
            tags += self._once("T0801")
        # Reading the auto/manual coil is detecting the operating mode.
        if table == "coil" and start <= 2 < start + count:
            tags.append("T0868")
        return tags

    def on_write(self, table: str, start: int, values: list, categories: list[str], now: float | None = None) -> list[str]:
        """Per-request tags for a write. `categories` are register categories touched."""
        now = now if now is not None else time.monotonic()
        self.writes += 1
        tags = ["T1692.001"]
        if "setpoint" in categories:
            tags.append("T0836")
        if "alarm_setting" in categories:
            tags.append("T0838")
        if "mode" in categories:
            tags.append("T0858")
        if table == "coil":
            for a, v in zip(range(start, start + len(values)), values):
                if a == 3 and not v:  # interlock disabled
                    tags.append("T0878")
        for a in range(start, start + len(values)):
            q = self.write_times[(table, a)]
            q.append(now)
            while q and now - q[0] > self.thresholds.brute_force_window_s:
                q.popleft()
            if len(q) >= self.thresholds.brute_force_writes:
                tags += self._once("T0806")
        return tags
