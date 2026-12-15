# ATT&CK for ICS mapping

The honeypot tags events with [MITRE ATT&CK for ICS](https://attack.mitre.org/matrices/ics/) technique ids. Tags are
heuristics based on what an interaction looks like on the wire and what it does to the simulated process. They are a
starting point for an analyst, not a verdict. A legitimate engineering workstation would trigger many of the same tags;
on a honeypot, nobody legitimate should be connecting at all.

## Per-request tags

| Technique | Tactic | Trigger |
| --- | --- | --- |
| T0888 Remote System Information Discovery | Discovery | FC 43/14 (read device identification) or FC 17 (report server id) |
| T0868 Detect Operating Mode | Collection | Reading the `auto_mode` coil |
| T1692.001 Unauthorized Message: Command Message | Impair Process Control, Evasion | Any write |
| T0836 Modify Parameter | Impair Process Control | Write to a setpoint register |
| T0838 Modify Alarm Settings | Inhibit Response Function | Write to an alarm / trip threshold |
| T0858 Change Operating Mode | Execution, Evasion | Write to the `auto_mode` coil |
| T0878 Alarm Suppression | Inhibit Response Function | Writing 0 to `interlock_enable` |
| T0816 Device Restart/Shutdown | Inhibit Response Function | FC 8 sub-function 1 (restart communications) |

## Behavioural tags (raised once per session)

| Technique | Trigger (defaults, configurable under `[detection]`) |
| --- | --- |
| T0861 Point & Tag Identification | 20+ distinct addresses read, including failed reads |
| T0801 Monitor Process State | Same read block requested 10+ times |
| T0846 Remote System Discovery | 3+ distinct unit ids probed |
| T0806 Brute Force I/O | 5+ writes to one point within 10 s |
| T0814 Denial of Service | 50+ requests per second, or 5+ malformed frames |

## Consequence tags

The process loop compares the plant's unsafe conditions every scan. When a new one appears within 15 minutes of a
write, it emits a `process_unsafe_state` alert attributed to the last writing session:

| Condition | Techniques |
| --- | --- |
| Any unsafe condition after a write | T0831 Manipulation of Control |
| `tank_overflow` or `hh_level_interlock_bypassed` with the interlock disabled | + T0880 Loss of Safety |
| `tank_overflow`, `pumpN_motor_overtemp` | + T0879 Damage to Property |

If no recent write exists, the event is logged as `event.kind: event` without technique tags (a natural process upset,
which should not happen with the default configuration).

## Known gaps

- Attribution is "last writer wins". Two attackers interleaving writes will confuse it.
- T0846 is only inferred from unit-id sweeps. Network-wide scans are better detected by a network sensor in front of
  the honeypot.
- Protocol-level evasion (fragmented frames, slow drip) is logged but not specifically tagged.

## Keeping ids current

MITRE renumbers techniques between releases (v20 revoked T0855 "Unauthorized Command Message" in favour of
T1692.001). `tools/check_attack_ids.py` validates every id in `ics_honeypot/attack.py` against the live
[mitre/cti](https://github.com/mitre/cti) ICS bundle and runs in CI.
