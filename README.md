# ics-process-honeypot

A **process-aware** ICS honeypot. Behind a Modbus/TCP interface sits a small physics simulation of a fictional water
booster station: a storage tank, two well pumps, an outlet control valve and chlorine dosing, run by a PLC program with
alarms and a high-high level safety interlock.

Most ICS honeypots return static or randomised register values. Attackers (and their tooling) notice. Here the values
**evolve over time and respond to writes**. If someone switches the controller to manual, bypasses the interlock,
closes the outlet and starts both pumps, the tank really does fill up and overflow minutes later, and the honeypot logs
the whole chain, from discovery through to the physical consequence, as structured JSON tagged with
**MITRE ATT&CK for ICS** techniques.

> **Lab and research use only.** This is a deception sensor for networks you own or are authorised to monitor.
> Read [docs/SAFE_DEPLOYMENT.md](docs/SAFE_DEPLOYMENT.md) before exposing it anywhere.

## Features

- **Live process model** ([`process.py`](ics_honeypot/process.py)): mass balance for the tank, pump curves with
  affinity laws and spin-up lag, Torricelli outflow through the valve, motor heating (including inrush heating, so
  rapid start/stop cycling trips the motor), diurnal consumer demand, chlorine residual and sensor noise.
- **PLC logic**: lead/lag pump control between start and stop levels, high/low alarms, latched high-high trip
  interlock, motor over-temperature faults, alarm reset.
- **Modbus/TCP server written from scratch** (no third-party stack), so every frame is logged exactly as received,
  including malformed frames and unsupported function codes. Supports FC 1, 2, 3, 4, 5, 6, 15, 16, 23, 8 (diagnostics),
  17 (report server id) and 43/14 (read device identification) with correct exception responses.
- **ECS-shaped JSON logs**: one line per event, with `source.*`, `network.*`, `modbus.*` and `threat.*` fields, ready for
  Elastic, OpenSearch, Splunk or `jq`. Writes include a snapshot of the process right after the change.
- **ATT&CK for ICS tagging**: per-request tags (e.g. T1692.001, T0836, T0858, T0878) and behavioural tags raised once per
  session (T0861 point sweeps, T0801 polling, T0846 unit-id sweeps, T0806 brute-force I/O, T0814 floods).
- **Consequence detection**: when the plant enters an unsafe state (overflow, interlock bypassed above HH, motor
  over-temperature), the honeypot raises an Impact alert (T0831, T0880, T0879) attributed to the session that last
  wrote to the controller.
- **Optional dashboard** (read-only, localhost) showing the tank, pumps and recent events.
- **Hardened Docker deployment**: non-root, read-only root filesystem, all capabilities dropped, resource limits,
  zero runtime dependencies.

## Quick start

```bash
# Local (Python 3.11+, no dependencies)
python -m ics_honeypot -c config/honeypot.toml      # Modbus on :5020, logs to stdout + file
HONEYPOT_LOG=./events.jsonl HONEYPOT_DASHBOARD=true python -m ics_honeypot
# dashboard: http://127.0.0.1:8080

# Fully isolated lab with a scripted adversary (no published ports, internal network only)
docker compose -f docker-compose.lab.yml up --build
docker compose -f docker-compose.lab.yml logs -f demo-client

# Sensor deployment (read docs/SAFE_DEPLOYMENT.md first)
docker compose up -d --build
```

Watch the process react to the scripted attack in [`tools/lab_demo.py`](tools/lab_demo.py):

```
[  baseline] level= 2803 mm  in=  0.0 L/s  out= 21.9 L/s  P1=  0.0%  P2=  0.0%  HH=0 overflow=0
== Impair: manual mode, bypass interlock, raise HH, close outlet, start both pumps
[  tampered] level= 3226 mm  in= 55.7 L/s  out=  0.0 L/s  P1=100.0%  P2=100.0%  HH=0 overflow=0
...
[  tampered] level= 5000 mm  in= 53.4 L/s  out=  0.0 L/s  P1=100.0%  P2=100.0%  HH=0 overflow=1
== Impact: tank overflowing (T0831 / T0880 / T0879 raised by the honeypot)
```

Summarise a log per source:

```
$ python tools/summarize.py events.jsonl
source                                    sess   reqs writes  techniques / consequences
192.0.2.45                                   1    101      6  T0801 T0831 T0836 T0838 T0858 T0861 T0878 T0879 T0880 T0888 T1692.001  tank_overflow
```

## Example event

```json
{
  "@timestamp": "2026-12-15T14:44:48.411Z",
  "event": {"kind": "alert", "category": ["network", "intrusion_detection"], "type": ["change"],
            "action": "modbus_write_single_coil", "outcome": "success"},
  "source": {"ip": "192.0.2.45", "port": 33654},
  "network": {"transport": "tcp", "protocol": "modbus"},
  "modbus": {"unit_id": 1, "function_code": 5, "table": "coil", "address": 3,
             "write_values": [0], "points": ["interlock_enable"]},
  "threat": {"framework": "MITRE ATT&CK for ICS",
             "technique": {"id": ["T0878", "T1692.001"], "name": ["Alarm Suppression", "Unauthorized Message: Command Message"]},
             "tactic": {"name": ["Evasion", "Impair Process Control", "Inhibit Response Function"]}},
  "ics_honeypot": {"session_id": "beb7622fcc064e43", "process_after_write": {"level_mm": 2811.3, "...": "..."}}
}
```

Full samples: [docs/sample-events.jsonl](docs/sample-events.jsonl). Field reference: [docs/LOG_SCHEMA.md](docs/LOG_SCHEMA.md).

## Documentation

| Doc | What it covers |
| --- | --- |
| [docs/SAFE_DEPLOYMENT.md](docs/SAFE_DEPLOYMENT.md) | Isolation, egress blocking, legal and operational guardrails |
| [docs/REGISTER_MAP.md](docs/REGISTER_MAP.md) | Coils, inputs and registers, and how each one affects the process |
| [docs/LOG_SCHEMA.md](docs/LOG_SCHEMA.md) | Event types and fields |
| [docs/ATTACK_MAPPING.md](docs/ATTACK_MAPPING.md) | How behaviours map to ATT&CK for ICS techniques, and the limits of that mapping |
| [config/honeypot.toml](config/honeypot.toml) | Every configuration option |

## Project layout

```
ics_honeypot/
  process.py     physics + PLC logic
  registers.py   Modbus data model bound to the live process
  modbus.py      Modbus/TCP server, request handling, session tracking
  attack.py      ATT&CK for ICS catalogue and behavioural tagging
  eventlog.py    ECS-shaped JSON logger
  app.py         config, process loop, consequence alerts, CLI
  dashboard.py   optional read-only status page
  client.py      tiny Modbus client for tests and the lab demo
tools/           lab_demo.py (scripted adversary), summarize.py (log summary)
tests/           physics and end-to-end protocol tests
```

## Development

```bash
pip install -e '.[dev]'
ruff check . && ruff format --check .
pytest -q
```

## Limitations

- Modbus/TCP only for now. S7comm and DNP3 front-ends on the same process model are planned.
- The device identity is fictional by default. Mimicking a real vendor makes the honeypot more convincing but you take
  on the responsibility of not misrepresenting that vendor; see the deployment guide.
- A determined adversary can still fingerprint it (timing, TCP stack, unsupported function codes). It aims to be
  convincing to opportunistic scanners and to hold the interest of hands-on attackers long enough to learn from them.

## License

MIT. See [LICENSE](LICENSE).
