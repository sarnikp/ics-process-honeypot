# Log schema

One JSON object per line, UTF-8. Fields follow the [Elastic Common Schema](https://www.elastic.co/guide/en/ecs/current/index.html)
(ECS 8.11) where a matching field exists. Protocol details are under `modbus.*`, honeypot context under
`ics_honeypot.*`.

## Common fields

| Field | Notes |
| --- | --- |
| `@timestamp` | UTC, millisecond precision |
| `event.kind` | `event`, `alert` (any ATT&CK tag other than T0868), or `state` (periodic snapshot) |
| `event.category` | `network`, `intrusion_detection`, `process`, `host` |
| `event.type` | `connection`/`start`/`end`, `access` (reads), `change` (writes), `indicator`, `info` |
| `event.action` | See below |
| `event.outcome` | `success` or `failure` (exception responses, malformed frames) |
| `source.ip`, `source.port` | Remote peer |
| `destination.port`, `network.*` | Listener port, `tcp`, `modbus` |
| `observer.*` | `type: honeypot`, product name, host name |
| `labels.site` | From config |
| `threat.framework` | `MITRE ATT&CK for ICS` |
| `threat.technique.id/name/reference`, `threat.tactic.name` | Arrays |
| `ics_honeypot.session_id` | Ties all events of one TCP connection together |

## Actions

| `event.action` | When | Extra fields |
| --- | --- | --- |
| `honeypot_started` / `honeypot_stopped` | Process lifecycle | version, bind, port |
| `connection_opened` | TCP accept | |
| `connection_rejected` | Over `max_sessions` | reason |
| `connection_closed` | Disconnect, idle timeout, malformed frame | `ics_honeypot.{reason, duration_s, requests, reads, writes, malformed, unit_ids, distinct_points_read, techniques_observed}` |
| `modbus_<function_name>` | Every request | `modbus.{transaction_id, unit_id, function_code, function_name, request_hex, table, address, quantity, values, write_values, points, exception_code, exception_reason}` |
| `modbus_malformed_frame` | Bad MBAP header (e.g. HTTP or TLS sent to 502) | `modbus.{protocol_id, length, raw_hex}` |
| `process_unsafe_state` | Plant enters an unsafe condition | `ics_honeypot.{condition, process, attributed_session_id, attributed_seconds_since_write}`; `source.*` is the attributed writer |
| `process_unsafe_state_cleared` | Condition ends | condition, process |
| `process_state` | Every `state_interval_s` | `ics_honeypot.process` snapshot |

Writes also carry `ics_honeypot.process_after_write`, a snapshot of the plant right after the change, so analysts can
see what the attacker saw.

## Example queries

```bash
# Every write, with the points touched
jq -c 'select(.event.type[0]=="change") | {t:."@timestamp", ip:.source.ip, pts:.modbus.points, v:.modbus.write_values}' events.jsonl

# Sessions that reached the Impact tactic
jq -r 'select(.event.action=="process_unsafe_state" and .threat) | [.source.ip, .ics_honeypot.condition] | @tsv' events.jsonl
```

KQL (Kibana): `event.module:ics_honeypot and threat.tactic.name:"Impact"`
