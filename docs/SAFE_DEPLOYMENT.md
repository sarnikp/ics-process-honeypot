# Safe deployment guide

A honeypot invites hostile traffic on purpose. Deployed carelessly it becomes a foothold into your network, a source of
attack traffic against others, or a legal problem. Follow this guide before exposing it to anything other than an
isolated lab.

## 1. Decide why you are deploying it

| Goal | Where it should live |
| --- | --- |
| Learning, demos, detection engineering | Isolated lab only (`docker-compose.lab.yml`), never exposed |
| Internal deception (detect lateral movement inside OT) | A dedicated VLAN inside the OT DMZ or a cell zone, with **no** route to real controllers |
| Internet threat research | A dedicated cloud VM or isolated DMZ host with nothing else on it, in an account with nothing else in it |

Never run it on a host that also runs production services, holds credentials, or has a route to real control systems.

## 2. Legal and organisational checklist

- Get written authorisation from whoever owns the network and the public IP space.
- Check local law on monitoring and data retention. Source IPs are personal data in some jurisdictions (e.g. GDPR).
  Set a retention period for logs and stick to it.
- Inside a company: tell the SOC and the OT operations team. A honeypot that fires alerts nobody expects causes real
  incident-response churn, and an OT team that finds an unknown "PLC" on their network will (rightly) treat it as
  hostile.
- The device identity is fictional by default. If you change it to mimic a real vendor's product, do so only for
  research you are authorised to perform, and never in a way that could mislead anyone about who operates the device.

## 3. Network isolation

**Inbound:** expose only TCP 502 (Modbus). The dashboard must stay on loopback (the default) or a management network.

**Outbound:** the honeypot never needs to initiate connections. Block all egress from the container so that even a
full compromise of the process cannot be used to pivot or attack others.

Docker publishes ports through its own iptables chains, so host firewalls like `ufw` do not see that traffic.
Use the `DOCKER-USER` chain. `docker-compose.yml` names the bridge `br-icshoney` so rules can target it:

```bash
# Allow replies to inbound connections, drop everything the container starts itself.
sudo iptables -I DOCKER-USER -i br-icshoney -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
sudo iptables -I DOCKER-USER 2 -i br-icshoney -j DROP
# Make persistent with iptables-persistent / netfilter-persistent, or the nftables equivalent.
```

Verify it:

```bash
docker compose exec honeypot python -c "import socket; socket.create_connection(('1.1.1.1', 443), 3)"
# expected: TimeoutError / OSError
```

For cloud VMs, also apply an egress-deny security group / firewall rule at the provider. Defence in depth matters: if
one layer is misconfigured, the other still holds.

For internal deception deployments, place the honeypot so that the only flows allowed are *into* it from the zones you
want to watch. It must not be able to reach PLCs, HMIs, historians or engineering workstations.

## 4. Container hardening (already in `docker-compose.yml`)

- Runs as an unprivileged user (uid 10001), listens on 5020 inside the container; the host maps 502 to it.
- `read_only: true` root filesystem; only the log volume and a small `/tmp` tmpfs are writable.
- `cap_drop: [ALL]`, `no-new-privileges`, `pids_limit`, memory and CPU limits.
- No runtime dependencies beyond the Python standard library, which keeps the attack surface small.
- Keep the base image patched: rebuild regularly (`docker compose build --pull`).

Run it on a dedicated host or VM. Containers are not a strong security boundary on their own.

## 5. Logging and monitoring

- Ship `events.jsonl` to your SIEM with a forwarder that reads the log volume (Filebeat, Fluent Bit, Vector). The
  fields are ECS-shaped, so most pipelines need no parsing.
- Alert on `event.kind: alert` and especially on `event.action: process_unsafe_state`.
- Watch for log volume growth: a flood can fill disks. Rotate logs (e.g. logrotate with `copytruncate` on the volume
  path) and set disk alerts.
- Remember that every interaction is attacker-controlled input. Treat strings in the logs (e.g. `raw_hex`) as
  untrusted when rendering them in dashboards.

## 6. Operating it

- Do not reuse the honeypot's IPs, hostnames or naming conventions from your real environment; that leaks information
  about your real plant.
- Do not hand out data from the honeypot that includes third-party IPs without considering privacy.
- If you see interaction that suggests a targeted attack on your organisation (not just internet background noise),
  follow your incident response process. The honeypot told you something about the adversary; it did not contain them.
- Decommission cleanly: stop the container, remove firewall exceptions, archive or delete logs per your retention
  policy.

## 7. What this tool is not

- Not a control system. Never connect it to real equipment or feed its outputs into real processes.
- Not an attack tool. `tools/lab_demo.py` exists to exercise your own honeypot in a lab; never point it at devices
  you do not own.
