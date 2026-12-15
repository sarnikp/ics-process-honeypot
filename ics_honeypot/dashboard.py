"""Optional read-only status dashboard (stdlib only).

Binds to 127.0.0.1 by default. It is meant for the honeypot operator, never
for the attacker-facing network. It has no write endpoints.
"""

from __future__ import annotations

import asyncio
import json

from .eventlog import EventLogger
from .process import Plant

PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>ics-process-honeypot</title><meta name="viewport" content="width=device-width,initial-scale=1">
<style>
body{font:14px system-ui,sans-serif;margin:24px;background:#f6f7f9;color:#1d2330}
h1{font-size:18px;margin:0 0 16px}.grid{display:grid;grid-template-columns:220px 1fr;gap:24px}
.card{background:#fff;border:1px solid #dde1e7;border-radius:8px;padding:16px}
.tank{position:relative;height:260px;border:2px solid #5b6677;border-radius:4px;background:#fff;overflow:hidden}
.water{position:absolute;bottom:0;left:0;right:0;background:#4f8fd8;transition:height .5s}
.line{position:absolute;left:0;right:0;border-top:1px dashed #c0392b;font-size:10px;color:#c0392b}
table{border-collapse:collapse;width:100%;font-size:12px}td,th{padding:4px 6px;border-bottom:1px solid #eee;text-align:left;vertical-align:top}
.alert{color:#b00020;font-weight:600}.kv td:first-child{color:#5b6677}
code{font-size:11px}
</style></head><body>
<h1>ics-process-honeypot &middot; booster station (simulated)</h1>
<div class="grid"><div class="card"><div class="tank" id="tank"><div class="water" id="water"></div></div>
<table class="kv" id="kv"></table></div>
<div class="card"><b>Recent events</b><table id="ev"><thead><tr><th>time</th><th>source</th><th>action</th><th>ATT&amp;CK</th></tr></thead><tbody></tbody></table></div></div>
<script>
const H=5000;
function esc(s){return String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
async function tick(){
 const s=await (await fetch('api/state')).json();
 document.getElementById('water').style.height=(100*s.level_mm/H)+'%';
 const t=document.getElementById('tank');t.querySelectorAll('.line').forEach(e=>e.remove());
 for(const [k,v] of [['HH',s.setpoints.hh_trip_mm],['H',s.setpoints.high_alarm_mm],['stop',s.setpoints.stop_level_mm],['start',s.setpoints.start_level_mm]]){
  const d=document.createElement('div');d.className='line';d.style.bottom=(100*v/H)+'%';d.textContent=k;t.appendChild(d);}
 const rows=[['level',s.level_mm+' mm'],['inflow',s.inflow_lps+' L/s'],['outflow',s.outflow_lps+' L/s'],
  ['mode',s.auto_mode?'AUTO':'MANUAL'],['interlock',s.interlock_enabled?'enabled':'BYPASSED'],
  ['P1',s.pumps[0].speed_pct+'% '+s.pumps[0].motor_temp_c+'C'+(s.pumps[0].fault?' FAULT':'')],
  ['P2',s.pumps[1].speed_pct+'% '+s.pumps[1].motor_temp_c+'C'+(s.pumps[1].fault?' FAULT':'')],
  ['Cl2',s.chlorine_mgl+' mg/L'],['unsafe',s.unsafe.join(', ')||'none']];
 document.getElementById('kv').innerHTML=rows.map(r=>`<tr><td>${esc(r[0])}</td><td class="${r[0]==='unsafe'&&s.unsafe.length?'alert':''}">${esc(r[1])}</td></tr>`).join('');
 const ev=await (await fetch('api/events?n=40')).json();
 document.querySelector('#ev tbody').innerHTML=ev.reverse().map(e=>`<tr class="${e.event.kind==='alert'?'alert':''}"><td>${esc(e['@timestamp'].slice(11,23))}</td><td>${esc(e.source?e.source.ip:'')}</td><td>${esc(e.event.action)}</td><td><code>${esc(e.threat?e.threat.technique.id.join(' '):'')}</code></td></tr>`).join('');
}
tick();setInterval(tick,2000);
</script></body></html>"""


async def serve_dashboard(plant: Plant, log: EventLogger, bind: str, port: int) -> None:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            line = await asyncio.wait_for(reader.readline(), timeout=5)
            while await asyncio.wait_for(reader.readline(), timeout=5) not in (b"\r\n", b"\n", b""):
                pass
            parts = line.decode("latin-1").split()
            method, path = (parts[0], parts[1]) if len(parts) >= 2 else ("", "")
            route, _, query = path.partition("?")
            status, ctype, body = "200 OK", "application/json", b""
            if method != "GET":
                status, body = "405 Method Not Allowed", b"{}"
            elif route == "/":
                ctype, body = "text/html; charset=utf-8", PAGE.encode()
            elif route == "/api/state":
                body = json.dumps(plant.snapshot()).encode()
            elif route == "/api/events":
                n = 100
                for kv in query.split("&"):
                    if kv.startswith("n=") and kv[2:].isdigit():
                        n = min(500, int(kv[2:]))
                body = json.dumps(list(log.recent)[-n:], default=str).encode()
            else:
                status, body = "404 Not Found", b"{}"
            writer.write(
                f"HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\n"
                "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
                "Content-Security-Policy: default-src 'self'; script-src 'unsafe-inline' 'self'; style-src 'unsafe-inline'\r\n"
                "Connection: close\r\n\r\n".encode()
                + body
            )
            await writer.drain()
        except (TimeoutError, ConnectionError, OSError):
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(handle, bind, port)
    async with server:
        await server.serve_forever()
