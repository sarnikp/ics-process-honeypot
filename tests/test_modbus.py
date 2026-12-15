import asyncio
import json
import socket
import struct
import threading
import time

import pytest

from ics_honeypot.app import Honeypot
from ics_honeypot.client import Client, ModbusError


@pytest.fixture
def honeypot(tmp_path):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    log = tmp_path / "events.jsonl"
    cfg = {
        "server": {"bind": "127.0.0.1", "port": port},
        "logging": {"path": str(log), "stdout": False, "state_interval_s": 0},
        "process": {"tick_s": 0.02, "sensor_noise": False, "seed": 1},
        "detection": {"tag_sweep_points": 10, "poll_repeats": 3, "brute_force_writes": 4},
    }
    hp = Honeypot(cfg)
    loop = asyncio.new_event_loop()
    ready = threading.Event()
    stop = asyncio.Event()

    async def runner():
        server = await asyncio.start_server(hp.server.handle, "127.0.0.1", port)
        task = asyncio.create_task(hp.run_process())
        ready.set()
        async with server:
            await stop.wait()
        task.cancel()

    t = threading.Thread(target=lambda: loop.run_until_complete(runner()), daemon=True)
    t.start()
    ready.wait(5)

    def events():
        time.sleep(0.2)
        return [json.loads(line) for line in log.read_text().splitlines()]

    yield hp, port, events
    loop.call_soon_threadsafe(stop.set)
    t.join(5)


def techniques(evs):
    out = set()
    for e in evs:
        out.update(e.get("threat", {}).get("technique", {}).get("id", []))
    return out


def test_reads_return_live_values(honeypot):
    hp, port, events = honeypot
    with Client(port=port) as c:
        level = c.read_input(0, 1)[0]
        assert 2000 < level < 4000
        hr = c.read_holding(0, 8)
        assert hr[:5] == [2000, 3800, 4200, 1200, 4600]
        hb1 = c.read_input(12, 1)[0]
        time.sleep(0.2)
        assert c.read_input(12, 1)[0] != hb1  # PLC scan counter moves
    evs = events()
    actions = [e["event"]["action"] for e in evs]
    assert "connection_opened" in actions and "connection_closed" in actions
    rd = next(e for e in evs if e["event"]["action"] == "modbus_read_input_registers")
    assert rd["source"]["ip"] == "127.0.0.1"
    assert rd["network"]["protocol"] == "modbus"
    assert rd["ecs"]["version"]


def test_write_changes_process_and_is_tagged(honeypot):
    hp, port, events = honeypot
    with Client(port=port) as c:
        c.write_coil(2, False)  # manual mode
        c.write_coil(3, False)  # bypass interlock
        c.write_register(4, 4900)  # raise HH trip
        c.write_register(5, 0)  # close outlet valve
        c.write_coil(0, True)
        time.sleep(1.0)
        assert c.read_bits(2, 0, 1) == [True]  # pump 1 running
    assert hp.plant.auto_mode is False
    assert hp.plant.interlock_enabled is False
    assert hp.plant.sp.hh_trip_mm == 4900
    evs = events()
    tags = techniques(evs)
    assert {"T1692.001", "T0858", "T0878", "T0838", "T0836"} <= tags
    w = next(e for e in evs if e["event"]["action"] == "modbus_write_single_coil")
    assert w["event"]["kind"] == "alert"
    assert "process_after_write" in w["ics_honeypot"]


def test_unsafe_state_is_attributed_to_writer(honeypot):
    hp, port, events = honeypot
    with Client(port=port) as c:
        c.write_coil(3, False)
        hp.plant.level_m = 4.99
        c.write_coil(2, False)
        c.write_register(5, 0)
        c.write_coil(0, True)
        c.write_coil(1, True)
        deadline = time.time() + 15
        while not hp.plant.overflow and time.time() < deadline:
            time.sleep(0.2)
    evs = events()
    unsafe = [e for e in evs if e["event"]["action"] == "process_unsafe_state"]
    assert unsafe, "expected an unsafe-state alert"
    conds = {e["ics_honeypot"]["condition"]: e for e in unsafe}
    assert {"T0831", "T0880"} <= set(conds["hh_level_interlock_bypassed"]["threat"]["technique"]["id"])
    over = conds["tank_overflow"]
    assert {"T0831", "T0880", "T0879"} <= set(over["threat"]["technique"]["id"])
    assert over["ics_honeypot"]["attributed_session_id"]


def test_discovery_and_sweeps(honeypot):
    _, port, events = honeypot
    with Client(port=port) as c:
        ident = c.device_id()
        assert "NB-200" in ident[1]
        for start in range(0, 20, 5):
            try:
                c.read_holding(start, 5)
            except ModbusError as e:
                assert e.code == 2
        for _ in range(3):
            c.read_input(0, 4)
        for unit in (2, 3, 4):
            with pytest.raises(ModbusError) as ei:
                c.request(struct.pack(">BHH", 3, 0, 1), unit=unit)
            assert ei.value.code == 0x0B
        c.read_bits(1, 0, 6)
    tags = techniques(events())
    assert {"T0888", "T0861", "T0801", "T0846", "T0868"} <= tags


def test_brute_force_io(honeypot):
    _, port, events = honeypot
    with Client(port=port) as c:
        for i in range(5):
            c.write_coil(0, i % 2 == 0)
    assert "T0806" in techniques(events())


def test_illegal_function_and_malformed(honeypot):
    _, port, events = honeypot
    with Client(port=port) as c:
        with pytest.raises(ModbusError) as ei:
            c.request(bytes([90, 0x00, 0x02]))
        assert ei.value.code == 1
        with pytest.raises(ModbusError):
            c.read_holding(0, 200)
    s = socket.create_connection(("127.0.0.1", port))
    s.sendall(b"GET / HTTP/1.0\r\n\r\n")
    time.sleep(0.3)
    s.close()
    evs = events()
    assert any(e["event"]["action"] == "modbus_malformed_frame" for e in evs)
    closed = [e for e in evs if e["event"]["action"] == "connection_closed"]
    assert any(e["ics_honeypot"]["reason"] == "malformed_frame" for e in closed)


def test_session_summary_lists_techniques(honeypot):
    _, port, events = honeypot
    with Client(port=port) as c:
        c.write_register(0, 1500)
    closed = [e for e in events() if e["event"]["action"] == "connection_closed"][-1]
    assert closed["ics_honeypot"]["writes"] == 1
    assert "T0836" in closed["ics_honeypot"]["techniques_observed"]
