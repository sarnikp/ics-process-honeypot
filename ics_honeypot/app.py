"""Wires the process, the Modbus server, logging and the optional dashboard."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import signal
import time
import tomllib
from dataclasses import fields
from pathlib import Path

from . import __version__
from .attack import Thresholds
from .dashboard import serve_dashboard
from .eventlog import EventLogger
from .modbus import DeviceIdentity, ModbusServer, ServerOptions
from .process import Plant, ProcessConfig
from .registers import DataModel

ATTRIBUTION_WINDOW_S = 900.0


def _apply(dc, values: dict):
    names = {f.name for f in fields(dc)}
    unknown = set(values) - names
    if unknown:
        raise ValueError(f"unknown keys for {type(dc).__name__}: {sorted(unknown)}")
    for k, v in values.items():
        setattr(dc, k, tuple(v) if isinstance(v, list) else v)
    return dc


def load_config(path: str | None) -> dict:
    cfg: dict = {}
    if path:
        with open(path, "rb") as fh:
            cfg = tomllib.load(fh)
    # Environment overrides, handy in containers.
    env = {
        ("server", "bind"): os.getenv("HONEYPOT_BIND"),
        ("server", "port"): os.getenv("HONEYPOT_PORT"),
        ("logging", "path"): os.getenv("HONEYPOT_LOG"),
        ("dashboard", "enabled"): os.getenv("HONEYPOT_DASHBOARD"),
        ("dashboard", "bind"): os.getenv("HONEYPOT_DASHBOARD_BIND"),
    }
    for (sec, key), val in env.items():
        if val is None:
            continue
        if key == "port":
            val = int(val)
        elif key == "enabled":
            val = val.lower() in ("1", "true", "yes")
        cfg.setdefault(sec, {})[key] = val
    return cfg


class Honeypot:
    def __init__(self, cfg: dict) -> None:
        srv = cfg.get("server", {})
        self.bind = srv.get("bind", "0.0.0.0")
        self.port = int(srv.get("port", 5020))
        self.tick_s = float(cfg.get("process", {}).pop("tick_s", 0.1)) if "process" in cfg else 0.1
        self.state_interval_s = float(cfg.get("logging", {}).get("state_interval_s", 60))

        pcfg = _apply(ProcessConfig(), cfg.get("process", {}))
        self.plant = Plant(cfg=pcfg)
        self.model = DataModel(self.plant, extra_holding=int(srv.get("extra_holding_registers", 32)))

        log_cfg = cfg.get("logging", {})
        self.log = EventLogger(
            path=log_cfg.get("path"),
            stdout=bool(log_cfg.get("stdout", True)),
            observer_name=log_cfg.get("observer_name"),
            site=log_cfg.get("site", "lab"),
        )
        identity = _apply(DeviceIdentity(), cfg.get("identity", {}))
        thresholds = _apply(Thresholds(), cfg.get("detection", {}))
        opts = ServerOptions(
            unit_ids=tuple(srv.get("unit_ids", (1, 255))),
            idle_timeout_s=float(srv.get("idle_timeout_s", 300)),
            max_sessions=int(srv.get("max_sessions", 64)),
            thresholds=thresholds,
        )
        self.server = ModbusServer(self.model, self.log, identity, opts, self.port)
        self.dash = cfg.get("dashboard", {})
        self._active_unsafe: set[str] = set()

    # -------------------------------------------------------------- process loop
    async def run_process(self) -> None:
        last = time.monotonic()
        last_state = 0.0
        while True:
            await asyncio.sleep(self.tick_s)
            now = time.monotonic()
            dt = min(now - last, 1.0)
            last = now
            self.plant.step(dt)
            self.check_consequences()
            if self.state_interval_s > 0 and now - last_state >= self.state_interval_s:
                last_state = now
                self.log.emit(
                    "process_state", kind="state", category=["process"], type_=["info"], extra={"process": self.plant.snapshot()}
                )

    def check_consequences(self) -> None:
        """Emit an alert when the plant enters a new unsafe condition."""
        current = set(self.plant.unsafe_conditions())
        new = current - self._active_unsafe
        cleared = self._active_unsafe - current
        self._active_unsafe = current
        for cond in sorted(new):
            lw = self.server.last_writer
            attributed = lw is not None and time.monotonic() - lw.when <= ATTRIBUTION_WINDOW_S
            techniques: list[str] = []
            if attributed:
                techniques.append("T0831")
                if cond in ("tank_overflow", "hh_level_interlock_bypassed") and not self.plant.interlock_enabled:
                    techniques.append("T0880")
                if cond == "tank_overflow" or cond.endswith("motor_overtemp"):
                    techniques.append("T0879")
            extra = {"condition": cond, "process": self.plant.snapshot()}
            if attributed:
                extra["attributed_session_id"] = lw.session_id
                extra["attributed_seconds_since_write"] = round(time.monotonic() - lw.when, 1)
            self.log.emit(
                "process_unsafe_state",
                kind="alert" if attributed else "event",
                category=["process", "intrusion_detection"],
                type_=["indicator"],
                source=lw.source if attributed else None,
                techniques=techniques,
                extra=extra,
                message=f"Process entered unsafe condition: {cond}",
            )
        for cond in sorted(cleared):
            self.log.emit(
                "process_unsafe_state_cleared",
                category=["process"],
                type_=["end"],
                extra={"condition": cond, "process": self.plant.snapshot()},
            )

    # -------------------------------------------------------------- main
    async def serve(self) -> None:
        server = await asyncio.start_server(self.server.handle, self.bind, self.port)
        tasks = [asyncio.create_task(self.run_process())]
        if self.dash.get("enabled", False):
            tasks.append(
                asyncio.create_task(
                    serve_dashboard(self.plant, self.log, self.dash.get("bind", "127.0.0.1"), int(self.dash.get("port", 8080)))
                )
            )
        self.log.emit(
            "honeypot_started",
            category=["host"],
            type_=["start"],
            extra={
                "version": __version__,
                "bind": self.bind,
                "port": self.port,
                "dashboard": bool(self.dash.get("enabled", False)),
            },
        )
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stop.set)
            except NotImplementedError:
                pass
        async with server:
            await stop.wait()
        for t in tasks:
            t.cancel()
        self.log.emit("honeypot_stopped", category=["host"], type_=["end"])
        self.log.close()


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="ics-honeypot", description="Process-aware ICS (Modbus/TCP) honeypot")
    ap.add_argument("-c", "--config", help="TOML config file")
    ap.add_argument("--print-config", action="store_true", help="print effective config and exit")
    ap.add_argument("--version", action="version", version=__version__)
    args = ap.parse_args(argv)
    if args.config is None and Path("config/honeypot.toml").exists():
        args.config = "config/honeypot.toml"
    cfg = load_config(args.config)
    if args.print_config:
        print(json.dumps(cfg, indent=2))
        return
    asyncio.run(Honeypot(cfg).serve())
