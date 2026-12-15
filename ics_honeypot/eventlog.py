"""Structured JSON (ECS-shaped) event logging.

One JSON object per line. Field names follow the Elastic Common Schema where a
field exists (`@timestamp`, `event.*`, `source.*`, `network.*`, `threat.*`).
Protocol details live under `modbus.*` and honeypot-specific context under
`ics_honeypot.*`.
"""

from __future__ import annotations

import json
import socket
import sys
import threading
from collections import deque
from datetime import UTC, datetime
from typing import IO

from .attack import threat_block

ECS_VERSION = "8.11.0"


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class EventLogger:
    def __init__(
        self,
        path: str | None = None,
        stdout: bool = True,
        observer_name: str | None = None,
        site: str = "lab",
        recent: int = 500,
    ) -> None:
        self._fh: IO[str] | None = open(path, "a", encoding="utf-8") if path else None
        self._stdout = stdout
        self._lock = threading.Lock()
        self.recent: deque[dict] = deque(maxlen=recent)
        self.observer = {
            "type": "honeypot",
            "product": "ics-process-honeypot",
            "name": observer_name or socket.gethostname(),
        }
        self.site = site

    def emit(
        self,
        action: str,
        *,
        kind: str = "event",
        category: list[str] | None = None,
        type_: list[str] | None = None,
        outcome: str | None = None,
        source: tuple[str, int] | None = None,
        destination_port: int | None = None,
        modbus: dict | None = None,
        techniques: list[str] | None = None,
        extra: dict | None = None,
        message: str | None = None,
    ) -> dict:
        threat = threat_block(techniques or [])
        if threat and kind == "event" and any(t != "T0868" for t in threat["technique"]["id"]):
            kind = "alert"
        doc: dict = {
            "@timestamp": _now(),
            "ecs": {"version": ECS_VERSION},
            "event": {
                "kind": kind,
                "category": category or ["network", "intrusion_detection"],
                "type": type_ or ["info"],
                "action": action,
                "dataset": "ics_honeypot.events",
                "module": "ics_honeypot",
            },
            "observer": self.observer,
            "labels": {"site": self.site},
        }
        if outcome:
            doc["event"]["outcome"] = outcome
        if source:
            doc["source"] = {"ip": source[0], "port": source[1]}
        if destination_port is not None:
            doc["destination"] = {"port": destination_port}
            doc["network"] = {"transport": "tcp", "protocol": "modbus", "type": "ipv6" if source and ":" in source[0] else "ipv4"}
        if modbus:
            doc["modbus"] = modbus
        if threat:
            doc["threat"] = threat
        if extra:
            doc["ics_honeypot"] = extra
        if message:
            doc["message"] = message
        line = json.dumps(doc, separators=(",", ":"), default=str)
        with self._lock:
            self.recent.append(doc)
            if self._fh:
                self._fh.write(line + "\n")
                self._fh.flush()
            if self._stdout:
                sys.stdout.write(line + "\n")
                sys.stdout.flush()
        return doc

    def close(self) -> None:
        if self._fh:
            self._fh.close()
