"""Tiny blocking Modbus/TCP client used by the tests and the lab demo script.

Only point it at your own honeypot in an isolated lab.
"""

from __future__ import annotations

import socket
import struct


class ModbusError(Exception):
    def __init__(self, fc: int, code: int) -> None:
        super().__init__(f"function {fc} exception {code}")
        self.fc = fc
        self.code = code


class Client:
    def __init__(self, host: str = "127.0.0.1", port: int = 5020, unit: int = 1, timeout: float = 3.0) -> None:
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.unit = unit
        self.tid = 0

    def close(self) -> None:
        self.sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _recv(self, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("closed")
            buf += chunk
        return buf

    def request(self, pdu: bytes, unit: int | None = None) -> bytes:
        self.tid = (self.tid + 1) & 0xFFFF
        u = self.unit if unit is None else unit
        self.sock.sendall(struct.pack(">HHHB", self.tid, 0, len(pdu) + 1, u) + pdu)
        tid, _, length, _ = struct.unpack(">HHHB", self._recv(7))
        resp = self._recv(length - 1)
        if resp[0] & 0x80:
            raise ModbusError(resp[0] & 0x7F, resp[1])
        return resp

    def read_registers(self, fc: int, start: int, count: int) -> list[int]:
        r = self.request(struct.pack(">BHH", fc, start, count))
        return list(struct.unpack(f">{r[1] // 2}H", r[2 : 2 + r[1]]))

    def read_holding(self, start: int, count: int) -> list[int]:
        return self.read_registers(3, start, count)

    def read_input(self, start: int, count: int) -> list[int]:
        return self.read_registers(4, start, count)

    def read_bits(self, fc: int, start: int, count: int) -> list[bool]:
        r = self.request(struct.pack(">BHH", fc, start, count))
        data = r[2 : 2 + r[1]]
        return [bool(data[i // 8] >> (i % 8) & 1) for i in range(count)]

    def write_coil(self, addr: int, value: bool) -> None:
        self.request(struct.pack(">BHH", 5, addr, 0xFF00 if value else 0))

    def write_register(self, addr: int, value: int) -> None:
        self.request(struct.pack(">BHH", 6, addr, value))

    def write_registers(self, start: int, values: list[int]) -> None:
        self.request(struct.pack(f">BHHB{len(values)}H", 16, start, len(values), len(values) * 2, *values))

    def device_id(self) -> dict[int, str]:
        r = self.request(bytes([43, 0x0E, 0x01, 0x00]))
        n, i, out = r[6], 7, {}
        for _ in range(n):
            oid, ln = r[i], r[i + 1]
            out[oid] = r[i + 2 : i + 2 + ln].decode("ascii", "replace")
            i += 2 + ln
        return out
