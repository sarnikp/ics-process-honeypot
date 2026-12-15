"""Minimal Modbus/TCP server written for observation, not for production.

It is implemented from scratch (no third-party stack) so that every frame,
including malformed ones and unsupported function codes, can be logged
exactly as received.
"""

from __future__ import annotations

import asyncio
import itertools
import struct
import time
import uuid
from dataclasses import dataclass, field

from .attack import SessionTracker, Thresholds
from .eventlog import EventLogger
from .registers import COILS, HOLDING_REGISTERS, DataModel, IllegalAddress

FUNCTION_NAMES = {
    1: "read_coils",
    2: "read_discrete_inputs",
    3: "read_holding_registers",
    4: "read_input_registers",
    5: "write_single_coil",
    6: "write_single_register",
    7: "read_exception_status",
    8: "diagnostics",
    11: "get_comm_event_counter",
    15: "write_multiple_coils",
    16: "write_multiple_registers",
    17: "report_server_id",
    20: "read_file_record",
    21: "write_file_record",
    22: "mask_write_register",
    23: "read_write_multiple_registers",
    24: "read_fifo_queue",
    43: "encapsulated_interface_transport",
    90: "vendor_specific_0x5a",
}

ILLEGAL_FUNCTION = 0x01
ILLEGAL_ADDRESS = 0x02
ILLEGAL_VALUE = 0x03
GATEWAY_TARGET_FAILED = 0x0B


class ModbusException(Exception):
    def __init__(self, code: int, reason: str = "") -> None:
        super().__init__(reason)
        self.code = code
        self.reason = reason


@dataclass
class DeviceIdentity:
    vendor: str = "Northbridge Automation"
    product_code: str = "NB-200"
    revision: str = "V3.2.7"
    vendor_url: str = "http://www.example.com"
    product_name: str = "NB-200 Pump Station Controller"
    model_name: str = "NB-200-ETH"
    user_app_name: str = "BOOSTER_STN_04"

    def objects(self) -> dict[int, bytes]:
        vals = [
            self.vendor,
            self.product_code,
            self.revision,
            self.vendor_url,
            self.product_name,
            self.model_name,
            self.user_app_name,
        ]
        return {i: v.encode("ascii", "replace") for i, v in enumerate(vals)}


@dataclass
class ServerOptions:
    unit_ids: tuple[int, ...] = (1, 255)
    idle_timeout_s: float = 300.0
    max_sessions: int = 64
    max_requests_per_session: int = 100_000
    thresholds: Thresholds = field(default_factory=Thresholds)


@dataclass
class LastWriter:
    session_id: str
    source: tuple[str, int]
    when: float
    techniques: set


def _pack_bits(bits: list[bool]) -> bytes:
    out = bytearray((len(bits) + 7) // 8)
    for i, b in enumerate(bits):
        if b:
            out[i // 8] |= 1 << (i % 8)
    return bytes(out)


def _unpack_bits(data: bytes, count: int) -> list[bool]:
    return [bool(data[i // 8] >> (i % 8) & 1) for i in range(count)]


def _categories(table: str, start: int, count: int) -> list[str]:
    src = COILS if table == "coil" else HOLDING_REGISTERS
    return sorted({src[a].category for a in range(start, start + count) if a in src})


class ModbusServer:
    def __init__(self, model: DataModel, log: EventLogger, identity: DeviceIdentity, opts: ServerOptions, port: int) -> None:
        self.model = model
        self.log = log
        self.identity = identity
        self.opts = opts
        self.port = port
        self.sessions: dict[str, SessionTracker] = {}
        self.last_writer: LastWriter | None = None
        self.event_counter = 0
        self._ids = itertools.count(1)

    # ------------------------------------------------------------ connection
    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("unknown", 0)
        src = (str(peer[0]), int(peer[1]))
        sid = uuid.uuid4().hex[:16]
        started = time.monotonic()
        tracker = SessionTracker(thresholds=self.opts.thresholds)

        if len(self.sessions) >= self.opts.max_sessions:
            self.log.emit(
                "connection_rejected",
                source=src,
                destination_port=self.port,
                type_=["connection", "denied"],
                outcome="failure",
                extra={"session_id": sid, "reason": "max_sessions"},
            )
            writer.close()
            return

        self.sessions[sid] = tracker
        self.log.emit(
            "connection_opened", source=src, destination_port=self.port, type_=["connection", "start"], extra={"session_id": sid}
        )
        end_reason = "client_closed"
        try:
            while tracker.requests < self.opts.max_requests_per_session:
                try:
                    header = await asyncio.wait_for(reader.readexactly(7), timeout=self.opts.idle_timeout_s)
                except TimeoutError:
                    end_reason = "idle_timeout"
                    break
                tid, pid, length, unit = struct.unpack(">HHHB", header)
                if pid != 0 or not (2 <= length <= 254):
                    raw = header + await self._drain(reader)
                    tags = tracker.on_malformed()
                    self.log.emit(
                        "modbus_malformed_frame",
                        source=src,
                        destination_port=self.port,
                        outcome="failure",
                        modbus={"transaction_id": tid, "protocol_id": pid, "length": length, "raw_hex": raw[:64].hex()},
                        techniques=tags,
                        extra={"session_id": sid},
                    )
                    end_reason = "malformed_frame"
                    break
                pdu = await reader.readexactly(length - 1)
                resp = self.process(pdu, unit, tid, src, sid, tracker)
                if resp is not None:
                    writer.write(struct.pack(">HHHB", tid, 0, len(resp) + 1, unit) + resp)
                    await writer.drain()
            else:
                end_reason = "request_limit"
        except asyncio.IncompleteReadError:
            pass
        except (ConnectionError, OSError):
            end_reason = "connection_error"
        finally:
            self.sessions.pop(sid, None)
            duration = time.monotonic() - started
            self.log.emit(
                "connection_closed",
                source=src,
                destination_port=self.port,
                type_=["connection", "end"],
                extra={
                    "session_id": sid,
                    "reason": end_reason,
                    "duration_s": round(duration, 3),
                    "requests": tracker.requests,
                    "reads": tracker.reads,
                    "writes": tracker.writes,
                    "malformed": tracker.malformed,
                    "unit_ids": sorted(tracker.unit_ids),
                    "distinct_points_read": len(tracker.read_points),
                    "techniques_observed": sorted(tracker.techniques_seen),
                },
            )
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    @staticmethod
    async def _drain(reader: asyncio.StreamReader) -> bytes:
        try:
            return await asyncio.wait_for(reader.read(256), timeout=0.2)
        except TimeoutError:
            return b""

    # ------------------------------------------------------------ request
    def process(self, pdu: bytes, unit: int, tid: int, src: tuple[str, int], sid: str, tracker: SessionTracker) -> bytes | None:
        fc = pdu[0] if pdu else 0
        info: dict = {
            "transaction_id": tid,
            "unit_id": unit,
            "function_code": fc,
            "function_name": FUNCTION_NAMES.get(fc & 0x7F, "unknown"),
            "request_hex": pdu[:64].hex(),
        }
        tags = tracker.on_request(unit)
        action = f"modbus_{info['function_name']}"
        ev_type = ["access"]
        consequence = None
        try:
            if unit not in self.opts.unit_ids and unit != 0:
                raise ModbusException(GATEWAY_TARGET_FAILED, "unknown unit id")
            resp, extra_tags, details, is_write = self._dispatch(fc, pdu, tracker)
            tags += extra_tags
            info.update(details)
            outcome = "success"
            if is_write:
                ev_type = ["change"]
                consequence = self.model.plant.snapshot()
                if extra_tags:
                    self.last_writer = LastWriter(sid, src, time.monotonic(), set(extra_tags))
        except ModbusException as e:
            resp = bytes([fc | 0x80, e.code])
            info["exception_code"] = e.code
            if e.reason:
                info["exception_reason"] = e.reason
            outcome = "failure"
        except (IndexError, struct.error):
            resp = bytes([(fc | 0x80) & 0xFF, ILLEGAL_VALUE])
            info["exception_code"] = ILLEGAL_VALUE
            info["exception_reason"] = "truncated pdu"
            outcome = "failure"
            tags += tracker.on_malformed()

        self.event_counter += 1
        tracker.techniques_seen.update(tags)
        extra = {"session_id": sid}
        if consequence:
            extra["process_after_write"] = consequence
        self.log.emit(
            action,
            source=src,
            destination_port=self.port,
            type_=ev_type,
            outcome=outcome,
            modbus=info,
            techniques=tags,
            extra=extra,
        )
        # Unit id 0 is broadcast: no response on Modbus/TCP for writes.
        if unit == 0 and fc in (5, 6, 15, 16):
            return None
        return resp

    def _dispatch(self, fc: int, pdu: bytes, tracker: SessionTracker) -> tuple[bytes, list[str], dict, bool]:
        m = self.model
        if fc in (1, 2, 3, 4):
            start, count = struct.unpack(">HH", pdu[1:5])
            limit = 2000 if fc in (1, 2) else 125
            if not 1 <= count <= limit:
                raise ModbusException(ILLEGAL_VALUE, "quantity out of range")
            table = {1: "coil", 2: "discrete_input", 3: "holding_register", 4: "input_register"}[fc]
            try:
                if fc == 1:
                    data = _pack_bits(m.read_coils(start, count))
                elif fc == 2:
                    data = _pack_bits(m.read_discrete_inputs(start, count))
                elif fc == 3:
                    vals = m.read_holding_registers(start, count)
                    data = struct.pack(f">{count}H", *vals)
                else:
                    vals = m.read_input_registers(start, count)
                    data = struct.pack(f">{count}H", *vals)
            except IllegalAddress:
                # Still count the attempt toward point identification.
                tracker.on_read(table, start, count)
                raise ModbusException(ILLEGAL_ADDRESS, "address outside map") from None
            tags = tracker.on_read(table, start, count)
            details = {"table": table, "address": start, "quantity": count}
            if fc in (3, 4):
                details["values"] = vals
            return bytes([fc, len(data)]) + data, tags, details, False

        if fc == 5:
            addr, val = struct.unpack(">HH", pdu[1:5])
            if val not in (0x0000, 0xFF00):
                raise ModbusException(ILLEGAL_VALUE, "coil value must be 0x0000 or 0xFF00")
            return self._write("coil", addr, [val == 0xFF00], tracker, pdu[:5])

        if fc == 6:
            addr, val = struct.unpack(">HH", pdu[1:5])
            return self._write("holding_register", addr, [val], tracker, pdu[:5])

        if fc == 15:
            start, count, nbytes = struct.unpack(">HHB", pdu[1:6])
            if not 1 <= count <= 1968 or nbytes != (count + 7) // 8 or len(pdu) < 6 + nbytes:
                raise ModbusException(ILLEGAL_VALUE, "bad quantity / byte count")
            vals = _unpack_bits(pdu[6 : 6 + nbytes], count)
            resp, tags, details, w = self._write("coil", start, vals, tracker, None)
            return bytes([15]) + struct.pack(">HH", start, count), tags, details, w

        if fc == 16:
            start, count, nbytes = struct.unpack(">HHB", pdu[1:6])
            if not 1 <= count <= 123 or nbytes != count * 2 or len(pdu) < 6 + nbytes:
                raise ModbusException(ILLEGAL_VALUE, "bad quantity / byte count")
            vals = list(struct.unpack(f">{count}H", pdu[6 : 6 + nbytes]))
            resp, tags, details, w = self._write("holding_register", start, vals, tracker, None)
            return bytes([16]) + struct.pack(">HH", start, count), tags, details, w

        if fc == 23:
            rstart, rcount, wstart, wcount, nbytes = struct.unpack(">HHHHB", pdu[1:10])
            if not (1 <= rcount <= 125 and 1 <= wcount <= 121 and nbytes == wcount * 2):
                raise ModbusException(ILLEGAL_VALUE, "bad quantity / byte count")
            vals = list(struct.unpack(f">{wcount}H", pdu[10 : 10 + nbytes]))
            _, wtags, wdetails, _ = self._write("holding_register", wstart, vals, tracker, None)
            try:
                rvals = m.read_holding_registers(rstart, rcount)
            except IllegalAddress:
                raise ModbusException(ILLEGAL_ADDRESS, "address outside map") from None
            rtags = tracker.on_read("holding_register", rstart, rcount)
            data = struct.pack(f">{rcount}H", *rvals)
            details = {
                "table": "holding_register",
                "read_address": rstart,
                "read_quantity": rcount,
                "address": wstart,
                "quantity": wcount,
                "write_values": vals,
                "values": rvals,
            }
            return bytes([23, len(data)]) + data, wtags + rtags, details, True

        if fc == 8:
            sub = struct.unpack(">H", pdu[1:3])[0]
            if sub == 0x0000:  # return query data
                return pdu, [], {"diagnostic_subfunction": sub}, False
            if sub == 0x0001:  # restart communications option
                return pdu, ["T0816"], {"diagnostic_subfunction": sub}, False
            if sub == 0x000A:  # clear counters
                return pdu, [], {"diagnostic_subfunction": sub}, False
            raise ModbusException(ILLEGAL_FUNCTION, f"diagnostic sub-function {sub} unsupported")

        if fc == 17:
            ident = f"{self.identity.product_name} {self.identity.revision}".encode("ascii", "replace")
            body = ident + b"\xff"
            return bytes([17, len(body)]) + body, ["T0888"], {}, False

        if fc == 43:
            mei = pdu[1]
            if mei != 0x0E:
                raise ModbusException(ILLEGAL_FUNCTION, f"MEI type {mei} unsupported")
            read_code, obj_id = pdu[2], pdu[3]
            objs = self.identity.objects()
            if read_code == 4:
                if obj_id not in objs:
                    raise ModbusException(ILLEGAL_ADDRESS, "object id")
                selected = {obj_id: objs[obj_id]}
            else:
                hi = 2 if read_code == 1 else 6  # basic: 0-2, regular/extended: 0-6
                selected = {k: v for k, v in objs.items() if obj_id <= k <= hi}
            body = bytearray([43, 0x0E, read_code, 0x02 if read_code != 1 else 0x01, 0x00, 0x00, len(selected)])
            for k, v in selected.items():
                body += bytes([k, len(v)]) + v
            return bytes(body), ["T0888"], {"mei_type": mei, "read_device_id_code": read_code, "object_id": obj_id}, False

        raise ModbusException(ILLEGAL_FUNCTION, "function not supported")

    def _write(self, table: str, start: int, values: list, tracker: SessionTracker, echo: bytes | None):
        m = self.model
        try:
            if table == "coil":
                m.write_coils(start, values)
            else:
                m.write_holding(start, values)
        except IllegalAddress:
            tracker.on_write(table, start, values, [])
            raise ModbusException(ILLEGAL_ADDRESS, "address outside map") from None
        cats = _categories(table, start, len(values))
        tags = tracker.on_write(table, start, values, cats)
        src = COILS if table == "coil" else HOLDING_REGISTERS
        names = [src[a].name for a in range(start, start + len(values)) if a in src]
        details = {
            "table": table,
            "address": start,
            "quantity": len(values),
            "write_values": [int(v) for v in values],
            "points": names,
        }
        return echo or b"", tags, details, True
