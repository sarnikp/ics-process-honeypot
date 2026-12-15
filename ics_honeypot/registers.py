"""Modbus data model bound to the live process.

Reads are computed from the plant state on every request, so values move
over time. Writes go straight into PLC coils and setpoints and change how the
process behaves.

The map is documented in docs/REGISTER_MAP.md. Addresses are zero-based PDU
addresses.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from .process import Plant


class IllegalAddress(Exception):
    """Raised for out-of-map addresses (Modbus exception 0x02)."""


def _u16(v: float) -> int:
    return max(0, min(0xFFFF, int(round(v))))


@dataclass(frozen=True)
class Point:
    name: str
    description: str
    category: str  # "setpoint", "alarm_setting", "command", "mode", "safety", "measurement", "status"


# ---------------------------------------------------------------- coils (0x)
COILS: dict[int, Point] = {
    0: Point("pump1_manual_cmd", "Pump 1 run command (manual mode only)", "command"),
    1: Point("pump2_manual_cmd", "Pump 2 run command (manual mode only)", "command"),
    2: Point("auto_mode", "1 = automatic level control, 0 = manual", "mode"),
    3: Point("interlock_enable", "High-high level pump trip interlock", "safety"),
    4: Point("alarm_reset", "Momentary alarm / latch reset", "command"),
    5: Point("dosing_enable", "Chlorine dosing pump enable", "command"),
}

# ---------------------------------------------------------- discrete inputs (1x)
DISCRETE_INPUTS: dict[int, Point] = {
    0: Point("pump1_running", "Pump 1 running feedback", "status"),
    1: Point("pump2_running", "Pump 2 running feedback", "status"),
    2: Point("level_high_alarm", "Tank level high alarm", "status"),
    3: Point("level_low_alarm", "Tank level low alarm", "status"),
    4: Point("hh_trip_active", "High-high trip latched", "status"),
    5: Point("tank_overflow", "Overflow weir float switch", "status"),
    6: Point("pump1_fault", "Pump 1 motor over-temperature fault", "status"),
    7: Point("pump2_fault", "Pump 2 motor over-temperature fault", "status"),
}

# ---------------------------------------------------------- input registers (3x)
INPUT_REGISTERS: dict[int, Point] = {
    0: Point("tank_level_mm", "Tank level, mm", "measurement"),
    1: Point("inflow_lps_x10", "Total inflow, L/s x10", "measurement"),
    2: Point("outflow_lps_x10", "Outflow, L/s x10", "measurement"),
    3: Point("outlet_pressure_kpa_x10", "Outlet pressure, kPa x10", "measurement"),
    4: Point("discharge_pressure_kpa_x10", "Pump discharge pressure, kPa x10", "measurement"),
    5: Point("pump1_speed_pct_x10", "Pump 1 speed, % x10", "measurement"),
    6: Point("pump2_speed_pct_x10", "Pump 2 speed, % x10", "measurement"),
    7: Point("pump1_motor_temp_c_x10", "Pump 1 motor winding temp, C x10", "measurement"),
    8: Point("pump2_motor_temp_c_x10", "Pump 2 motor winding temp, C x10", "measurement"),
    9: Point("chlorine_mgl_x100", "Free chlorine residual, mg/L x100", "measurement"),
    10: Point("pump1_starts", "Pump 1 start counter", "measurement"),
    11: Point("pump2_starts", "Pump 2 start counter", "measurement"),
    12: Point("plc_heartbeat", "PLC scan counter", "status"),
}

# -------------------------------------------------------- holding registers (4x)
HOLDING_REGISTERS: dict[int, Point] = {
    0: Point("start_level_mm", "Lead pump start level, mm", "setpoint"),
    1: Point("stop_level_mm", "Pump stop level, mm", "setpoint"),
    2: Point("high_alarm_mm", "High level alarm, mm", "alarm_setting"),
    3: Point("low_alarm_mm", "Low level alarm / lag pump start, mm", "alarm_setting"),
    4: Point("hh_trip_mm", "High-high trip level, mm", "alarm_setting"),
    5: Point("outlet_valve_pct_x10", "Outlet valve position, % x10", "setpoint"),
    6: Point("chlorine_target_x10", "Chlorine residual target, mg/L x100 / 10", "setpoint"),
    7: Point("lead_pump", "Lead pump selection (1 or 2)", "setpoint"),
}

_SP_FIELDS = {
    0: "start_level_mm",
    1: "stop_level_mm",
    2: "high_alarm_mm",
    3: "low_alarm_mm",
    4: "hh_trip_mm",
    5: "outlet_valve_pct_x10",
    6: "dosing_rate_x10",
    7: "lead_pump",
}


class DataModel:
    """Adapts the Plant to Modbus tables. Holding register 0..N-1 etc."""

    def __init__(self, plant: Plant, extra_holding: int = 0) -> None:
        self.plant = plant
        # Some real PLCs expose larger, mostly-zero blocks. A small scratch area
        # above the mapped holding registers lets scanners "find" memory.
        self.extra_holding = [0] * extra_holding

    # ---- reads
    def _coil(self, addr: int) -> bool:
        p = self.plant
        table: dict[int, Callable[[], bool]] = {
            0: lambda: p.pump_manual_cmd[0],
            1: lambda: p.pump_manual_cmd[1],
            2: lambda: p.auto_mode,
            3: lambda: p.interlock_enabled,
            4: lambda: False,
            5: lambda: p.dosing_enabled,
        }
        if addr not in table:
            raise IllegalAddress(addr)
        return table[addr]()

    def _discrete(self, addr: int) -> bool:
        p = self.plant
        table: dict[int, Callable[[], bool]] = {
            0: lambda: p.pumps[0].running,
            1: lambda: p.pumps[1].running,
            2: lambda: p.high_alarm,
            3: lambda: p.low_alarm,
            4: lambda: p.hh_trip_latched,
            5: lambda: p.overflow,
            6: lambda: p.pumps[0].fault,
            7: lambda: p.pumps[1].fault,
        }
        if addr not in table:
            raise IllegalAddress(addr)
        return table[addr]()

    def _input(self, addr: int) -> int:
        p = self.plant
        n = p.noise
        table: dict[int, Callable[[], float]] = {
            0: lambda: p.level_mm + n(2.0),
            1: lambda: p.inflow_m3s * 10000 + (n(0.5) if p.inflow_m3s > 0 else 0),
            2: lambda: p.outflow_m3s * 10000 + (n(0.5) if p.outflow_m3s > 0 else 0),
            3: lambda: p.outlet_pressure_kpa() * 10 + n(1.0),
            4: lambda: p.discharge_pressure_kpa() * 10 + (n(2.0) if p.discharge_pressure_kpa() else 0),
            5: lambda: p.pumps[0].speed * 1000,
            6: lambda: p.pumps[1].speed * 1000,
            7: lambda: p.pumps[0].motor_temp_c * 10 + n(1.0),
            8: lambda: p.pumps[1].motor_temp_c * 10 + n(1.0),
            9: lambda: p.chlorine_mgl * 100 + n(0.5),
            10: lambda: p.pumps[0].starts,
            11: lambda: p.pumps[1].starts,
            12: lambda: p.heartbeat,
        }
        if addr not in table:
            raise IllegalAddress(addr)
        return _u16(table[addr]())

    def _holding(self, addr: int) -> int:
        if addr in _SP_FIELDS:
            return _u16(getattr(self.plant.sp, _SP_FIELDS[addr]))
        off = addr - len(_SP_FIELDS)
        if 0 <= off < len(self.extra_holding):
            return self.extra_holding[off]
        raise IllegalAddress(addr)

    def read_coils(self, start: int, count: int) -> list[bool]:
        return [self._coil(a) for a in range(start, start + count)]

    def read_discrete_inputs(self, start: int, count: int) -> list[bool]:
        return [self._discrete(a) for a in range(start, start + count)]

    def read_input_registers(self, start: int, count: int) -> list[int]:
        return [self._input(a) for a in range(start, start + count)]

    def read_holding_registers(self, start: int, count: int) -> list[int]:
        return [self._holding(a) for a in range(start, start + count)]

    # ---- writes
    def check_coils(self, start: int, count: int) -> None:
        for a in range(start, start + count):
            if a not in COILS:
                raise IllegalAddress(a)

    def check_holding(self, start: int, count: int) -> None:
        for a in range(start, start + count):
            if a not in _SP_FIELDS and not (0 <= a - len(_SP_FIELDS) < len(self.extra_holding)):
                raise IllegalAddress(a)

    def write_coils(self, start: int, values: list[bool]) -> None:
        self.check_coils(start, len(values))
        p = self.plant
        for a, v in zip(range(start, start + len(values)), values):
            if a in (0, 1):
                p.pump_manual_cmd[a] = v
            elif a == 2:
                p.auto_mode = v
            elif a == 3:
                p.interlock_enabled = v
            elif a == 4 and v:
                p.reset_alarms()
            elif a == 5:
                p.dosing_enabled = v

    def write_holding(self, start: int, values: list[int]) -> None:
        self.check_holding(start, len(values))
        for a, v in zip(range(start, start + len(values)), values):
            if a in _SP_FIELDS:
                setattr(self.plant.sp, _SP_FIELDS[a], int(v))
            else:
                self.extra_holding[a - len(_SP_FIELDS)] = int(v) & 0xFFFF


def point_for(table: str, addr: int) -> Point | None:
    return {
        "coil": COILS,
        "discrete_input": DISCRETE_INPUTS,
        "input_register": INPUT_REGISTERS,
        "holding_register": HOLDING_REGISTERS,
    }[table].get(addr)
