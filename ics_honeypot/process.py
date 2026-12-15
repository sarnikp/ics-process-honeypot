"""Physical process model: a fictional potable-water booster station.

Two well pumps lift water into an elevated storage tank. Consumers draw water
through an outlet control valve. A small PLC program keeps the tank level
between a start and stop setpoint, raises alarms and trips the pumps on a
high-high level if the safety interlock is enabled.

The model is deliberately simple, but it is *physical*: values change over
time, respond to commands with realistic lag, and can be pushed into unsafe
states (overflow, motor over-temperature) by an attacker. That is what makes
the honeypot interesting compared with static register maps.
"""

from __future__ import annotations

import math
import random
import time
from dataclasses import dataclass, field

G = 9.81  # m/s^2
RHO = 1000.0  # kg/m^3


@dataclass
class ProcessConfig:
    tank_area_m2: float = 8.0
    tank_height_m: float = 5.0
    static_lift_m: float = 20.0  # well-to-tank elevation
    pump_max_flow_m3s: float = 0.040  # per pump at zero head
    pump_shutoff_head_m: float = 45.0  # at full speed
    pump_spin_tau_s: float = 2.5
    outlet_k: float = 0.0065  # Cd * A_orifice, m^2
    motor_ambient_c: float = 24.0
    motor_thermal_tau_s: float = 120.0
    motor_start_heat_c: float = 6.0  # inrush heating per start
    motor_trip_c: float = 95.0
    motor_reset_c: float = 70.0
    diurnal_amplitude: float = 0.25
    sensor_noise: bool = True
    seed: int | None = None


@dataclass
class Pump:
    cmd: bool = False  # requested run (after PLC logic)
    speed: float = 0.0  # 0..1
    motor_temp_c: float = 24.0
    fault: bool = False
    starts: int = 0
    flow_m3s: float = 0.0
    _was_cmd: bool = False

    @property
    def running(self) -> bool:
        return self.speed > 0.05


@dataclass
class Setpoints:
    """Values exposed as Modbus holding registers (mm, %x10, etc.)."""

    start_level_mm: int = 2000
    stop_level_mm: int = 3800
    high_alarm_mm: int = 4200
    low_alarm_mm: int = 1200
    hh_trip_mm: int = 4600
    outlet_valve_pct_x10: int = 450
    dosing_rate_x10: int = 80  # target chlorine residual, mg/L x100 / 10 -> 0.8 mg/L
    lead_pump: int = 1


@dataclass
class Plant:
    """Process state plus the PLC logic that controls it."""

    cfg: ProcessConfig = field(default_factory=ProcessConfig)
    level_m: float = 2.8
    chlorine_mgl: float = 0.75
    outflow_m3s: float = 0.0
    sim_time_s: float = 0.0
    heartbeat: int = 0

    # PLC coils
    pump_manual_cmd: list[bool] = field(default_factory=lambda: [False, False])
    auto_mode: bool = True
    interlock_enabled: bool = True
    dosing_enabled: bool = True

    # PLC latches / alarms
    hh_trip_latched: bool = False
    overflow: bool = False
    overflow_volume_m3: float = 0.0

    sp: Setpoints = field(default_factory=Setpoints)

    def __post_init__(self) -> None:
        self.pumps = [Pump(motor_temp_c=self.cfg.motor_ambient_c) for _ in range(2)]
        self._rng = random.Random(self.cfg.seed)
        self._lead_running = False
        self._lag_running = False

    # ------------------------------------------------------------------ helpers
    @property
    def level_mm(self) -> float:
        return self.level_m * 1000.0

    @property
    def inflow_m3s(self) -> float:
        return sum(p.flow_m3s for p in self.pumps)

    @property
    def high_alarm(self) -> bool:
        return self.level_mm >= self.sp.high_alarm_mm

    @property
    def low_alarm(self) -> bool:
        return self.level_mm <= self.sp.low_alarm_mm

    def outlet_pressure_kpa(self) -> float:
        return RHO * G * self.level_m / 1000.0

    def discharge_pressure_kpa(self) -> float:
        head = self.cfg.static_lift_m + self.level_m if any(p.running for p in self.pumps) else 0.0
        return RHO * G * head / 1000.0

    def noise(self, sigma: float) -> float:
        return self._rng.gauss(0.0, sigma) if self.cfg.sensor_noise else 0.0

    def unsafe_conditions(self) -> list[str]:
        """Physical consequences an operator would care about."""
        out = []
        if self.overflow:
            out.append("tank_overflow")
        if self.level_mm >= self.sp.hh_trip_mm and not self.interlock_enabled and any(p.running for p in self.pumps):
            out.append("hh_level_interlock_bypassed")
        for i, p in enumerate(self.pumps, start=1):
            if p.fault:
                out.append(f"pump{i}_motor_overtemp")
        if self.level_mm <= 300:
            out.append("tank_near_empty")
        return out

    # ------------------------------------------------------------------ commands
    def reset_alarms(self) -> None:
        if self.level_mm < self.sp.hh_trip_mm - 200:
            self.hh_trip_latched = False
        for p in self.pumps:
            if p.fault and p.motor_temp_c < self.cfg.motor_reset_c:
                p.fault = False
        if self.level_m < self.cfg.tank_height_m - 0.05:
            self.overflow = False

    # ------------------------------------------------------------------ PLC scan
    def _plc_logic(self) -> None:
        lvl = self.level_mm
        sp = self.sp

        if self.interlock_enabled and lvl >= sp.hh_trip_mm:
            self.hh_trip_latched = True

        lead_idx = 0 if sp.lead_pump != 2 else 1
        lag_idx = 1 - lead_idx

        if self.auto_mode:
            if lvl <= sp.start_level_mm:
                self._lead_running = True
            elif lvl >= sp.stop_level_mm:
                self._lead_running = False
            if lvl <= sp.low_alarm_mm:
                self._lag_running = True
            elif lvl >= sp.start_level_mm:
                self._lag_running = False
            cmds = [False, False]
            cmds[lead_idx] = self._lead_running
            cmds[lag_idx] = self._lag_running
        else:
            cmds = list(self.pump_manual_cmd)

        tripped = self.interlock_enabled and self.hh_trip_latched
        for p, c in zip(self.pumps, cmds):
            p.cmd = bool(c) and not tripped and not p.fault

    # ------------------------------------------------------------------ physics
    def step(self, dt: float, wall_time: float | None = None) -> None:
        cfg = self.cfg
        self._plc_logic()

        head = cfg.static_lift_m + self.level_m
        for p in self.pumps:
            if p.cmd and not p._was_cmd:
                p.starts += 1
                p.motor_temp_c += cfg.motor_start_heat_c
            p._was_cmd = p.cmd
            target = 1.0 if p.cmd else 0.0
            p.speed += (target - p.speed) * min(1.0, dt / cfg.pump_spin_tau_s)
            if p.speed < 1e-3:
                p.speed = 0.0
            shutoff = cfg.pump_shutoff_head_m * p.speed**2
            if p.speed > 0.05 and shutoff > head:
                p.flow_m3s = cfg.pump_max_flow_m3s * p.speed * math.sqrt(1.0 - head / shutoff)
            else:
                p.flow_m3s = 0.0
            # Heating: load-dependent, extra when running near shutoff (deadheading).
            deadhead = 30.0 if (p.speed > 0.5 and p.flow_m3s < 0.002) else 0.0
            t_target = cfg.motor_ambient_c + 45.0 * p.speed**3 + deadhead
            p.motor_temp_c += (t_target - p.motor_temp_c) * min(1.0, dt / cfg.motor_thermal_tau_s)
            if p.motor_temp_c >= cfg.motor_trip_c:
                p.fault = True

        # Consumer demand follows a diurnal curve (peaks morning/evening).
        t = wall_time if wall_time is not None else time.time()
        hour = (t % 86400) / 3600.0
        diurnal = 1.0 + cfg.diurnal_amplitude * (
            0.6 * math.sin((hour - 6.0) / 24.0 * 2 * math.pi) + 0.4 * math.sin((hour - 4.0) / 12.0 * 2 * math.pi)
        )
        valve = max(0.0, min(1000, self.sp.outlet_valve_pct_x10)) / 1000.0
        self.outflow_m3s = max(0.0, valve * cfg.outlet_k * math.sqrt(2 * G * max(self.level_m, 0.0)) * diurnal)

        dv = (self.inflow_m3s - self.outflow_m3s) * dt
        self.level_m += dv / cfg.tank_area_m2
        if self.level_m >= cfg.tank_height_m:
            spill = (self.level_m - cfg.tank_height_m) * cfg.tank_area_m2
            self.overflow_volume_m3 += spill
            self.level_m = cfg.tank_height_m
            self.overflow = True
        self.level_m = max(0.0, self.level_m)

        # Chlorine residual: dosing proportional to inflow, first-order decay.
        target = (self.sp.dosing_rate_x10 / 100.0) if (self.dosing_enabled and self.inflow_m3s > 0) else 0.0
        tau = 300.0 if target > self.chlorine_mgl else 1800.0
        self.chlorine_mgl += (target - self.chlorine_mgl) * min(1.0, dt / tau)

        self.sim_time_s += dt
        self.heartbeat = (self.heartbeat + 1) & 0xFFFF

    # ------------------------------------------------------------------ snapshot
    def snapshot(self) -> dict:
        return {
            "level_mm": round(self.level_mm, 1),
            "inflow_lps": round(self.inflow_m3s * 1000, 2),
            "outflow_lps": round(self.outflow_m3s * 1000, 2),
            "outlet_pressure_kpa": round(self.outlet_pressure_kpa(), 1),
            "pumps": [
                {
                    "cmd": p.cmd,
                    "running": p.running,
                    "speed_pct": round(p.speed * 100, 1),
                    "motor_temp_c": round(p.motor_temp_c, 1),
                    "fault": p.fault,
                    "starts": p.starts,
                }
                for p in self.pumps
            ],
            "auto_mode": self.auto_mode,
            "interlock_enabled": self.interlock_enabled,
            "hh_trip_latched": self.hh_trip_latched,
            "overflow": self.overflow,
            "overflow_volume_m3": round(self.overflow_volume_m3, 3),
            "chlorine_mgl": round(self.chlorine_mgl, 3),
            "setpoints": dict(vars(self.sp)),
            "unsafe": self.unsafe_conditions(),
        }
