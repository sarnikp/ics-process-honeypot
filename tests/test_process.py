from ics_honeypot.process import Plant, ProcessConfig


def plant(**kw):
    return Plant(cfg=ProcessConfig(sensor_noise=False, seed=1, diurnal_amplitude=0.0), **kw)


def run(p, seconds, dt=0.5):
    for _ in range(int(seconds / dt)):
        p.step(dt, wall_time=0)


def test_auto_mode_cycles_lead_pump():
    p = plant(level_m=1.9)  # below start level
    run(p, 5)
    assert p.pumps[0].cmd and p.pumps[0].running
    assert not p.pumps[1].cmd
    assert p.inflow_m3s > p.outflow_m3s  # tank filling
    start = p.level_m
    run(p, 120)
    assert p.level_m > start


def test_pump_stops_at_stop_level():
    p = plant(level_m=3.79)
    p._lead_running = True
    run(p, 120)
    assert not p.pumps[0].cmd


def test_pump_spin_up_is_gradual():
    p = plant(level_m=1.9)
    p.step(0.5, wall_time=0)
    assert 0 < p.pumps[0].speed < 0.5


def test_interlock_trips_pumps_at_hh():
    p = plant(level_m=4.55)
    p.auto_mode = False
    p.pump_manual_cmd = [True, True]
    p.sp.outlet_valve_pct_x10 = 0
    run(p, 300)
    assert p.hh_trip_latched
    assert not p.overflow
    assert not any(x.cmd for x in p.pumps)


def test_bypassed_interlock_leads_to_overflow():
    p = plant(level_m=4.55)
    p.auto_mode = False
    p.interlock_enabled = False
    p.pump_manual_cmd = [True, True]
    p.sp.outlet_valve_pct_x10 = 0
    run(p, 300)
    assert p.overflow
    assert p.overflow_volume_m3 > 0
    assert "tank_overflow" in p.unsafe_conditions()


def test_rapid_start_stop_overheats_motor():
    p = plant(level_m=2.5)
    p.auto_mode = False
    for i in range(30):
        p.pump_manual_cmd[0] = i % 2 == 0
        run(p, 2)
    assert p.pumps[0].fault
    assert "pump1_motor_overtemp" in p.unsafe_conditions()


def test_outflow_depends_on_valve_and_level():
    p = plant(level_m=3.0)
    p.step(0.1, wall_time=0)
    q1 = p.outflow_m3s
    p.sp.outlet_valve_pct_x10 = 900
    p.step(0.1, wall_time=0)
    assert p.outflow_m3s > q1
    p.level_m = 1.0
    p.step(0.1, wall_time=0)
    assert p.outflow_m3s < q1 * 2
