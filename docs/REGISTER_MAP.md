# Register map

Zero-based PDU addresses. Values are unsigned 16-bit. Unit ids 1 and 255 respond (configurable); others get exception
`0x0B`. Unmapped addresses return exception `0x02`.

## Coils (FC 1 read, FC 5 / 15 write)

| Addr | Name | Effect on the process |
| --- | --- | --- |
| 0 | `pump1_manual_cmd` | Runs pump 1, **only in manual mode** |
| 1 | `pump2_manual_cmd` | Runs pump 2, only in manual mode |
| 2 | `auto_mode` | 1 = PLC level control, 0 = manual (operator coils drive the pumps) |
| 3 | `interlock_enable` | 1 = pumps trip and latch at the high-high level; 0 = interlock bypassed |
| 4 | `alarm_reset` | Momentary. Clears the HH latch (if level has dropped 200 mm) and motor faults (if cooled below 70 C) |
| 5 | `dosing_enable` | Chlorine dosing pump enable |

## Discrete inputs (FC 2)

| Addr | Name |
| --- | --- |
| 0 / 1 | Pump 1 / 2 running |
| 2 | Level high alarm |
| 3 | Level low alarm |
| 4 | High-high trip latched |
| 5 | Tank overflow |
| 6 / 7 | Pump 1 / 2 motor over-temperature fault |

## Input registers (FC 4)

| Addr | Name | Units |
| --- | --- | --- |
| 0 | Tank level | mm (0 to 5000) |
| 1 | Total inflow | L/s x10 |
| 2 | Outflow | L/s x10 |
| 3 | Outlet pressure | kPa x10 |
| 4 | Pump discharge pressure | kPa x10 |
| 5 / 6 | Pump 1 / 2 speed | % x10 |
| 7 / 8 | Pump 1 / 2 motor winding temperature | C x10 |
| 9 | Free chlorine residual | mg/L x100 |
| 10 / 11 | Pump 1 / 2 start counter | count |
| 12 | PLC heartbeat (scan counter) | wraps at 65535 |

## Holding registers (FC 3 read, FC 6 / 16 / 23 write)

| Addr | Name | Default | Category |
| --- | --- | --- | --- |
| 0 | Lead pump start level, mm | 2000 | setpoint |
| 1 | Pump stop level, mm | 3800 | setpoint |
| 2 | High alarm, mm | 4200 | alarm setting |
| 3 | Low alarm / lag pump start, mm | 1200 | alarm setting |
| 4 | High-high trip, mm | 4600 | alarm setting |
| 5 | Outlet valve position, % x10 | 450 | setpoint |
| 6 | Chlorine residual target, mg/L x10 | 80 | setpoint |
| 7 | Lead pump (1 or 2) | 1 | setpoint |
| 8 to 39 | Scratch registers (all zero) | 0 | none |

The scratch block makes the controller look like it has more memory than the mapped points, so sweeps find a realistic
boundary instead of stopping at address 8.

## Ways to hurt the simulated plant

These are the scenarios the consequence detector is built around:

1. **Overflow:** manual mode, interlock off (or HH raised above the tank height), outlet closed, both pumps on.
2. **Interlock defeat:** interlock off while level is above HH and a pump runs (`hh_level_interlock_bypassed`).
3. **Motor damage:** toggle a pump coil rapidly; inrush heating accumulates until the motor trips at 95 C.
4. **Running dry for consumers:** stop the pumps in manual mode and open the outlet valve (`tank_near_empty`).
